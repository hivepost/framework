use axum::extract::State;
use axum::http::header;
use axum::http::Request;
use axum::middleware::Next;
use axum::response::Response;
use hivepost_core::auth::ServerAuth;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

impl LogLevel {
    /// 读取 `HIVEPOST_LOG_LEVEL`（空/未设置默认 info；非法值 fail-closed）。
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("HIVEPOST_LOG_LEVEL") {
            Ok(raw) if !raw.trim().is_empty() => Self::parse(raw.trim())
                .ok_or_else(|| "HIVEPOST_LOG_LEVEL 必须是 error/warn/info/debug 之一".to_string()),
            _ => Ok(Self::Info),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

/// 结构化请求日志事件：只包含白名单字段，不接收请求头/请求体/查询串，
/// 从源头避免口令、Cookie、CSRF、令牌、密钥与正文进入日志。
#[derive(Debug, Clone)]
pub struct LogEvent {
    pub level: LogLevel,
    pub event: &'static str,
    pub request_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: u64,
    pub actor: String,
    pub workspace: String,
}

impl LogEvent {
    pub fn http_request(
        request_id: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
        status: u16,
        latency_ms: u64,
        actor: impl Into<String>,
        workspace: impl Into<String>,
    ) -> Self {
        Self {
            level: LogLevel::Info,
            event: "http.request",
            request_id: request_id.into(),
            method: method.into(),
            path: path.into(),
            status,
            latency_ms,
            actor: actor.into(),
            workspace: workspace.into(),
        }
    }

    pub fn to_json_line(&self) -> String {
        let value = json!({
            "ts_ms": now_ms(),
            "level": self.level.as_str(),
            "event": self.event,
            "request_id": sanitize_token(&self.request_id, 64, "-"),
            "method": sanitize_method(&self.method),
            "path": sanitize_path(&self.path),
            "status": self.status,
            "latency_ms": self.latency_ms,
            "actor": sanitize_token(&self.actor, 128, "anonymous"),
            "workspace": sanitize_token(&self.workspace, 128, "none"),
        });
        serde_json::to_string(&value).unwrap_or_else(|_| {
            "{\"level\":\"error\",\"event\":\"log.serialize-failed\"}".to_string()
        })
    }
}

/// 当前请求的 id 上下文（由日志中间件注入，供审计事件复用）。
#[derive(Clone, Debug)]
pub struct RequestContext {
    pub request_id: String,
}

#[derive(Default)]
struct LogFields {
    actor: Option<String>,
    workspace: Option<String>,
}

/// 请求内共享的日志字段槽：认证中间件认证成功后写入 actor/workspace，
/// 外层日志中间件在响应阶段读取，避免二次查询会话。
#[derive(Clone, Default)]
pub struct RequestLogContext {
    inner: Arc<Mutex<LogFields>>,
}

impl RequestLogContext {
    pub fn set_actor(&self, actor: &str) {
        if let Ok(mut fields) = self.inner.lock() {
            fields.actor = Some(sanitize_token(actor, 128, "anonymous"));
        }
    }

    pub fn set_workspace(&self, workspace: &str) {
        if let Ok(mut fields) = self.inner.lock() {
            fields.workspace = Some(sanitize_token(workspace, 128, "none"));
        }
    }

    fn resolved(&self, default_actor: String) -> (String, String) {
        match self.inner.lock() {
            Ok(fields) => (
                fields
                    .actor
                    .clone()
                    .unwrap_or_else(|| sanitize_token(&default_actor, 128, "anonymous")),
                fields
                    .workspace
                    .clone()
                    .unwrap_or_else(|| "none".to_string()),
            ),
            Err(_) => (default_actor, "none".to_string()),
        }
    }
}

pub struct StructuredLogger {
    min_level: LogLevel,
    sink: Mutex<Box<dyn Write + Send>>,
}

impl StructuredLogger {
    pub fn stdout(min_level: LogLevel) -> Self {
        Self {
            min_level,
            sink: Mutex::new(Box::new(std::io::stdout())),
        }
    }

    pub fn with_writer(min_level: LogLevel, writer: Box<dyn Write + Send>) -> Self {
        Self {
            min_level,
            sink: Mutex::new(writer),
        }
    }

    pub fn log(&self, event: &LogEvent) {
        if event.level > self.min_level {
            return;
        }
        let line = event.to_json_line();
        if let Ok(mut sink) = self.sink.lock() {
            let _ = sink.write_all(line.as_bytes());
            let _ = sink.write_all(b"\n");
            let _ = sink.flush();
        }
    }
}

#[derive(Clone)]
pub struct LogLayerState {
    pub logger: Arc<StructuredLogger>,
    pub auth: Option<Arc<ServerAuth>>,
    pub mcp_token_enabled: bool,
    /// 平台模式：actor 默认 anonymous，由平台认证中间件写入真实 actor/workspace。
    pub platform_mode: bool,
}

pub async fn request_log_middleware(
    State(state): State<LogLayerState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let started = Instant::now();
    let request_id = generate_request_id();
    let method = request.method().as_str().to_string();
    let path = request.uri().path().to_string();
    let initial_actor = if state.platform_mode {
        "anonymous".to_string()
    } else {
        resolve_actor(&state, &request)
    };
    let log_context = RequestLogContext::default();
    request.extensions_mut().insert(RequestContext {
        request_id: request_id.clone(),
    });
    request.extensions_mut().insert(log_context.clone());
    let mut response = next.run(request).await;
    let latency_ms = started.elapsed().as_millis() as u64;
    if let Ok(value) = axum::http::HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(axum::http::HeaderName::from_static("x-request-id"), value);
    }
    let (actor, workspace) = log_context.resolved(initial_actor);
    let event = LogEvent::http_request(
        request_id,
        method,
        path,
        response.status().as_u16(),
        latency_ms,
        actor,
        workspace,
    );
    state.logger.log(&event);
    response
}

fn resolve_actor(state: &LogLayerState, request: &Request<axum::body::Body>) -> String {
    let path = request.uri().path();
    if path.starts_with("/api/sync/relay/") {
        return "relay".to_string();
    }
    if path == "/mcp" && state.mcp_token_enabled {
        return "mcp-client".to_string();
    }
    let Some(auth) = state.auth.as_ref() else {
        return "local".to_string();
    };
    if let Some(token) = cookie_session_token(request.headers()) {
        if let Some(context) = auth.authenticate(&token) {
            return context.username;
        }
    }
    "anonymous".to_string()
}

fn cookie_session_token(headers: &axum::http::HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else { continue };
        for part in raw.split(';') {
            let item = part.trim();
            if let Some(token) = item.strip_prefix("hivepost_session=") {
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

fn generate_request_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("req_{}", hex::encode(bytes))
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// 路径白名单化：丢弃查询串/片段，只保留 ASCII 可见字符，去除 CR/LF/控制字符并限长。
pub fn sanitize_path(raw: &str) -> String {
    let without_query = raw.split(['?', '#']).next().unwrap_or("");
    let mut out = String::with_capacity(without_query.len().min(512));
    let mut truncated = false;
    for ch in without_query.chars() {
        if out.len() >= 512 {
            truncated = true;
            break;
        }
        if matches!(ch, '!'..='~') {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    if truncated {
        out.push_str("...");
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// 标识符白名单化（request id / actor / workspace）：只保留安全字符并限长，
/// 空值使用固定占位，杜绝日志注入与意外敏感内容。
pub fn sanitize_token(raw: &str, max_len: usize, fallback: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::new();
    for ch in trimmed.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':' | '@') {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

fn sanitize_method(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if out.len() >= 16 {
            break;
        }
        if ch.is_ascii_alphabetic() {
            out.push(ch.to_ascii_uppercase());
        }
    }
    if out.is_empty() {
        "GET".to_string()
    } else {
        out
    }
}

/// 供测试与后续扩展使用的 JSON 行解析辅助：仅允许单行 JSON 对象。
pub fn parse_log_line(line: &str) -> Option<Value> {
    if line.contains('\n') || line.contains('\r') {
        return None;
    }
    serde_json::from_str::<Value>(line)
        .ok()
        .filter(Value::is_object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::middleware;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn path_and_token_sanitizers_strip_injection_and_queries() {
        let path = sanitize_path("/healthz?token=supersecret\r\nX-Evil: 1");
        assert_eq!(path, "/healthz");
        let injected = sanitize_path("/a\r\nFAKE-LOG-ENTRY");
        assert!(!injected.contains('\r'));
        assert!(!injected.contains('\n'));
        let token = sanitize_token("alice\r\n{\"fake\":1}", 128, "anonymous");
        assert!(!token.contains('\r'));
        assert!(!token.contains('\n'));
        assert_eq!(sanitize_token("   ", 128, "anonymous"), "anonymous");
        assert_eq!(
            sanitize_token("user-1_a.b:c@d", 128, "anonymous"),
            "user-1_a.b:c@d"
        );
    }

    #[test]
    fn log_event_emits_required_fields_and_redacts_query_secret() {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let logger =
            StructuredLogger::with_writer(LogLevel::Info, Box::new(SharedBuffer(buffer.clone())));
        let event = LogEvent::http_request(
            "req_test_123",
            "GET",
            "/api/state?password=supersecret&token=abc",
            401,
            7,
            "anonymous",
            "none",
        );
        logger.log(&event);
        let raw = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        assert_eq!(raw.lines().count(), 1);
        assert!(!raw.contains("supersecret"));
        assert!(!raw.contains("token=abc"));
        let value = parse_log_line(raw.trim_end()).expect("single line json");
        for key in [
            "ts_ms",
            "level",
            "event",
            "request_id",
            "method",
            "path",
            "status",
            "latency_ms",
            "actor",
            "workspace",
        ] {
            assert!(value.get(key).is_some(), "缺少日志字段 {key}: {raw}");
        }
        assert_eq!(value["request_id"], "req_test_123");
        assert_eq!(value["path"], "/api/state");
        assert_eq!(value["status"], 401);
        assert_eq!(value["actor"], "anonymous");
        assert_eq!(value["workspace"], "none");
        assert_eq!(value["latency_ms"], 7);
    }

    #[tokio::test]
    async fn middleware_logs_redacted_request_with_request_id_header() {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let logger = Arc::new(StructuredLogger::with_writer(
            LogLevel::Info,
            Box::new(SharedBuffer(buffer.clone())),
        ));
        let state = LogLayerState {
            logger: logger.clone(),
            auth: None,
            mcp_token_enabled: false,
            platform_mode: false,
        };
        let app = Router::new().route("/echo", get(|| async { "ok" })).layer(
            middleware::from_fn_with_state(state, request_log_middleware),
        );
        let request = Request::builder()
            .method("GET")
            .uri("/echo?password=supersecret-query&token=supersecret-token")
            .header("cookie", "hivepost_session=supersecret-cookie")
            .header("x-hivepost-csrf", "supersecret-csrf")
            .header("authorization", "Bearer supersecret-bearer")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let request_id = response
            .headers()
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(request_id.starts_with("req_"));

        let raw = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        for secret in [
            "supersecret-query",
            "supersecret-token",
            "supersecret-cookie",
            "supersecret-csrf",
            "supersecret-bearer",
        ] {
            assert!(!raw.contains(secret), "日志泄露了敏感信息 {secret}: {raw}");
        }
        let value = parse_log_line(raw.trim_end()).expect("single line json");
        assert_eq!(value["request_id"], request_id);
        assert_eq!(value["path"], "/echo");
        assert_eq!(value["status"], 200);
        assert_eq!(value["actor"], "local");
        assert_eq!(value["workspace"], "none");
    }

    #[test]
    fn level_filter_works() {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let logger =
            StructuredLogger::with_writer(LogLevel::Error, Box::new(SharedBuffer(buffer.clone())));
        logger.log(&LogEvent::http_request(
            "req_1",
            "GET",
            "/healthz",
            200,
            1,
            "anonymous",
            "none",
        ));
        assert!(buffer.lock().unwrap().is_empty());
    }
}
