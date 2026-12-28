use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hivepost_core::action::ActionSource;
use hivepost_core::auth::{self, AuthContext, ServerAuth};
use hivepost_core::kernel::{Kernel, StateView};
use hivepost_core::manifest::PermissionTier;
use hivepost_core::KernelError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::env;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock, TryLockError};

/// 控制台上下文接口单次导入/导出记忆包上限：16 MiB 原始包字节（base64 JSON 膨胀后约 22 MiB）。

#[derive(Clone)]
pub struct AppState {
    pub kernel: Arc<Mutex<Kernel>>,
    pub allowed_hosts: BTreeSet<String>,
    pub auth: Option<Arc<ServerAuth>>,
    /// MCP HTTP 端点（`/mcp`）的 Bearer 令牌（环境变量 `HIVEPOST_MCP_TOKEN`）；为空时 `/mcp` 走普通会话鉴权。
    pub mcp_token: Option<String>,
    /// 会话 Cookie 是否附加 `Secure`（HTTPS 反向代理或显式配置时开启，ADR 0079）。
    pub cookie_secure: bool,
    /// 最近一次一致的 `/api/state` 快照（ADR 0081）：写者持内核锁执行慢操作时，
    /// 读接口可立即返回最近快照而不是阻塞在内核互斥锁上；写操作完成后由下一次
    /// state 读取刷新。快照只包含已提交事实投影，不含未提交中间态。
    state_snapshot: Arc<RwLock<Value>>,
    /// 自托管 HTTP 同步中继（ADR 0090）：默认 `None`（全部中继路由 404 `sync.relay-disabled`）。
    pub sync_relay: Option<Arc<hivepost_core::sync_relay::SyncRelayRuntime>>,
}

fn initial_state_snapshot(kernel: &Kernel) -> Value {
    kernel
        .state()
        .ok()
        .and_then(|state| serde_json::to_value(state).ok())
        .unwrap_or(Value::Null)
}

impl AppState {
    pub fn new(kernel: Kernel, bind_host: &str, port: u16) -> Self {
        let snapshot = initial_state_snapshot(&kernel);
        Self {
            kernel: Arc::new(Mutex::new(kernel)),
            allowed_hosts: allowed_hosts_for(bind_host, port),
            auth: None,
            mcp_token: None,
            cookie_secure: false,
            state_snapshot: Arc::new(RwLock::new(snapshot)),
            sync_relay: None,
        }
    }

    pub fn with_auth(kernel: Kernel, bind_host: &str, port: u16, auth: Arc<ServerAuth>) -> Self {
        let snapshot = initial_state_snapshot(&kernel);
        Self {
            kernel: Arc::new(Mutex::new(kernel)),
            allowed_hosts: allowed_hosts_for(bind_host, port),
            auth: Some(auth),
            mcp_token: None,
            cookie_secure: false,
            state_snapshot: Arc::new(RwLock::new(snapshot)),
            sync_relay: None,
        }
    }

    /// 显式启用自托管 HTTP 同步中继（ADR 0090）；配置非法（令牌过短/限额非法）时拒绝。
    /// 内存态（不落盘），供内核 HTTP 测试宿主使用；`apps/server` 使用持久化版本（ADR 0093）。
    pub fn with_sync_relay(
        mut self,
        config: hivepost_core::sync_relay::SyncRelayConfig,
    ) -> Result<Self, KernelError> {
        let runtime = hivepost_core::sync_relay::SyncRelayRuntime::new(config)?;
        self.sync_relay = Some(Arc::new(runtime));
        Ok(self)
    }

    /// 显式启用持久化自托管 HTTP 同步中继（ADR 0093）：状态存放在
    /// `<data_dir>/sync-relay/state.json`，重启后未领取信封、防重放/限速窗口与配额仍生效。
    pub fn with_sync_relay_persistent(
        mut self,
        config: hivepost_core::sync_relay::SyncRelayConfig,
        data_dir: &std::path::Path,
    ) -> Result<Self, KernelError> {
        let storage_dir = data_dir.join(hivepost_core::sync_relay::RELAY_STORAGE_DIR_NAME);
        let runtime =
            hivepost_core::sync_relay::SyncRelayRuntime::open_persistent(config, storage_dir)?;
        self.sync_relay = Some(Arc::new(runtime));
        Ok(self)
    }

    /// 配置 MCP HTTP 端点的本地 Bearer 令牌（来自 `HIVEPOST_MCP_TOKEN`）。
    pub fn with_mcp_token(mut self, token: Option<String>) -> Self {
        self.mcp_token = token
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        self
    }

    /// 配置会话 Cookie 是否附加 `Secure`（HTTPS 部署 / 非回环绑定）。
    pub fn with_cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }

    /// 兼容旧调用命名：按环境变量 `HIVEPOST_COOKIE_SECURE` 读取。
    pub fn cookie_secure_from_env() -> bool {
        env::var("HIVEPOST_COOKIE_SECURE")
            .ok()
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false)
    }

    /// 启动注册表自动同步后台循环（ADR 0075）：配置了自动同步 URL 时立即尝试一次，
    /// 之后按间隔重复；每次在阻塞线程池执行拉取 + 验签 + 原子替换，失败只更新状态不改信任根。
    pub fn spawn_registry_auto_sync(&self) {
        let config = match self.kernel.lock() {
            Ok(kernel) => kernel.registry_sync_config(),
            Err(_) => None,
        };
        let Some((url, interval_ms)) = config else {
            return;
        };
        let kernel = self.kernel.clone();
        tokio::spawn(async move {
            loop {
                let kernel_inner = kernel.clone();
                let url_inner = url.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let mut guard = match kernel_inner.lock() {
                        Ok(guard) => guard,
                        Err(_) => return,
                    };
                    let _ = guard.sync_registry_from_url(Some(&url_inner), None);
                })
                .await;
                tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
            }
        });
    }
}

pub fn allowed_hosts_for(host: &str, port: u16) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    hosts.insert(format!("localhost:{port}"));
    hosts.insert(format!("127.0.0.1:{port}"));
    hosts.insert(format!("[::1]:{port}"));
    let lower = host.to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "0.0.0.0" | "::" | "[::]" | "127.0.0.1" | "localhost" | "::1" | "[::1]"
    ) {
        if host.contains(':') && !host.starts_with('[') {
            hosts.insert(format!("[{host}]:{port}"));
        } else {
            hosts.insert(format!("{host}:{port}"));
        }
    }
    if let Ok(extra) = env::var("HIVEPOST_ALLOWED_HOSTS") {
        for entry in extra.split(',') {
            let trimmed = entry.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                hosts.insert(trimmed);
            }
        }
    }
    hosts
}

pub fn host_header_allowed(host_header: Option<&str>, allowed: &BTreeSet<String>) -> bool {
    match host_header {
        Some(value) => allowed.contains(&value.to_ascii_lowercase()),
        None => false,
    }
}

pub fn origin_allowed(origin: Option<&str>, allowed: &BTreeSet<String>) -> bool {
    let Some(origin) = origin else {
        return true;
    };
    let lowered = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    let Some(authority) = lowered
        .strip_prefix("http://")
        .or_else(|| lowered.strip_prefix("https://"))
    else {
        return false;
    };
    allowed.contains(authority)
}

#[derive(Clone, Debug)]
struct PeerInfo {
    loopback: bool,
    source: String,
}

async fn request_guard(State(app): State<AppState>, mut req: Request, next: Next) -> Response {
    // 真实服务器由 `into_make_service_with_connect_info` 注入 ConnectInfo；缺失时按非回环失败关闭。
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let (loopback, source) = match peer {
        Some(addr) => (addr.ip().is_loopback(), addr.ip().to_string()),
        None => (false, "unknown".to_string()),
    };
    req.extensions_mut().insert(PeerInfo { loopback, source });
    let host_header = req
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    if !host_header_allowed(host_header, &app.allowed_hosts) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Host 不在允许列表内（防 DNS rebinding）" })),
        )
            .into_response();
    }
    if !origin_allowed(origin, &app.allowed_hosts) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Origin 不在允许列表内" })),
        )
            .into_response();
    }
    next.run(req).await
}

fn local_auth_context() -> AuthContext {
    AuthContext {
        username: "local".into(),
        role: auth::ROLE_ADMIN.into(),
        capabilities: auth::ALL_CAPABILITIES
            .iter()
            .map(|c| c.to_string())
            .collect(),
        csrf_token: String::new(),
    }
}

fn cookie_session_token(headers: &HeaderMap) -> Option<String> {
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

fn session_cookie_header(token: &str, secure: bool) -> String {
    format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict{}; Max-Age={}",
        auth::SESSION_COOKIE,
        token,
        if secure { "; Secure" } else { "" },
        auth::SESSION_TTL_SECS
    )
}

fn clear_session_cookie_header(secure: bool) -> String {
    format!(
        "hivepost_session=; Path=/; HttpOnly; SameSite=Strict{}; Max-Age=0",
        if secure { "; Secure" } else { "" }
    )
}

fn setup_request_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-hivepost-setup-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// 首次初始化管理员策略（ADR 0079）：回环来源直接允许；非回环必须配置
/// `HIVEPOST_SETUP_TOKEN` 且请求头 `X-Hivepost-Setup-Token` 常量时间匹配。
fn setup_allowed(
    loopback: bool,
    configured_token: Option<&str>,
    provided_token: Option<&str>,
) -> bool {
    if loopback {
        return true;
    }
    match (
        configured_token.map(str::trim).filter(|v| !v.is_empty()),
        provided_token.map(str::trim).filter(|v| !v.is_empty()),
    ) {
        (Some(expected), Some(provided)) => auth::constant_time_eq(expected, provided),
        _ => false,
    }
}

fn is_public_route(method: &Method, path: &str) -> bool {
    let get_like = *method == Method::GET || *method == Method::HEAD;
    if get_like
        && matches!(
            path,
            "/" | "/admin"
                | "/app.js"
                | "/panel-sdk.js"
                | "/style.css"
                | "/api/auth/me"
                | "/api/registry"
                | "/api/registry/envelope"
        )
    {
        return true;
    }
    if *method == Method::POST && matches!(path, "/api/auth/login" | "/api/auth/setup") {
        return true;
    }
    false
}

/// 扩展路由能力映射器：宿主核心不认识产品路由，由扩展在启动/建路由时注册
/// （返回 `Some(caps)` 时覆盖内置规则，`None` 交给下一条/内置规则）。
pub type CapabilityResolver = fn(&Method, &str) -> Option<Vec<&'static str>>;

fn capability_resolvers() -> &'static std::sync::Mutex<Vec<CapabilityResolver>> {
    static RESOLVERS: std::sync::OnceLock<std::sync::Mutex<Vec<CapabilityResolver>>> =
        std::sync::OnceLock::new();
    RESOLVERS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// 注册扩展路由能力映射（同一函数幂等）。
pub fn register_capability_resolver(resolver: CapabilityResolver) {
    if let Ok(mut list) = capability_resolvers().lock() {
        let addr = resolver as usize;
        if !list.iter().any(|existing| *existing as usize == addr) {
            list.push(resolver);
        }
    }
}

fn required_capabilities(method: &Method, path: &str) -> Vec<&'static str> {
    if let Ok(list) = capability_resolvers().lock() {
        for resolver in list.iter() {
            if let Some(caps) = resolver(method, path) {
                return caps;
            }
        }
    }
    if *method == Method::GET || *method == Method::HEAD {
        if path == "/api/users" || path.starts_with("/api/users/") {
            return vec!["view_users"];
        }
        if path == "/api/facts" || path.starts_with("/api/facts/") {
            return vec!["view_facts"];
        }
        if path.starts_with("/api/vault") {
            return vec!["view_vault"];
        }
        if path == "/api/sync/status"
            || path == "/api/sync/relay-config"
            || path == "/api/sync/outbox"
        {
            return vec!["view_vault"];
        }
        if path.starts_with("/api/profiles") || path.starts_with("/api/bundles") {
            return vec!["view_profiles"];
        }
        if path.starts_with("/api/plugins") {
            return vec!["view_plugins"];
        }
        if matches!(path, "/api/jobs" | "/api/context/grants" | "/api/actions") {
            return vec!["view_console"];
        }
        return vec!["view_console"];
    }
    if path == "/api/auth/logout" {
        return vec![];
    }
    if path == "/api/users" || path.starts_with("/api/users/") {
        return vec!["manage_users"];
    }
    if path == "/api/host/state/repair" || path == "/api/sideload/install" {
        return vec!["manage_plugins"];
    }
    if path == "/api/registry/sync" || path == "/api/registry/anchor" {
        return vec!["manage_plugins"];
    }
    if path == "/api/plugins/install" {
        return vec!["manage_plugins"];
    }
    if path.starts_with("/api/plugins/") {
        if path.ends_with("/open") || path.ends_with("/engine/run") || path.ends_with("/app/run") {
            return vec!["run_plugins"];
        }
        return vec!["manage_plugins"];
    }
    if path.starts_with("/api/bundles/") && path.ends_with("/apply") {
        return vec!["manage_plugins", "manage_profiles"];
    }
    if path.starts_with("/api/profiles") {
        if path.contains("/plugins/")
            && (path.ends_with("/app/run") || path.ends_with("/engine/run"))
        {
            return vec!["run_plugins"];
        }
        return vec!["manage_profiles"];
    }
    if path.starts_with("/api/vault/") {
        return vec!["manage_vault"];
    }
    if path.starts_with("/api/sync/") {
        return vec!["manage_vault"];
    }
    if path == "/api/themes/active" || path == "/api/themes/settings" {
        return vec!["manage_plugins"];
    }
    if path.starts_with("/api/jobs/") {
        return vec!["manage_plugins"];
    }
    if path.starts_with("/api/context/grants/") {
        return vec!["manage_plugins"];
    }
    if path.starts_with("/api/context/") {
        return vec!["manage_vault"];
    }
    if path == "/api/actions/freeze" {
        // 刻意设计（ADR 0053）：急停对任何已登录会话开放，只读访客也能刹车。
        return vec![];
    }
    if path == "/api/actions" || path.starts_with("/api/actions/") {
        return vec!["manage_plugins"];
    }
    if path == "/api/reviews" || path.starts_with("/api/reviews/") {
        if *method == Method::POST {
            return vec!["manage_plugins"];
        }
        return vec!["view_console"];
    }
    if *method == Method::POST && path == "/api/capabilities/request" {
        return vec!["run_plugins"];
    }
    if path.starts_with("/api/capabilities/invocations") {
        if *method == Method::POST {
            return vec!["manage_plugins"];
        }
        if path == "/api/capabilities/invocations" {
            return vec!["view_console"];
        }
        // 详情会返回待确认输入 / 已执行输出，只给可管理插件者可读。
        return vec!["manage_plugins"];
    }
    vec!["view_console"]
}

/// 从 `/api/plugins/{id}/open` 提取插件 id（路径段不含 `/`；非法段返回 None）。
fn plugin_open_id<'a>(method: &Method, path: &'a str) -> Option<&'a str> {
    if *method != Method::POST {
        return None;
    }
    let rest = path.strip_prefix("/api/plugins/")?;
    let (id, tail) = rest.split_once('/')?;
    if tail == "open" && !id.is_empty() {
        Some(id)
    } else {
        None
    }
}

fn auth_error(status: StatusCode, code: &str, message: &str, required: &[&str]) -> Response {
    let mut body = json!({ "error": message, "code": code });
    if !required.is_empty() {
        body["requiredCapabilities"] = json!(required);
    }
    (status, Json(body)).into_response()
}

async fn auth_guard(State(app): State<AppState>, mut req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    // MCP HTTP 端点（ADR 0073）：配置 HIVEPOST_MCP_TOKEN 时用本地 Bearer 令牌鉴权，
    // 固定为受限调用者（view_console + run_plugins），每次工具调用仍需宿主用户确认。
    if path == "/mcp" {
        if let Some(expected) = app.mcp_token.as_deref() {
            let provided = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|raw| raw.strip_prefix("Bearer "))
                .unwrap_or("")
                .trim()
                .to_string();
            if !auth::constant_time_eq(&provided, expected) {
                return auth_error(
                    StatusCode::UNAUTHORIZED,
                    "auth.required",
                    "MCP 请求需要有效的 Bearer 令牌（HIVEPOST_MCP_TOKEN）",
                    &[],
                );
            }
            let mut capabilities = BTreeSet::new();
            capabilities.insert("view_console".to_string());
            capabilities.insert("run_plugins".to_string());
            req.extensions_mut().insert(AuthContext {
                username: "mcp-client".to_string(),
                role: "mcp".to_string(),
                capabilities,
                csrf_token: String::new(),
            });
            return next.run(req).await;
        }
    }
    // 同步中继路由（ADR 0090）走独立的中继令牌 + 设备签名鉴权，不走浏览器会话/CSRF。
    if path.starts_with("/api/sync/relay/") {
        return next.run(req).await;
    }
    let Some(server_auth) = app.auth.as_ref().cloned() else {
        req.extensions_mut().insert(local_auth_context());
        return next.run(req).await;
    };
    if is_public_route(&method, &path) {
        return next.run(req).await;
    }
    let Some(token) = cookie_session_token(req.headers()) else {
        return auth_error(
            StatusCode::UNAUTHORIZED,
            "auth.required",
            "请先登录服务器控制台",
            &[],
        );
    };
    let Some(ctx) = server_auth.authenticate(&token) else {
        return auth_error(
            StatusCode::UNAUTHORIZED,
            "auth.required",
            "登录已失效，请重新登录",
            &[],
        );
    };
    let mutating = !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
    if mutating {
        let csrf = req
            .headers()
            .get("x-hivepost-csrf")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !auth::constant_time_eq(csrf, &ctx.csrf_token) {
            return auth_error(
                StatusCode::FORBIDDEN,
                "auth.csrf",
                "CSRF 校验失败，请刷新页面后重试",
                &[],
            );
        }
    }
    let mut required = required_capabilities(&method, &path);
    // 控制台槽位插件（provides: ["console-section"]）的面板只用于只读查看，
    // 打开面板只需 view_console；普通插件面板仍需 run_plugins。桥接接口另按调用逐次校验权限。
    if plugin_open_id(&method, &path).is_some() {
        let is_section_provider = plugin_open_id(&method, &path)
            .map(|id| {
                app.kernel
                    .lock()
                    .expect("kernel mutex poisoned")
                    .plugin_provides_role(id, "console-section")
            })
            .unwrap_or(false);
        if is_section_provider {
            required = vec!["view_console"];
        }
    }
    for cap in &required {
        if !ctx.has_cap(cap) {
            return auth_error(
                StatusCode::FORBIDDEN,
                "auth.forbidden",
                &format!("当前账号（{}）没有权限：{cap}", ctx.username),
                &required,
            );
        }
    }
    req.extensions_mut().insert(ctx);
    next.run(req).await
}

#[derive(Deserialize)]
struct InstallRequest {
    #[serde(rename = "sourceId")]
    source_id: String,
}

#[derive(Deserialize)]
struct CreateProfileRequest {
    name: String,
    #[serde(default)]
    id: Option<String>,
}

#[derive(Deserialize)]
struct EngineRunRequest {
    #[serde(default)]
    label: Option<String>,
    input: String,
}

#[derive(Deserialize)]
struct AppRunRequest {
    input: String,
    #[serde(default, rename = "contextPassword")]
    context_password: Option<String>,
}

#[derive(Deserialize)]
struct AddPatchRequest {
    #[serde(default)]
    label: Option<String>,
    rows: hivepost_core::bundle::PatchRows,
}

#[derive(Deserialize)]
struct VaultInitRequest {
    password: String,
}

#[derive(Deserialize)]
struct VaultKeeperRequest {
    password: String,
    name: String,
}

#[derive(Deserialize)]
struct VaultRecoverRequest {
    #[serde(default)]
    password: Option<String>,
    #[serde(default, rename = "recoveryCode")]
    recovery_code: Option<String>,
    #[serde(default, rename = "keeperCode")]
    keeper_code: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoveryDataRequest {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
    #[serde(default)]
    keeper_code: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoveryPromoteRequest {
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
struct CommitLayoutRequest {
    layout: serde_json::Value,
}

#[derive(Deserialize, Default)]
struct GrantRequest {
    #[serde(default)]
    tier: Option<String>,
}

#[derive(Deserialize, Default)]
struct FactsQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    page: Option<u32>,
    #[serde(default, rename = "pageSize")]
    page_size: Option<u32>,
}

#[derive(Deserialize, Default)]
struct RequestPermissionRequest {
    #[serde(default, rename = "initiatedBy")]
    initiated_by: Option<String>,
}

#[derive(Deserialize)]
struct AuthCredentialsRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    role: String,
}

#[derive(Deserialize)]
struct SetUserRoleRequest {
    role: String,
}

#[derive(Deserialize)]
struct SetUserPasswordRequest {
    password: String,
}

#[derive(Deserialize)]
struct SetUserDisabledRequest {
    disabled: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct JobGrantRequest {
    #[serde(default)]
    ttl_ms: Option<u64>,
    #[serde(default)]
    max_runs: Option<u32>,
    #[serde(default)]
    granted_by: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ReasonNoteRequest {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThemeActiveRequest {
    theme_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThemeSettingsRequest {
    theme_id: String,
    values: serde_json::Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionRequestApi {
    plugin_id: String,
    kind: String,
    intent: String,
    target: String,
    #[serde(default)]
    payload_sha256: Option<String>,
    #[serde(default)]
    ttl_ms: Option<u64>,
    #[serde(default)]
    agent_run_id: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionNoteRequest {
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionCompleteRequest {
    success: bool,
    #[serde(default)]
    error_code: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionReverseRequest {
    reason: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionFreezeRequest {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionExecuteRequest {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CapabilityInvokeRequest {
    plugin_id: String,
    action_id: String,
    #[serde(default)]
    input: Value,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    ttl_ms: Option<u64>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    client: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CapabilityDecisionRequest {
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReviewSubmitRequest {
    path: String,
    #[serde(default)]
    note: Option<String>,
}

fn parse_optional_json<T: serde::de::DeserializeOwned + Default>(
    body: &Bytes,
) -> Result<T, KernelError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| KernelError::Validation("请求体不是 UTF-8".into()))?
        .trim();
    if text.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(text)
        .map_err(|e| KernelError::Validation(format!("请求体不是合法 JSON：{e}")))
}

fn parse_tier(raw: Option<&str>) -> Result<Option<PermissionTier>, KernelError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(text) => PermissionTier::parse(text)
            .map(Some)
            .ok_or_else(|| KernelError::Validation("tier 只能是 permanent 或 once".into())),
    }
}

pub fn error_response(err: KernelError) -> Response {
    let status = if err.code() == Some("auth.rate-limited") {
        StatusCode::TOO_MANY_REQUESTS
    } else if err.code() == Some("sync.relay.storage") || err.code() == Some("sync.outbox.storage")
    {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        match &err {
            KernelError::Validation(_) | KernelError::Coded { .. } => StatusCode::BAD_REQUEST,
            KernelError::Conflict(_) | KernelError::NotAllowed(_) => StatusCode::CONFLICT,
            KernelError::NotFound(_) => StatusCode::NOT_FOUND,
            KernelError::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            KernelError::Forbidden(_) => StatusCode::FORBIDDEN,
            KernelError::Io(_) | KernelError::Json(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    };
    let code = err.code().or(match &err {
        KernelError::Unauthenticated(_) => Some("auth.invalid-credentials"),
        KernelError::Forbidden(_) => Some("auth.forbidden"),
        _ => None,
    });
    let message = match err {
        KernelError::Io(e) => format!("io error: {e}"),
        KernelError::Json(e) => format!("json error: {e}"),
        KernelError::Validation(m)
        | KernelError::Conflict(m)
        | KernelError::NotFound(m)
        | KernelError::NotAllowed(m)
        | KernelError::Unauthenticated(m)
        | KernelError::Forbidden(m) => m,
        KernelError::Coded { message, .. } => message,
    };
    let mut body = json!({ "error": message });
    if let Some(code) = code {
        body["code"] = json!(code);
    }
    (status, Json(body)).into_response()
}

fn store_state_snapshot(app: &AppState, state: &StateView) {
    if let Ok(value) = serde_json::to_value(state) {
        if let Ok(mut guard) = app.state_snapshot.write() {
            *guard = value;
        }
    }
}

pub fn state_json(app: &AppState) -> Response {
    let state = {
        let kernel = app.kernel.lock().expect("kernel mutex poisoned");
        kernel.state()
    };
    match state {
        Ok(state) => {
            store_state_snapshot(app, &state);
            Json(state).into_response()
        }
        Err(e) => error_response(e),
    }
}

pub fn json_with_state<T: serde::Serialize>(
    app: &AppState,
    result: &T,
    state: StateView,
) -> Response {
    store_state_snapshot(app, &state);
    Json(json!({ "result": result, "state": state })).into_response()
}

/// 在阻塞线程池执行持锁的内核操作（ADR 0081）：不占用 async 工作线程，
/// 读快照接口在慢 KDF / JS / WASM 执行期间仍可立即响应。
pub async fn run_blocking_kernel<T, F>(app: AppState, f: F) -> Result<T, Response>
where
    T: Send + 'static,
    F: FnOnce(&mut Kernel) -> Result<T, KernelError> + Send + 'static,
{
    let joined = tokio::task::spawn_blocking(move || {
        let mut kernel = app
            .kernel
            .lock()
            .map_err(|_| KernelError::Validation("内核状态锁不可用".into()))?;
        f(&mut kernel)
    })
    .await;
    match joined {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(error_response(err)),
        Err(err) => Err(error_response(KernelError::Validation(format!(
            "后台执行失败：{err}"
        )))),
    }
}

fn session_response(
    token: String,
    session: auth::AuthSessionView,
    cookie_secure: bool,
) -> Response {
    let view = json!({
        "authRequired": true,
        "setupRequired": false,
        "authenticated": true,
        "user": session.user,
        "csrfToken": session.csrf_token,
        "expiresAtMs": session.expires_at_ms,
    });
    let mut response = Json(view).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&session_cookie_header(&token, cookie_secure)) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    response
}

/// 仅调试构建：把开发账号提示附加到登录页可见的 `/api/auth/me` 响应；
/// 发布构建 `dev_account_view()` 返回 None，响应形状与 ADR 0035 完全一致。
fn attach_dev_account(mut body: Value, loopback: bool) -> Value {
    if !loopback {
        return body;
    }
    if let Some(dev) = auth::dev_account_view() {
        if let Ok(value) = serde_json::to_value(dev) {
            body["devAccount"] = value;
        }
    }
    body
}

async fn auth_me(
    State(app): State<AppState>,
    Extension(peer): Extension<PeerInfo>,
    headers: HeaderMap,
) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return Json(json!({
            "authRequired": false,
            "setupRequired": false,
            "authenticated": true,
            "user": {
                "username": "local",
                "role": auth::ROLE_ADMIN,
                "roleLabel": "本机操作者",
                "capabilities": auth::ALL_CAPABILITIES,
                "createdAtMs": 0,
            },
            "csrfToken": null,
        }))
        .into_response();
    };
    if let Some(token) = cookie_session_token(&headers) {
        if let Some(session) = server_auth.token_for_session_view(&token) {
            return Json(attach_dev_account(
                json!({
                    "authRequired": true,
                    "setupRequired": false,
                    "authenticated": true,
                    "user": session.user,
                    "csrfToken": session.csrf_token,
                    "expiresAtMs": session.expires_at_ms,
                }),
                peer.loopback,
            ))
            .into_response();
        }
    }
    Json(attach_dev_account(
        json!({
            "authRequired": true,
            "setupRequired": server_auth.setup_required(),
            "authenticated": false,
        }),
        peer.loopback,
    ))
    .into_response()
}

async fn auth_setup(
    State(app): State<AppState>,
    Extension(peer): Extension<PeerInfo>,
    headers: HeaderMap,
    Json(req): Json<AuthCredentialsRequest>,
) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return error_response(KernelError::Validation(
            "当前宿主未启用服务器登录鉴权".into(),
        ));
    };
    let configured_token = env::var("HIVEPOST_SETUP_TOKEN").ok();
    if !setup_allowed(
        peer.loopback,
        configured_token.as_deref(),
        setup_request_token(&headers),
    ) {
        return auth_error(
            StatusCode::FORBIDDEN,
            "auth.setup-forbidden",
            "首次初始化管理员仅允许本机回环；远程初始化需配置 HIVEPOST_SETUP_TOKEN 并在 X-Hivepost-Setup-Token 请求头提供该一次性令牌",
            &[],
        );
    }
    match server_auth.setup(req.username.trim(), &req.password) {
        Ok((token, session)) => session_response(token, session, app.cookie_secure),
        Err(e) => error_response(e),
    }
}

async fn auth_login(
    State(app): State<AppState>,
    Extension(peer): Extension<PeerInfo>,
    Json(req): Json<AuthCredentialsRequest>,
) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return error_response(KernelError::Validation(
            "当前宿主未启用服务器登录鉴权".into(),
        ));
    };
    match server_auth.login_with_source(req.username.trim(), &req.password, &peer.source) {
        Ok((token, session)) => session_response(token, session, app.cookie_secure),
        Err(e) => error_response(e),
    }
}

async fn auth_logout(State(app): State<AppState>, headers: HeaderMap) -> Response {
    if let (Some(server_auth), Some(token)) = (&app.auth, cookie_session_token(&headers)) {
        server_auth.logout(&token);
    }
    let mut response = Json(json!({ "authenticated": false })).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&clear_session_cookie_header(app.cookie_secure)) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    response
}

async fn list_users(State(app): State<AppState>) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return error_response(KernelError::NotAllowed(
            "当前宿主未启用服务器账号体系".into(),
        ));
    };
    Json(json!({
        "users": server_auth.list_users(),
        "roles": auth::roles_view(),
    }))
    .into_response()
}

/// 账号变更仍以 `host/users.json` 为准（不从事实重建），但每次宿主操作都追加审计事实，
/// payload 只含用户名/角色/状态，绝不含口令或哈希。
fn record_user_fact(app: &AppState, actor: &str, kind: &str, payload: Value) {
    if let Ok(mut kernel) = app.kernel.lock() {
        let _ = kernel.record_host_event(kind, actor, payload);
    }
}

async fn create_user(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Json(req): Json<CreateUserRequest>,
) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return error_response(KernelError::NotAllowed(
            "当前宿主未启用服务器账号体系".into(),
        ));
    };
    match server_auth.create_user(req.username.trim(), &req.password, &req.role) {
        Ok(user) => {
            record_user_fact(
                &app,
                &ctx.username,
                "user.created",
                json!({ "username": user.username, "role": user.role }),
            );
            Json(json!({
                "user": user,
                "users": server_auth.list_users(),
                "roles": auth::roles_view(),
            }))
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

async fn set_user_role(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(username): Path<String>,
    Json(req): Json<SetUserRoleRequest>,
) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return error_response(KernelError::NotAllowed(
            "当前宿主未启用服务器账号体系".into(),
        ));
    };
    match server_auth.set_user_role(&username, &req.role) {
        Ok(user) => {
            record_user_fact(
                &app,
                &ctx.username,
                "user.role-changed",
                json!({ "username": user.username, "role": user.role }),
            );
            Json(json!({
                "user": user,
                "users": server_auth.list_users(),
                "roles": auth::roles_view(),
            }))
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

async fn set_user_password(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(username): Path<String>,
    Json(req): Json<SetUserPasswordRequest>,
) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return error_response(KernelError::NotAllowed(
            "当前宿主未启用服务器账号体系".into(),
        ));
    };
    match server_auth.set_user_password(&username, &req.password) {
        Ok(user) => {
            record_user_fact(
                &app,
                &ctx.username,
                "user.password-reset",
                json!({ "username": user.username }),
            );
            Json(json!({
                "user": user,
                "users": server_auth.list_users(),
                "roles": auth::roles_view(),
            }))
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

async fn set_user_disabled(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(username): Path<String>,
    Json(req): Json<SetUserDisabledRequest>,
) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return error_response(KernelError::NotAllowed(
            "当前宿主未启用服务器账号体系".into(),
        ));
    };
    match server_auth.set_user_disabled(&ctx.username, &username, req.disabled) {
        Ok(user) => {
            record_user_fact(
                &app,
                &ctx.username,
                if req.disabled {
                    "user.disabled"
                } else {
                    "user.enabled"
                },
                json!({ "username": user.username, "disabled": req.disabled }),
            );
            Json(json!({
                "user": user,
                "users": server_auth.list_users(),
                "roles": auth::roles_view(),
            }))
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

async fn delete_user(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(username): Path<String>,
) -> Response {
    let Some(server_auth) = app.auth.as_ref() else {
        return error_response(KernelError::NotAllowed(
            "当前宿主未启用服务器账号体系".into(),
        ));
    };
    match server_auth.delete_user(&ctx.username, &username) {
        Ok(user) => {
            record_user_fact(
                &app,
                &ctx.username,
                "user.deleted",
                json!({ "username": user.username, "role": user.role }),
            );
            Json(json!({
                "user": user,
                "users": server_auth.list_users(),
                "roles": auth::roles_view(),
            }))
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

fn job_state_response(kernel: &Kernel, plugin_id: &str, job_id: &str) -> Response {
    let job = match kernel.background_job_view(plugin_id, job_id) {
        Ok(job) => job,
        Err(e) => return error_response(e),
    };
    let state = match kernel.state() {
        Ok(state) => state,
        Err(e) => return error_response(e),
    };
    Json(json!({ "state": state, "job": job })).into_response()
}

async fn list_jobs(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.list_background_jobs() {
        Ok(jobs) => Json(json!({ "jobs": jobs })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn job_grant(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path((plugin_id, job_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let req: JobGrantRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let granted_by = req
        .granted_by
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(ctx.username.as_str())
        .to_string();
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    if let Err(e) =
        kernel.grant_background_job(&plugin_id, &job_id, &granted_by, req.ttl_ms, req.max_runs)
    {
        return error_response(e);
    }
    job_state_response(&kernel, &plugin_id, &job_id)
}

async fn job_revoke(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path((plugin_id, job_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let req: ReasonNoteRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    if let Err(e) =
        kernel.revoke_background_job(&plugin_id, &job_id, &ctx.username, req.reason.as_deref())
    {
        return error_response(e);
    }
    job_state_response(&kernel, &plugin_id, &job_id)
}

async fn job_pause(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path((plugin_id, job_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let req: ReasonNoteRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    if let Err(e) =
        kernel.pause_background_job(&plugin_id, &job_id, &ctx.username, req.reason.as_deref())
    {
        return error_response(e);
    }
    job_state_response(&kernel, &plugin_id, &job_id)
}

async fn job_resume(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path((plugin_id, job_id)): Path<(String, String)>,
) -> Response {
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    if let Err(e) = kernel.resume_background_job(&plugin_id, &job_id, &ctx.username) {
        return error_response(e);
    }
    job_state_response(&kernel, &plugin_id, &job_id)
}

// ───────────── 代理动作闸宿主接口（ADR 0053）─────────────

fn parse_action_body<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, KernelError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| KernelError::coded("action.shape", "动作请求体不是 UTF-8"))?;
    serde_json::from_str(text.trim()).map_err(|_| {
        KernelError::coded(
            "action.shape",
            "动作请求不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

fn parse_optional_action_body<T: serde::de::DeserializeOwned + Default>(
    body: &Bytes,
) -> Result<T, KernelError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| KernelError::coded("action.shape", "动作请求体不是 UTF-8"))?
        .trim();
    if text.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(text).map_err(|_| {
        KernelError::coded(
            "action.shape",
            "动作请求不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

fn action_actor(
    username: &str,
    plugin_id: &str,
    agent_run_id: Option<&str>,
) -> hivepost_core::action::ActorContext {
    let user = {
        let raw = username.trim();
        if raw.is_empty() {
            "local"
        } else {
            raw
        }
    };
    let run = agent_run_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("host-console")
        .to_string();
    hivepost_core::action::ActorContext {
        user_id: user.to_string(),
        agent_run_id: run.clone(),
        plugin_id: plugin_id.to_string(),
        source: ActionSource::Plugin,
        delegation_chain: vec![user.to_string(), run],
    }
}

fn action_state_response(kernel: &Kernel, action: hivepost_core::action::ActionView) -> Response {
    match kernel.action_gate_status() {
        Ok(status) => Json(json!({ "status": status, "action": action })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn list_actions(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    let status = match kernel.action_gate_status() {
        Ok(status) => status,
        Err(e) => return error_response(e),
    };
    let actions = match kernel.list_actions() {
        Ok(actions) => actions,
        Err(e) => return error_response(e),
    };
    Json(json!({ "status": status, "actions": actions })).into_response()
}

async fn action_request_api(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: ActionRequestApi = match parse_action_body(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let actor = action_actor(&ctx.username, &req.plugin_id, req.agent_run_id.as_deref());
    let request = hivepost_core::action::ActionRequest {
        actor,
        plugin_id: req.plugin_id,
        kind: req.kind,
        intent: req.intent,
        target: req.target,
        payload_sha256: req.payload_sha256,
        ttl_ms: req.ttl_ms,
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.request_action(request) {
        Ok(action) => action_state_response(&kernel, action),
        Err(e) => error_response(e),
    }
}

async fn action_approve(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(action_id): Path<String>,
    body: Bytes,
) -> Response {
    let req: ActionNoteRequest = match parse_optional_action_body(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.decide_action(&action_id, true, &ctx.username, req.note.as_deref()) {
        Ok(action) => action_state_response(&kernel, action),
        Err(e) => error_response(e),
    }
}

async fn action_deny(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(action_id): Path<String>,
    body: Bytes,
) -> Response {
    let req: ActionNoteRequest = match parse_optional_action_body(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.decide_action(&action_id, false, &ctx.username, req.note.as_deref()) {
        Ok(action) => action_state_response(&kernel, action),
        Err(e) => error_response(e),
    }
}

async fn action_complete(
    State(app): State<AppState>,
    Path(action_id): Path<String>,
    body: Bytes,
) -> Response {
    let req: ActionCompleteRequest = match parse_action_body(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.complete_action(&action_id, req.success, req.error_code.as_deref()) {
        Ok(action) => action_state_response(&kernel, action),
        Err(e) => error_response(e),
    }
}

async fn action_execute(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(action_id): Path<String>,
    body: Bytes,
) -> Response {
    let _req: ActionExecuteRequest = match parse_optional_action_body(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.execute_action_reference(&action_id, &ctx.username) {
        Ok(action) => action_state_response(&kernel, action),
        Err(e) => error_response(e),
    }
}

async fn action_reverse(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(action_id): Path<String>,
    body: Bytes,
) -> Response {
    let req: ActionReverseRequest = match parse_action_body(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.reverse_action(&action_id, &ctx.username, &req.reason) {
        Ok(action) => action_state_response(&kernel, action),
        Err(e) => error_response(e),
    }
}

async fn action_freeze(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: ActionFreezeRequest = match parse_optional_action_body(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("用户急停");
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.freeze_actions(&ctx.username, reason) {
        Ok(status) => Json(json!({ "status": status })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn action_resume(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.resume_actions(&ctx.username) {
        Ok(status) => Json(json!({ "status": status })).into_response(),
        Err(e) => error_response(e),
    }
}

/// 事实日志只读筛选与分页：`/api/facts` 与 Electron 本地桥共用同一响应形状。
/// 顺序为最新在前；搜索匹配 type / seq / actor / payload JSON；`pageSize` 限制在 1–100。
fn query_facts_page(
    facts: &[hivepost_core::event_log::Fact],
    search: &str,
    kind: &str,
    page: u32,
    page_size: u32,
) -> Value {
    let query = search.trim().to_lowercase();
    let kind = kind.trim();
    let mut types: BTreeSet<String> = BTreeSet::new();
    let mut filtered = Vec::new();
    for fact in facts {
        types.insert(fact.kind.clone());
        if !kind.is_empty() && fact.kind != kind {
            continue;
        }
        if !query.is_empty() {
            let payload = serde_json::to_string(&fact.payload).unwrap_or_default();
            let haystack =
                format!("{} #{} {} {}", fact.kind, fact.seq, fact.actor, payload).to_lowercase();
            if !haystack.contains(&query) {
                continue;
            }
        }
        filtered.push(fact);
    }
    let page_size = page_size.clamp(1, 100);
    let filtered_total = filtered.len();
    let total_pages = if filtered_total == 0 {
        1
    } else {
        (filtered_total as u32).div_ceil(page_size)
    };
    let page = page.max(1).min(total_pages);
    let start = ((page - 1) * page_size) as usize;
    let items: Vec<_> = filtered
        .iter()
        .rev()
        .skip(start)
        .take(page_size as usize)
        .cloned()
        .collect();
    json!({
        "facts": items,
        "total": facts.len(),
        "filtered": filtered_total,
        "page": page,
        "pageSize": page_size,
        "totalPages": total_pages,
        "types": types.into_iter().collect::<Vec<_>>(),
    })
}

async fn get_facts(State(app): State<AppState>, Query(query): Query<FactsQuery>) -> Response {
    let facts = {
        let kernel = app.kernel.lock().expect("kernel mutex poisoned");
        match kernel.state() {
            Ok(state) => state.facts,
            Err(e) => return error_response(e),
        }
    };
    Json(query_facts_page(
        &facts,
        query.search.as_deref().unwrap_or(""),
        query.kind.as_deref().unwrap_or(""),
        query.page.unwrap_or(1),
        query.page_size.unwrap_or(25),
    ))
    .into_response()
}

async fn get_state(State(app): State<AppState>) -> Response {
    match app.kernel.try_lock() {
        Ok(kernel) => {
            let state = kernel.state();
            drop(kernel);
            match state {
                Ok(state) => {
                    store_state_snapshot(&app, &state);
                    let mut response = Json(state).into_response();
                    response
                        .headers_mut()
                        .insert("x-hivepost-state", HeaderValue::from_static("live"));
                    response
                }
                Err(e) => error_response(e),
            }
        }
        Err(TryLockError::WouldBlock) => {
            let snapshot = app
                .state_snapshot
                .read()
                .ok()
                .map(|guard| guard.clone())
                .unwrap_or(Value::Null);
            let mut response = Json(snapshot).into_response();
            response
                .headers_mut()
                .insert("x-hivepost-state", HeaderValue::from_static("snapshot"));
            response
        }
        Err(TryLockError::Poisoned(_)) => {
            error_response(KernelError::Validation("内核状态锁不可用".into()))
        }
    }
}

#[derive(Default, serde::Deserialize)]
struct StateRepairRequest {
    #[serde(default)]
    apply: bool,
}

async fn check_state(State(app): State<AppState>) -> Response {
    let report = {
        let kernel = app.kernel.lock().expect("kernel mutex poisoned");
        kernel.check_state()
    };
    Json(json!({ "report": report })).into_response()
}

async fn repair_state(State(app): State<AppState>, body: Bytes) -> Response {
    let req: StateRepairRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    let report = match kernel.repair_state(req.apply) {
        Ok(report) => report,
        Err(e) => return error_response(e),
    };
    let state = match kernel.state() {
        Ok(state) => state,
        Err(e) => return error_response(e),
    };
    Json(json!({ "report": report, "state": state })).into_response()
}

#[derive(Deserialize)]
struct SideloadPreviewRequest {
    path: String,
}

#[derive(Deserialize)]
struct UpdatePathRequest {
    path: String,
}

async fn update_from_path(
    State(app): State<AppState>,
    Json(req): Json<UpdatePathRequest>,
) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.stage_update_from_path(std::path::Path::new(req.path.trim())) {
            return error_response(e);
        }
    }
    state_json(&app)
}

#[derive(Deserialize)]
struct SideloadInstallRequest {
    path: String,
    #[serde(rename = "artifactSha256")]
    artifact_sha256: String,
    #[serde(default, rename = "developerMode")]
    developer_mode: bool,
    #[serde(default, rename = "highRiskConfirmed")]
    high_risk_confirmed: Vec<String>,
}

async fn sideload_preview(
    State(app): State<AppState>,
    Json(req): Json<SideloadPreviewRequest>,
) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.sideload_preview(std::path::Path::new(req.path.trim())) {
        Ok(preview) => Json(json!({ "preview": preview })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn sideload_install(
    State(app): State<AppState>,
    Json(req): Json<SideloadInstallRequest>,
) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.install_sideload(
            std::path::Path::new(req.path.trim()),
            &req.artifact_sha256,
            req.developer_mode,
            &req.high_risk_confirmed,
        ) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn install(State(app): State<AppState>, Json(req): Json<InstallRequest>) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.install(&req.source_id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn update_plugin(State(app): State<AppState>, Json(req): Json<InstallRequest>) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.update(&req.source_id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn confirm_update(State(app): State<AppState>, Path(id): Path<String>) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.confirm_update(&id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn discard_update(State(app): State<AppState>, Path(id): Path<String>) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.discard_update(&id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn enable(State(app): State<AppState>, Path(id): Path<String>) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.enable(&id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn disable(State(app): State<AppState>, Path(id): Path<String>) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.disable(&id, "user") {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn uninstall(State(app): State<AppState>, Path(id): Path<String>) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.uninstall(&id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn grant(
    State(app): State<AppState>,
    Path((id, permission)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let req: GrantRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let tier = match parse_tier(req.tier.as_deref()) {
        Ok(tier) => tier,
        Err(e) => return error_response(e),
    };
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.grant_with_tier(&id, &permission, tier) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn deny(
    State(app): State<AppState>,
    Path((id, permission)): Path<(String, String)>,
) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.deny(&id, &permission) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn request_permission(
    State(app): State<AppState>,
    Path((id, permission)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let req: RequestPermissionRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let initiated_by = req.initiated_by.unwrap_or_else(|| "plugin".to_string());
    let (result, state) = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        let result = match kernel.request_permission(&id, &permission, &initiated_by) {
            Ok(result) => result,
            Err(e) => return error_response(e),
        };
        let state = match kernel.state() {
            Ok(state) => state,
            Err(e) => return error_response(e),
        };
        (result, state)
    };
    Json(json!({ "result": result, "state": state })).into_response()
}

async fn revoke(
    State(app): State<AppState>,
    Path((id, permission)): Path<(String, String)>,
) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.revoke(&id, &permission) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn open_panel(State(app): State<AppState>, Path(id): Path<String>) -> Response {
    let result = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        kernel.open_panel_for_host(&id)
    };
    match result {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => error_response(e),
    }
}

async fn create_profile(
    State(app): State<AppState>,
    Json(req): Json<CreateProfileRequest>,
) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.create_profile(&req.name, req.id.as_deref()) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn profile_add_plugin(
    State(app): State<AppState>,
    Path((profile_id, plugin_id)): Path<(String, String)>,
) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.add_plugin_to_profile(&profile_id, &plugin_id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn profile_remove_plugin(
    State(app): State<AppState>,
    Path((profile_id, plugin_id)): Path<(String, String)>,
) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.remove_plugin_from_profile(&profile_id, &plugin_id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn run_engine_plugin(
    State(app): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<EngineRunRequest>,
) -> Response {
    let label = req.label.unwrap_or_else(|| "input.txt".to_string());
    let input = req.input;
    match run_blocking_kernel(app.clone(), move |kernel| {
        let result = kernel.run_engine(&id, &label, &input)?;
        let state = kernel.state()?;
        Ok((result, state))
    })
    .await
    {
        Ok((result, state)) => json_with_state(&app, &result, state),
        Err(response) => response,
    }
}

/// 带上下文口令运行应用插件的扩展点（Agent 侧注入；未注册时保持 fail-closed）。
pub type ContextAppRunner = fn(
    &mut Kernel,
    plugin_id: &str,
    input: &str,
    context_password: &str,
    user_id: &str,
) -> Result<hivepost_core::kernel::AppRunResult, KernelError>;
pub type ContextProfileAppRunner = fn(
    &mut Kernel,
    profile_id: &str,
    plugin_id: &str,
    input: &str,
    context_password: &str,
    user_id: &str,
) -> Result<hivepost_core::kernel::AppRunResult, KernelError>;

fn context_runners(
) -> &'static std::sync::Mutex<Option<(ContextAppRunner, ContextProfileAppRunner)>> {
    static RUNNERS: std::sync::OnceLock<
        std::sync::Mutex<Option<(ContextAppRunner, ContextProfileAppRunner)>>,
    > = std::sync::OnceLock::new();
    RUNNERS.get_or_init(|| std::sync::Mutex::new(None))
}

/// 注册带上下文口令的应用运行器（Agent 扩展注入；重复注册覆盖旧值）。
pub fn register_context_app_runners(app: ContextAppRunner, profile: ContextProfileAppRunner) {
    if let Ok(mut guard) = context_runners().lock() {
        *guard = Some((app, profile));
    }
}

fn context_app_runner() -> Option<ContextAppRunner> {
    context_runners().lock().ok().and_then(|g| g.map(|r| r.0))
}

fn context_profile_app_runner() -> Option<ContextProfileAppRunner> {
    context_runners().lock().ok().and_then(|g| g.map(|r| r.1))
}

async fn run_app_plugin(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<AppRunRequest>,
) -> Response {
    let username = ctx.username.clone();
    let password = req.context_password;
    let input = req.input;
    match run_blocking_kernel(app.clone(), move |kernel| {
        let result = match password.as_deref() {
            Some(password) => {
                let runner = context_app_runner().ok_or_else(|| {
                    KernelError::coded(
                        "domain.service-unavailable",
                        "未启用 Agent 上下文模块，带上下文口令的应用运行不可用",
                    )
                })?;
                runner(kernel, &id, &input, password, &username)?
            }
            None => kernel.run_app_as_user(&id, &input, &username)?,
        };
        let state = kernel.state()?;
        Ok((result, state))
    })
    .await
    {
        Ok((result, state)) => json_with_state(&app, &result, state),
        Err(response) => response,
    }
}

async fn run_profile_app_plugin(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path((profile_id, plugin_id)): Path<(String, String)>,
    Json(req): Json<AppRunRequest>,
) -> Response {
    let username = ctx.username.clone();
    let password = req.context_password;
    let input = req.input;
    match run_blocking_kernel(app.clone(), move |kernel| {
        let result = match password.as_deref() {
            Some(password) => {
                let runner = context_profile_app_runner().ok_or_else(|| {
                    KernelError::coded(
                        "domain.service-unavailable",
                        "未启用 Agent 上下文模块，带上下文口令的应用运行不可用",
                    )
                })?;
                runner(kernel, &profile_id, &plugin_id, &input, password, &username)?
            }
            None => {
                kernel.run_app_in_profile_as_user(&profile_id, &plugin_id, &input, &username)?
            }
        };
        let state = kernel.state()?;
        Ok((result, state))
    })
    .await
    {
        Ok((result, state)) => json_with_state(&app, &result, state),
        Err(response) => response,
    }
}

async fn run_profile_engine_plugin(
    State(app): State<AppState>,
    Path((profile_id, plugin_id)): Path<(String, String)>,
    Json(req): Json<EngineRunRequest>,
) -> Response {
    let label = req.label.unwrap_or_else(|| "input.txt".to_string());
    let input = req.input;
    match run_blocking_kernel(app.clone(), move |kernel| {
        let result = kernel.run_engine_in_profile(&profile_id, &plugin_id, &label, &input)?;
        let state = kernel.state()?;
        Ok((result, state))
    })
    .await
    {
        Ok((result, state)) => json_with_state(&app, &result, state),
        Err(response) => response,
    }
}
async fn apply_bundle(State(app): State<AppState>, Path(id): Path<String>) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.apply_bundle(&id) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn add_patch(
    State(app): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<AddPatchRequest>,
) -> Response {
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.add_patch(&id, req.label.as_deref().unwrap_or(""), req.rows) {
            return error_response(e);
        }
    }
    state_json(&app)
}

async fn vault_create(State(app): State<AppState>, Json(req): Json<VaultInitRequest>) -> Response {
    let (result, state) = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        let result = match kernel.vault_initialize(&req.password) {
            Ok(result) => result,
            Err(e) => return error_response(e),
        };
        let state = match kernel.state() {
            Ok(state) => state,
            Err(e) => return error_response(e),
        };
        (result, state)
    };
    Json(json!({ "result": result, "state": state })).into_response()
}

async fn vault_unlock(State(app): State<AppState>, Json(req): Json<VaultInitRequest>) -> Response {
    let (unlocked, state) = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        let unlocked = match kernel.vault_unlock(&req.password) {
            Ok(unlocked) => unlocked,
            Err(e) => return error_response(e),
        };
        let state = match kernel.state() {
            Ok(state) => state,
            Err(e) => return error_response(e),
        };
        (unlocked, state)
    };
    Json(json!({
        "result": { "unlocked": true, "via": unlocked.via },
        "state": state,
    }))
    .into_response()
}

async fn vault_lock(State(app): State<AppState>) -> Response {
    let state = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        let _ = kernel.vault_lock();
        match kernel.state() {
            Ok(state) => state,
            Err(e) => return error_response(e),
        }
    };
    Json(json!({ "locked": true, "state": state })).into_response()
}

async fn vault_set_keeper(
    State(app): State<AppState>,
    Json(req): Json<VaultKeeperRequest>,
) -> Response {
    let (result, state) = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        let result = match kernel.vault_set_keeper(&req.password, &req.name) {
            Ok(result) => result,
            Err(e) => return error_response(e),
        };
        let state = match kernel.state() {
            Ok(state) => state,
            Err(e) => return error_response(e),
        };
        (result, state)
    };
    Json(json!({ "result": result, "state": state })).into_response()
}

async fn vault_confirm_keeper(State(app): State<AppState>) -> Response {
    let (result, state) = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        let result = match kernel.vault_confirm_keeper() {
            Ok(result) => result,
            Err(e) => return error_response(e),
        };
        let state = match kernel.state() {
            Ok(state) => state,
            Err(e) => return error_response(e),
        };
        (result, state)
    };
    Json(json!({ "result": result, "state": state })).into_response()
}

async fn vault_recover(
    State(app): State<AppState>,
    Json(req): Json<VaultRecoverRequest>,
) -> Response {
    let (unlocked, state) = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        let inputs = hivepost_core::vault::RecoveryInputs {
            password: req.password.as_deref(),
            recovery_code: req.recovery_code.as_deref(),
            keeper_code: req.keeper_code.as_deref(),
        };
        let unlocked = match kernel.vault_recover(&inputs) {
            Ok(unlocked) => unlocked,
            Err(e) => return error_response(e),
        };
        let state = match kernel.state() {
            Ok(state) => state,
            Err(e) => return error_response(e),
        };
        (unlocked, state)
    };
    Json(json!({
        "result": { "unlocked": true, "via": unlocked.via },
        "state": state,
    }))
    .into_response()
}

// ───────────── 云恢复与主设备提升（ADR 0092） ─────────────

async fn recovery_status_get(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.recovery_status() {
        Ok(status) => Json(status).into_response(),
        Err(e) => error_response(e),
    }
}

async fn recovery_data_only_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: RecoveryDataRequest = match parse_optional_json(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "escrow.shape",
                "恢复请求不是合法 JSON 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        let inputs = hivepost_core::vault::RecoveryInputs {
            password: request.password.as_deref(),
            recovery_code: request.recovery_code.as_deref(),
            keeper_code: request.keeper_code.as_deref(),
        };
        let result = kernel.recovery_data_only(&inputs)?;
        let state = kernel.state()?;
        Ok((result, state))
    })
    .await
    {
        Ok((result, state)) => Json(json!({ "result": result, "state": state })).into_response(),
        Err(resp) => resp,
    }
}

async fn recovery_promote_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: RecoveryPromoteRequest = match parse_optional_json(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "sync.promotion",
                "主设备提升请求不是合法 JSON 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        let result = kernel.recovery_promote_primary(request.confirm, request.reason.as_deref())?;
        let state = kernel.state()?;
        Ok((result, state))
    })
    .await
    {
        Ok((result, state)) => Json(json!({ "result": result, "state": state })).into_response(),
        Err(resp) => resp,
    }
}

async fn commit_layout(
    State(app): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<CommitLayoutRequest>,
) -> Response {
    let layout: hivepost_core::layout::Layout = match serde_json::from_value(req.layout) {
        Ok(layout) => layout,
        Err(e) => {
            return error_response(KernelError::Validation(format!(
                "布局不是合法 JSON 或含未知字段：{e}"
            )))
        }
    };
    {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        if let Err(e) = kernel.commit_layout(&id, layout) {
            return error_response(e);
        }
    }
    state_json(&app)
}

/// 只校验布局草稿、不写事实：给编辑器预览用；最终保存仍走 commit_layout。
async fn validate_layout(
    State(app): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let req: CommitLayoutRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => {
            return Json(json!({ "valid": false, "error": e.to_string() })).into_response();
        }
    };
    let layout: hivepost_core::layout::Layout = match serde_json::from_value(req.layout) {
        Ok(layout) => layout,
        Err(e) => {
            return Json(json!({
                "valid": false,
                "error": format!("布局不是合法 JSON 或含未知字段：{e}"),
            }))
            .into_response();
        }
    };
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.validate_layout(&id, &layout) {
        Ok(()) => Json(json!({ "valid": true })).into_response(),
        Err(KernelError::NotFound(message)) => error_response(KernelError::NotFound(message)),
        Err(KernelError::Validation(message)) | Err(KernelError::NotAllowed(message)) => {
            Json(json!({ "valid": false, "error": message })).into_response()
        }
        Err(e) => error_response(e),
    }
}

/// 共享 HTTP API 路由（工作台宿主与服务器宿主共用同一份入口）。
async fn capabilities_catalog(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.capability_catalog() {
        Ok(catalog) => Json(catalog).into_response(),
        Err(e) => error_response(e),
    }
}

async fn list_capability_invocations_api(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.list_capability_invocations() {
        Ok(invocations) => Json(json!({ "invocations": invocations })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn capability_invocation_detail_api(
    State(app): State<AppState>,
    Path(invocation_id): Path<String>,
) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.capability_invocation_detail(&invocation_id) {
        Ok(detail) => Json(detail).into_response(),
        Err(e) => error_response(e),
    }
}

async fn request_capability_api(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: CapabilityInvokeRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(e) => {
            return error_response(KernelError::coded(
                "capability.shape",
                format!("请求体不是合法 JSON、缺少必填字段或含未知字段：{e}"),
            ));
        }
    };
    let source = match hivepost_core::capability::parse_caller_source(req.source.as_deref()) {
        Ok(source) => source,
        Err(e) => return error_response(e),
    };
    let client = req
        .client
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("http")
        .to_string();
    let request = hivepost_core::capability::CapabilityInvocationRequest {
        plugin_id: req.plugin_id,
        action_id: req.action_id,
        input: req.input,
        caller: hivepost_core::capability::CapabilityCaller {
            user_id: ctx.username.clone(),
            client,
            source,
        },
        reason: req.reason,
        ttl_ms: req.ttl_ms,
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.request_capability(request) {
        Ok(invocation) => Json(json!({ "invocation": invocation })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn capability_invocation_approve(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(invocation_id): Path<String>,
    body: Bytes,
) -> Response {
    let req: CapabilityDecisionRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.decide_capability_invocation(
        &invocation_id,
        true,
        &ctx.username,
        req.note.as_deref(),
    ) {
        Ok(invocation) => Json(json!({ "invocation": invocation })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn capability_invocation_deny(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(invocation_id): Path<String>,
    body: Bytes,
) -> Response {
    let req: CapabilityDecisionRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.decide_capability_invocation(
        &invocation_id,
        false,
        &ctx.username,
        req.note.as_deref(),
    ) {
        Ok(invocation) => Json(json!({ "invocation": invocation })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn capability_invocation_execute(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(invocation_id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(e) = parse_optional_json::<ActionExecuteRequest>(&body) {
        return error_response(e);
    }
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.execute_capability_invocation(&invocation_id, &ctx.username) {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(e),
    }
}

async fn mcp_endpoint(State(app): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let message: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return Json(hivepost_core::mcp::error_response(
                Value::Null,
                -32700,
                "Parse error：请求体不是合法 JSON",
            ))
            .into_response();
        }
    };
    let wait_ms = headers
        .get("x-hivepost-wait-ms")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map(|value| value.min(300_000))
        .unwrap_or(30_000);
    let caller = hivepost_core::capability::CapabilityCaller {
        user_id: "mcp-client".to_string(),
        client: "mcp".to_string(),
        source: hivepost_core::action::ActionSource::Model,
    };
    let reply = {
        let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
        hivepost_core::mcp::handle_message(&mut kernel, &message, &caller)
    };
    match reply {
        hivepost_core::mcp::McpReply::None => StatusCode::ACCEPTED.into_response(),
        hivepost_core::mcp::McpReply::Json(value) => Json(value).into_response(),
        hivepost_core::mcp::McpReply::Pending { id, invocation_id } => {
            let started = std::time::Instant::now();
            loop {
                let invocation = {
                    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
                    kernel.capability_invocation(&invocation_id).ok()
                };
                let Some(invocation) = invocation else {
                    return Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": hivepost_core::mcp::tool_result_error(
                            "capability.not-found",
                            "能力调用记录不存在",
                        ),
                    }))
                    .into_response();
                };
                match invocation.status {
                    hivepost_core::capability::CapabilityInvocationStatus::PendingConfirmation => {
                        if started.elapsed().as_millis() as u64 >= wait_ms {
                            return Json(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": hivepost_core::mcp::tool_result_pending(&invocation),
                            }))
                            .into_response();
                        }
                    }
                    hivepost_core::capability::CapabilityInvocationStatus::Approved => {
                        let executed = {
                            let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
                            kernel.execute_capability_invocation(&invocation_id, "mcp")
                        };
                        let result = match executed {
                            Ok(outcome) => hivepost_core::mcp::tool_result_executed(
                                &outcome.invocation,
                                outcome.output,
                            ),
                            Err(e) => hivepost_core::mcp::tool_result_kernel_error(&e),
                        };
                        return Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                            .into_response();
                    }
                    hivepost_core::capability::CapabilityInvocationStatus::Denied => {
                        let result = hivepost_core::mcp::tool_result_denied(&invocation);
                        return Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                            .into_response();
                    }
                    hivepost_core::capability::CapabilityInvocationStatus::Executed => {
                        let output = {
                            let kernel = app.kernel.lock().expect("kernel mutex poisoned");
                            kernel.read_capability_output(&invocation_id).ok().flatten()
                        };
                        let result = hivepost_core::mcp::tool_result_executed(&invocation, output);
                        return Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                            .into_response();
                    }
                    hivepost_core::capability::CapabilityInvocationStatus::Failed => {
                        let result = hivepost_core::mcp::tool_result_failed(&invocation);
                        return Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                            .into_response();
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            }
        }
    }
}

async fn registry_snapshot_api(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.registry_snapshot() {
        Ok(snapshot) => Json(snapshot).into_response(),
        Err(e) => error_response(e),
    }
}

async fn registry_sync_status_api(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    Json(kernel.registry_sync_status()).into_response()
}

/// 手动触发一次签名信封同步（仅用宿主启动时配置的同步地址，不接受请求体 URL，防 SSRF）。
async fn registry_sync_now_api(State(app): State<AppState>) -> Response {
    let url = {
        let kernel = app.kernel.lock().expect("kernel mutex poisoned");
        kernel.registry_sync_config().map(|(url, _)| url)
    };
    let Some(url) = url else {
        return error_response(KernelError::coded(
            "registry.sync-unconfigured",
            "未配置自动同步地址（--registry-sync-url / HIVEPOST_REGISTRY_SYNC_URL）",
        ));
    };
    let kernel_arc = app.kernel.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut kernel = kernel_arc.lock().expect("kernel mutex poisoned");
        let outcome = kernel.sync_registry_from_url(Some(&url), None)?;
        let status = kernel.registry_sync_status();
        Ok::<_, KernelError>(json!({ "outcome": outcome, "status": status }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(e)) => error_response(e),
        Err(e) => error_response(KernelError::Validation(format!(
            "注册表同步任务执行失败：{e}"
        ))),
    }
}

/// 公开只读分发当前注册表签名信封（需宿主以 `--registry-envelope` / `HIVEPOST_REGISTRY_ENVELOPE` 配置文件）。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistryAnchorRequest {
    #[serde(default)]
    publisher_id: Option<String>,
    key_fingerprint: String,
    reason: String,
}

/// 受控换锚（ADR 0076 / 信任重置）：需人工确认新发布者与公钥指纹后，从已配置同步地址拉取信封并换锚。
async fn registry_adopt_anchor_api(State(app): State<AppState>, body: Bytes) -> Response {
    let req: RegistryAnchorRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(e) => {
            return error_response(KernelError::coded(
                "registry.anchor-invalid",
                format!("换锚请求体不是合法 JSON、缺少必填字段或含未知字段：{e}"),
            ))
        }
    };
    let publisher_id = req.publisher_id.unwrap_or_default().trim().to_string();
    let key_fingerprint = req.key_fingerprint.trim().to_string();
    let reason = req.reason.trim().to_string();
    if publisher_id.is_empty() {
        return error_response(KernelError::coded(
            "registry.anchor-invalid",
            "受控换锚缺少 publisherId（新锚发布者）",
        ));
    }
    if key_fingerprint.is_empty() {
        return error_response(KernelError::coded(
            "registry.anchor-invalid",
            "受控换锚缺少 keyFingerprint（新锚公钥指纹）",
        ));
    }
    let kernel_arc = app.kernel.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut kernel = kernel_arc.lock().expect("kernel mutex poisoned");
        let outcome = kernel.adopt_registry_anchor_from_url(
            &publisher_id,
            &key_fingerprint,
            &reason,
            None,
        )?;
        let status = kernel.registry_sync_status();
        Ok::<_, KernelError>(json!({ "outcome": outcome, "status": status }))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(e)) => error_response(e),
        Err(e) => error_response(KernelError::Validation(format!(
            "受控换锚任务执行失败：{e}"
        ))),
    }
}

async fn registry_envelope_api(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.registry_envelope_document() {
        Ok(document) => Json(document).into_response(),
        Err(e) => error_response(e),
    }
}

async fn list_reviews_api(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.list_reviews() {
        Ok(submissions) => Json(json!({ "submissions": submissions })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn submit_review_api(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: ReviewSubmitRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(e) => {
            return error_response(KernelError::coded(
                "review.shape",
                format!("请求体不是合法 JSON、缺少必填字段或含未知字段：{e}"),
            ));
        }
    };
    let path = req.path.trim().to_string();
    if path.is_empty() {
        return error_response(KernelError::coded(
            "review.shape",
            "提交路径不能为空（需要插件包目录的绝对路径或相对宿主工作目录的路径）",
        ));
    }
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.submit_review(
        std::path::Path::new(&path),
        &ctx.username,
        req.note.as_deref(),
    ) {
        Ok(submission) => Json(json!({ "submission": submission })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn review_approve(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(submission_id): Path<String>,
    body: Bytes,
) -> Response {
    let req: CapabilityDecisionRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.decide_review(&submission_id, true, &ctx.username, req.note.as_deref()) {
        Ok(submission) => Json(json!({ "submission": submission })).into_response(),
        Err(e) => error_response(e),
    }
}

async fn review_reject(
    State(app): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(submission_id): Path<String>,
    body: Bytes,
) -> Response {
    let req: CapabilityDecisionRequest = match parse_optional_json(&body) {
        Ok(req) => req,
        Err(e) => return error_response(e),
    };
    let mut kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.decide_review(&submission_id, false, &ctx.username, req.note.as_deref()) {
        Ok(submission) => Json(json!({ "submission": submission })).into_response(),
        Err(e) => error_response(e),
    }
}

// ───────────── 产品壳「同步与设备」面板（ADR 0091） ─────────────

fn api_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn sync_status_get(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.sync_panel_status() {
        Ok(status) => Json(status).into_response(),
        Err(e) => error_response(e),
    }
}

async fn sync_init_post(State(app): State<AppState>) -> Response {
    match run_blocking_kernel(app, |kernel| kernel.sync_panel_init_primary()).await {
        Ok(view) => Json(json!({ "result": view })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncRevokeRequest {
    device_id: String,
    #[serde(default)]
    reason: Option<String>,
}

async fn sync_revoke_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: SyncRevokeRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "sync.device",
                "同步撤销请求不是合法 JSON、缺少 deviceId 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        kernel.sync_panel_revoke_device(&request.device_id, request.reason.as_deref())
    })
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(resp) => resp,
    }
}

// ───────────── 自托管 HTTP 同步中继（ADR 0090） ─────────────

fn relay_error_response(err: KernelError) -> Response {
    let code = err.code().unwrap_or("sync.transport");
    let status = match code {
        "sync.relay-disabled" => StatusCode::NOT_FOUND,
        "sync.relay-loopback" | "sync.relay.forbidden" => StatusCode::FORBIDDEN,
        "sync.relay.auth" => StatusCode::UNAUTHORIZED,
        "sync.relay.envelope" => StatusCode::BAD_REQUEST,
        "sync.relay.replay" => StatusCode::CONFLICT,
        "sync.relay.too-large" => StatusCode::PAYLOAD_TOO_LARGE,
        "sync.relay.mailbox-full" | "sync.relay.rate-limited" => StatusCode::TOO_MANY_REQUESTS,
        "sync.relay.storage" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let message = match err {
        KernelError::Coded { message, .. } => message,
        other => other.to_string(),
    };
    (status, Json(json!({ "error": message, "code": code }))).into_response()
}

fn relay_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn relay_request_meta<'a>(
    method: &'a str,
    path: &'a str,
    mailbox: &'a str,
    loopback: bool,
    headers: &'a HeaderMap,
    now: u64,
) -> hivepost_core::sync_relay::RelayRequestMeta<'a> {
    hivepost_core::sync_relay::RelayRequestMeta {
        method,
        path,
        mailbox,
        loopback,
        now_ms: now,
        token: relay_header(headers, "x-hivepost-relay-token"),
        device_id: relay_header(headers, "x-hivepost-device"),
        public_key: relay_header(headers, "x-hivepost-public-key"),
        timestamp: relay_header(headers, "x-hivepost-timestamp"),
        nonce: relay_header(headers, "x-hivepost-nonce"),
        signature: relay_header(headers, "x-hivepost-signature"),
    }
}

async fn sync_relay_put(
    State(app): State<AppState>,
    Extension(peer): Extension<PeerInfo>,
    Path(mailbox): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(runtime) = app.sync_relay.clone() else {
        return relay_error_response(KernelError::coded("sync.relay-disabled", "同步中继未启用"));
    };
    let path = format!("/api/sync/relay/mailboxes/{mailbox}");
    let now = api_now_ms();
    let meta = relay_request_meta("PUT", &path, &mailbox, peer.loopback, &headers, now);
    match runtime.put(&meta, body.to_vec()) {
        Ok(response) => Json(response).into_response(),
        Err(err) => relay_error_response(err),
    }
}

async fn sync_relay_take(
    State(app): State<AppState>,
    Extension(peer): Extension<PeerInfo>,
    Path(mailbox): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(runtime) = app.sync_relay.clone() else {
        return relay_error_response(KernelError::coded("sync.relay-disabled", "同步中继未启用"));
    };
    let path = format!("/api/sync/relay/mailboxes/{mailbox}");
    let now = api_now_ms();
    let meta = relay_request_meta("GET", &path, &mailbox, peer.loopback, &headers, now);
    match runtime.take(&meta) {
        Ok(response) => Json(response).into_response(),
        Err(err) => relay_error_response(err),
    }
}

// ───────────── 桌面端同步中继配置与配对/收发面板入口（ADR 0094）─────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncRelayConfigRequest {
    base_url: String,
    token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncRelayApproveRequest {
    enrollment: hivepost_core::sync::SyncEnrollment,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncRelayAcceptRequest {
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncRelaySendRequest {
    peer_device_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncRelayReceiveRequest {
    from_peer_device_id: String,
}

fn sanitized_sync_accept_result(result: &hivepost_core::sync::SyncAcceptResult) -> Value {
    result.public_json()
}

async fn sync_relay_config_get(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.sync_panel_relay_status() {
        Ok(view) => Json(view).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_relay_config_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: SyncRelayConfigRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "sync.relay-config",
                "同步中继配置请求不是合法 JSON、缺少 baseUrl/token 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        kernel.sync_panel_relay_configure(&request.base_url, &request.token)
    })
    .await
    {
        Ok(view) => Json(view).into_response(),
        Err(resp) => resp,
    }
}

async fn sync_relay_clear_post(State(app): State<AppState>) -> Response {
    match run_blocking_kernel(app, |kernel| kernel.sync_panel_relay_clear()).await {
        Ok(view) => Json(view).into_response(),
        Err(resp) => resp,
    }
}

async fn sync_replica_begin_post(State(app): State<AppState>) -> Response {
    match run_blocking_kernel(app, |kernel| kernel.sync_panel_replica_begin()).await {
        Ok(enrollment) => Json(enrollment).into_response(),
        Err(resp) => resp,
    }
}

async fn sync_relay_approve_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: SyncRelayApproveRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "sync.enrollment",
                "批准新设备请求不是合法 JSON、缺少 enrollment 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        kernel.sync_panel_relay_approve(&request.enrollment)
    })
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(resp) => resp,
    }
}

async fn sync_relay_accept_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: SyncRelayAcceptRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "sync.admission",
                "接收准入请求不是合法 JSON、缺少 password 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        kernel.sync_panel_relay_accept(&request.password)
    })
    .await
    {
        Ok(result) => Json(sanitized_sync_accept_result(&result)).into_response(),
        Err(resp) => resp,
    }
}

async fn sync_relay_send_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: SyncRelaySendRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "sync.device",
                "经中继发送请求不是合法 JSON、缺少 peerDeviceId 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        kernel.sync_panel_relay_send(&request.peer_device_id)
    })
    .await
    {
        Ok(receipt) => Json(receipt).into_response(),
        Err(resp) => resp,
    }
}

async fn sync_relay_receive_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: SyncRelayReceiveRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "sync.device",
                "经中继接收请求不是合法 JSON、缺少 fromPeerDeviceId 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        kernel.sync_panel_relay_receive(&request.from_peer_device_id)
    })
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(resp) => resp,
    }
}

// ───────────── 同步控制通知发件箱（ADR 0097）─────────────

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncOutboxRetryRequest {
    #[serde(default)]
    due_only: bool,
}

async fn sync_outbox_get(State(app): State<AppState>) -> Response {
    let kernel = app.kernel.lock().expect("kernel mutex poisoned");
    match kernel.sync_panel_outbox_status() {
        Ok(view) => Json(view).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_outbox_retry_post(State(app): State<AppState>, body: Bytes) -> Response {
    let request: SyncOutboxRetryRequest = match parse_optional_json(&body) {
        Ok(value) => value,
        Err(_) => {
            return error_response(KernelError::coded(
                "sync.outbox",
                "同步发件箱重试请求不是合法 JSON 或含未知字段",
            ))
        }
    };
    match run_blocking_kernel(app, move |kernel| {
        kernel.sync_panel_outbox_retry(request.due_only)
    })
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(resp) => resp,
    }
}

// ───────────── 壳/宿主层主题接口（F4）─────────────

pub fn kernel_data_dir(app: &AppState) -> Result<std::path::PathBuf, Response> {
    let kernel = app
        .kernel
        .lock()
        .map_err(|_| error_response(KernelError::Validation("内核状态锁不可用".into())))?;
    Ok(kernel.extension_data_dir().to_path_buf())
}

/// 应用中心目录（F6）：壳/宿主按清单装配的应用列表，不含宿主路径。
async fn apps_get() -> Response {
    match crate::app_manifest::apps_view() {
        Ok(view) => Json(view).into_response(),
        Err(e) => error_response(e),
    }
}

async fn themes_get(State(app): State<AppState>) -> Response {
    let data_dir = match kernel_data_dir(&app) {
        Ok(dir) => dir,
        Err(resp) => return resp,
    };
    match crate::theme::theme_view(&data_dir) {
        Ok(view) => Json(view).into_response(),
        Err(e) => error_response(e),
    }
}

async fn theme_activate(
    State(app): State<AppState>,
    Json(req): Json<ThemeActiveRequest>,
) -> Response {
    let data_dir = match kernel_data_dir(&app) {
        Ok(dir) => dir,
        Err(resp) => return resp,
    };
    match crate::theme::set_active_theme(&data_dir, &req.theme_id) {
        Ok(view) => Json(view).into_response(),
        Err(e) => error_response(e),
    }
}

async fn theme_settings(
    State(app): State<AppState>,
    Json(req): Json<ThemeSettingsRequest>,
) -> Response {
    let data_dir = match kernel_data_dir(&app) {
        Ok(dir) => dir,
        Err(resp) => return resp,
    };
    match crate::theme::set_theme_settings(&data_dir, &req.theme_id, &req.values) {
        Ok(view) => Json(view).into_response(),
        Err(e) => error_response(e),
    }
}

pub fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/api/auth/me", get(auth_me))
        .route("/api/auth/setup", post(auth_setup))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{username}/role", post(set_user_role))
        .route("/api/users/{username}/password", post(set_user_password))
        .route("/api/users/{username}/disabled", post(set_user_disabled))
        .route("/api/users/{username}/delete", post(delete_user))
        .route("/api/state", get(get_state))
        .route("/api/themes", get(themes_get))
        .route("/api/apps", get(apps_get))
        .route("/api/themes/active", post(theme_activate))
        .route("/api/themes/settings", post(theme_settings))
        .route("/api/host/state/check", get(check_state))
        .route("/api/host/state/repair", post(repair_state))
        .route("/api/facts", get(get_facts))
        .route("/api/plugins/install", post(install))
        .route("/api/sideload/preview", post(sideload_preview))
        .route("/api/sideload/install", post(sideload_install))
        .route("/api/plugins/update", post(update_plugin))
        .route("/api/plugins/update-path", post(update_from_path))
        .route("/api/plugins/{id}/update/confirm", post(confirm_update))
        .route("/api/plugins/{id}/update/discard", post(discard_update))
        .route("/api/plugins/{id}/enable", post(enable))
        .route("/api/plugins/{id}/disable", post(disable))
        .route("/api/plugins/{id}/uninstall", post(uninstall))
        .route(
            "/api/plugins/{id}/permissions/{permission}/grant",
            post(grant),
        )
        .route(
            "/api/plugins/{id}/permissions/{permission}/revoke",
            post(revoke),
        )
        .route(
            "/api/plugins/{id}/permissions/{permission}/deny",
            post(deny),
        )
        .route(
            "/api/plugins/{id}/permissions/{permission}/request",
            post(request_permission),
        )
        .route("/api/plugins/{id}/open", post(open_panel))
        .route("/api/plugins/{id}/engine/run", post(run_engine_plugin))
        .route("/api/plugins/{id}/app/run", post(run_app_plugin))
        .route("/api/profiles", post(create_profile))
        .route(
            "/api/profiles/{id}/plugins/{plugin_id}/add",
            post(profile_add_plugin),
        )
        .route(
            "/api/profiles/{id}/plugins/{plugin_id}/remove",
            post(profile_remove_plugin),
        )
        .route("/api/profiles/{id}/patches", post(add_patch))
        .route("/api/profiles/{id}/layout", post(commit_layout))
        .route("/api/profiles/{id}/layout/validate", post(validate_layout))
        .route(
            "/api/profiles/{id}/plugins/{plugin_id}/app/run",
            post(run_profile_app_plugin),
        )
        .route(
            "/api/profiles/{id}/plugins/{plugin_id}/engine/run",
            post(run_profile_engine_plugin),
        )
        .route("/api/bundles/{id}/apply", post(apply_bundle))
        .route("/api/vault/create", post(vault_create))
        .route("/api/vault/unlock", post(vault_unlock))
        .route("/api/vault/lock", post(vault_lock))
        .route("/api/vault/keeper", post(vault_set_keeper))
        .route("/api/vault/keeper/confirm", post(vault_confirm_keeper))
        .route("/api/vault/recover", post(vault_recover))
        .route("/api/vault/recovery/status", get(recovery_status_get))
        .route(
            "/api/vault/recovery/data-only",
            post(recovery_data_only_post),
        )
        .route("/api/vault/recovery/promote", post(recovery_promote_post))
        .route("/api/jobs", get(list_jobs))
        .route("/api/jobs/{plugin_id}/{job_id}/grant", post(job_grant))
        .route("/api/jobs/{plugin_id}/{job_id}/revoke", post(job_revoke))
        .route("/api/jobs/{plugin_id}/{job_id}/pause", post(job_pause))
        .route("/api/jobs/{plugin_id}/{job_id}/resume", post(job_resume))
        .route("/api/actions", get(list_actions))
        .route("/api/actions/request", post(action_request_api))
        .route("/api/actions/freeze", post(action_freeze))
        .route("/api/actions/resume", post(action_resume))
        .route("/api/actions/{action_id}/approve", post(action_approve))
        .route("/api/actions/{action_id}/deny", post(action_deny))
        .route("/api/actions/{action_id}/complete", post(action_complete))
        .route("/api/actions/{action_id}/execute", post(action_execute))
        .route("/api/actions/{action_id}/reverse", post(action_reverse))
        .route("/api/capabilities", get(capabilities_catalog))
        .route("/api/capabilities/request", post(request_capability_api))
        .route(
            "/api/capabilities/invocations",
            get(list_capability_invocations_api),
        )
        .route(
            "/api/capabilities/invocations/{invocation_id}",
            get(capability_invocation_detail_api),
        )
        .route(
            "/api/capabilities/invocations/{invocation_id}/approve",
            post(capability_invocation_approve),
        )
        .route(
            "/api/capabilities/invocations/{invocation_id}/deny",
            post(capability_invocation_deny),
        )
        .route(
            "/api/capabilities/invocations/{invocation_id}/execute",
            post(capability_invocation_execute),
        )
        .route("/mcp", post(mcp_endpoint))
        .route("/api/registry", get(registry_snapshot_api))
        .route("/api/registry/envelope", get(registry_envelope_api))
        .route(
            "/api/registry/sync",
            get(registry_sync_status_api).post(registry_sync_now_api),
        )
        .route("/api/registry/anchor", post(registry_adopt_anchor_api))
        .route(
            "/api/reviews",
            get(list_reviews_api).post(submit_review_api),
        )
        .route("/api/reviews/{submission_id}/approve", post(review_approve))
        .route("/api/reviews/{submission_id}/reject", post(review_reject))
        .route("/api/sync/status", get(sync_status_get))
        .route("/api/sync/init", post(sync_init_post))
        .route("/api/sync/revoke", post(sync_revoke_post))
        .route(
            "/api/sync/relay-config",
            get(sync_relay_config_get).post(sync_relay_config_post),
        )
        .route("/api/sync/relay-config/clear", post(sync_relay_clear_post))
        .route("/api/sync/replica-begin", post(sync_replica_begin_post))
        .route("/api/sync/relay-approve", post(sync_relay_approve_post))
        .route("/api/sync/relay-accept", post(sync_relay_accept_post))
        .route("/api/sync/relay-send", post(sync_relay_send_post))
        .route("/api/sync/relay-receive", post(sync_relay_receive_post))
        .route("/api/sync/outbox", get(sync_outbox_get))
        .route("/api/sync/outbox/retry", post(sync_outbox_retry_post))
        .route(
            "/api/sync/relay/mailboxes/{device_id}",
            get(sync_relay_take)
                .put(sync_relay_put)
                .layer(DefaultBodyLimit::max(
                    hivepost_core::sync_relay::RELAY_ENVELOPE_HARD_LIMIT_BYTES,
                )),
        )
}

/// 给路由挂上 Host/Origin 守卫、登录鉴权与共享状态。
pub fn guarded(routes: Router<AppState>, state: AppState) -> Router {
    routes
        .layer(middleware::from_fn_with_state(state.clone(), auth_guard))
        .layer(middleware::from_fn_with_state(state.clone(), request_guard))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_snapshot_is_public_get_and_reviews_need_management() {
        assert!(is_public_route(&Method::GET, "/api/registry"));
        assert!(!is_public_route(&Method::POST, "/api/registry"));
        assert!(is_public_route(&Method::GET, "/api/registry/envelope"));
        assert!(!is_public_route(&Method::POST, "/api/registry/envelope"));
        assert!(!is_public_route(&Method::GET, "/api/registry/sync"));
        assert!(!is_public_route(&Method::POST, "/api/registry/sync"));
        assert_eq!(
            required_capabilities(&Method::GET, "/api/registry/sync"),
            vec!["view_console"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/registry/sync"),
            vec!["manage_plugins"]
        );
        assert!(!is_public_route(&Method::POST, "/api/registry/anchor"));
        assert_eq!(
            required_capabilities(&Method::POST, "/api/registry/anchor"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::GET, "/api/reviews"),
            vec!["view_console"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/reviews"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/reviews/sub-000001/approve"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/reviews/sub-000001/reject"),
            vec!["manage_plugins"]
        );
    }

    #[test]
    fn host_and_origin_guard_blocks_dns_rebinding() {
        let hosts = allowed_hosts_for("127.0.0.1", 4317);
        assert!(host_header_allowed(Some("127.0.0.1:4317"), &hosts));
        assert!(host_header_allowed(Some("localhost:4317"), &hosts));
        assert!(!host_header_allowed(Some("evil.example:4317"), &hosts));
        assert!(!host_header_allowed(None, &hosts));
        assert!(origin_allowed(None, &hosts));
        assert!(origin_allowed(Some("http://127.0.0.1:4317"), &hosts));
        assert!(!origin_allowed(Some("http://evil.example"), &hosts));
        assert!(!origin_allowed(Some("null"), &hosts));
    }

    #[test]
    fn vault_routes_require_vault_capabilities() {
        assert_eq!(
            required_capabilities(&Method::POST, "/api/vault/lock"),
            vec!["manage_vault"]
        );
        assert_eq!(
            required_capabilities(&Method::GET, "/api/vault/recovery/status"),
            vec!["view_vault"]
        );
    }

    #[test]
    fn grant_body_accepts_optional_tier() {
        let empty: GrantRequest = parse_optional_json(&Bytes::new()).unwrap();
        assert!(empty.tier.is_none());
        let req: GrantRequest =
            parse_optional_json(&Bytes::from_static(br#"{"tier":"once"}"#)).unwrap();
        assert_eq!(
            parse_tier(req.tier.as_deref()).unwrap(),
            Some(PermissionTier::Once)
        );
        assert_eq!(
            parse_tier(Some("permanent")).unwrap(),
            Some(PermissionTier::Permanent)
        );
        assert!(parse_tier(Some("forever")).is_err());
    }

    fn sample_fact(
        seq: u64,
        kind: &str,
        actor: &str,
        payload: Value,
    ) -> hivepost_core::event_log::Fact {
        hivepost_core::event_log::Fact {
            seq,
            id: format!("f{seq}"),
            kind: kind.to_string(),
            time_ms: 1000 + seq,
            actor: actor.to_string(),
            payload,
            prev: "0".repeat(64),
            hash: "0".repeat(64),
        }
    }

    #[test]
    fn facts_query_filters_paginates_and_lists_types() {
        let facts = vec![
            sample_fact(
                1,
                "plugin.installed",
                "user",
                json!({"pluginId":"demo-plugin"}),
            ),
            sample_fact(2, "layout.committed", "user", json!({"name":"首页"})),
            sample_fact(
                3,
                "plugin.enabled",
                "host",
                json!({"pluginId":"demo-plugin"}),
            ),
            sample_fact(4, "layout.committed", "user", json!({"name":"关于页"})),
        ];
        // 最新在前 + 每页 1 条 + 页码越界收敛到最后一页。
        let page = query_facts_page(&facts, "", "", 99, 1);
        assert_eq!(page["total"], 4);
        assert_eq!(page["filtered"], 4);
        assert_eq!(page["page"], 4);
        assert_eq!(page["facts"].as_array().unwrap().len(), 1);
        assert_eq!(page["facts"][0]["seq"], 1);
        assert_eq!(
            page["types"],
            json!(["layout.committed", "plugin.enabled", "plugin.installed"])
        );

        // 精确类型筛选 + 搜索 payload / actor。
        let layout = query_facts_page(&facts, "关于", "layout.committed", 1, 25);
        assert_eq!(layout["filtered"], 1);
        assert_eq!(layout["facts"][0]["seq"], 4);
        let by_actor = query_facts_page(&facts, "host", "", 1, 25);
        assert_eq!(by_actor["filtered"], 1);
        assert_eq!(by_actor["facts"][0]["seq"], 3);

        // 空结果仍返回合法页码，pageSize 夹在 1–100。
        let empty = query_facts_page(&facts, "不存在", "", 1, 999);
        assert_eq!(empty["filtered"], 0);
        assert_eq!(empty["page"], 1);
        assert_eq!(empty["pageSize"], 100);
        assert_eq!(empty["facts"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn open_plugin_path_extraction_and_read_capability_map() {
        assert_eq!(
            plugin_open_id(&Method::POST, "/api/plugins/fact-log/open"),
            Some("fact-log")
        );
        assert_eq!(
            plugin_open_id(&Method::GET, "/api/plugins/fact-log/open"),
            None
        );
        assert_eq!(
            plugin_open_id(&Method::POST, "/api/plugins/fact-log/app/run"),
            None
        );
        assert_eq!(
            required_capabilities(&Method::GET, "/api/facts"),
            vec!["view_facts"]
        );
        assert_eq!(
            required_capabilities(&Method::GET, "/api/users"),
            vec!["view_users"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/users"),
            vec!["manage_users"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/plugins/demo-plugin/uninstall"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/plugins/notes/open"),
            vec!["run_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::GET, "/api/jobs"),
            vec!["view_console"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/jobs/notes/reindex/grant"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::GET, "/api/context/grants"),
            vec!["view_console"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/context/grants/notes"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/context/grants/notes/revoke"),
            vec!["manage_plugins"]
        );
        for path in [
            "/api/context/list",
            "/api/context/read",
            "/api/context/record",
            "/api/context/export",
            "/api/context/import",
        ] {
            assert_eq!(
                required_capabilities(&Method::POST, path),
                vec!["manage_vault"],
                "{path}"
            );
        }
        assert_eq!(
            required_capabilities(&Method::POST, "/api/context/records/ctx_abc/delete"),
            vec!["manage_vault"]
        );
        assert_eq!(
            required_capabilities(&Method::GET, "/api/actions"),
            vec!["view_console"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/actions/request"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/actions/act-000001/approve"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/actions/act-000001/deny"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/actions/act-000001/complete"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/actions/act-000001/execute"),
            vec!["manage_plugins"]
        );
        assert_eq!(
            required_capabilities(&Method::POST, "/api/actions/act-000001/reverse"),
            vec!["manage_plugins"]
        );
        // 急停对任何已登录会话开放（能力要求为空），恢复需要 manage_plugins。
        assert!(required_capabilities(&Method::POST, "/api/actions/freeze").is_empty());
        assert_eq!(
            required_capabilities(&Method::POST, "/api/actions/resume"),
            vec!["manage_plugins"]
        );
    }
    #[test]
    fn setup_policy_requires_loopback_or_matching_token() {
        assert!(setup_allowed(true, None, None));
        assert!(setup_allowed(true, Some("tok"), None));
        assert!(!setup_allowed(false, None, None));
        assert!(!setup_allowed(false, None, Some("tok")));
        assert!(!setup_allowed(false, Some("tok"), None));
        assert!(!setup_allowed(false, Some("tok"), Some("wrong")));
        assert!(setup_allowed(
            false,
            Some("setup-token-123"),
            Some(" setup-token-123 ")
        ));
    }

    #[test]
    fn session_cookie_flags_http_only_same_site_and_secure() {
        let plain = session_cookie_header("token-value", false);
        assert!(plain.contains("HttpOnly"));
        assert!(plain.contains("SameSite=Strict"));
        assert!(plain.contains("Max-Age=43200"));
        assert!(!plain.contains("Secure"));
        let secure = session_cookie_header("token-value", true);
        assert!(secure.contains("; Secure"));
        assert!(clear_session_cookie_header(true).contains("; Secure"));
        assert!(!clear_session_cookie_header(false).contains("Secure"));
    }

    #[test]
    fn dev_account_hint_only_attached_for_loopback() {
        let body = json!({ "authRequired": true });
        let remote = attach_dev_account(body.clone(), false);
        assert!(remote.get("devAccount").is_none());
        #[cfg(debug_assertions)]
        {
            let local = attach_dev_account(body, true);
            assert_eq!(local["devAccount"]["username"], "admin");
        }
    }
}
