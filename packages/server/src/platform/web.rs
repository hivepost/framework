use super::auth::{LoginOutcome, PlatformAuth, PlatformSession};
use super::logging::{RequestContext, RequestLogContext};
use axum::body::Body;
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::auth::constant_time_eq;
use hivepost_core::kernel::Kernel;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

/// 平台 Web 统一严格 CSP（ADR 0110 S3-A）：`/login`、`/admin`、`/` 与静态资产无
/// `'unsafe-inline'`；仅 `/app` 页面在 `script-src` 追加 `'wasm-unsafe-eval'`。
const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const APP_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
/// 服务端应用只读页面/资产严格 CSP（ADR 0109 §5.2；无内联脚本/第三方资源）。
pub const PLATFORM_APP_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
const APP_JS: &str = include_str!("web_app/app.js");
const APP_CSS: &str = include_str!("web_app/app.css");
const LOGIN_JS: &str = include_str!("web_app/login.js");
const LOGIN_CSS: &str = include_str!("web_app/login.css");
const ADMIN_JS: &str = include_str!("web_app/admin.js");
const ADMIN_CSS: &str = include_str!("web_app/admin.css");
const HOME_JS: &str = include_str!("web_app/home.js");
const HOME_CSS: &str = include_str!("web_app/home.css");
const CONSOLE_JS: &str = include_str!("web_app/console.js");
const CONSOLE_CSS: &str = include_str!("web_app/console.css");
const CONSOLE_HTML: &str = r#"<!doctype html>
<html lang="zh-CN" data-brand="__BRAND__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>__BRAND__ 控制台</title>
<link rel="stylesheet" href="__CONSOLE_CSS__">
</head>
<body>
<div id="console-root" class="console-root" data-user="__USERNAME__" data-workspace="__WORKSPACE__"><div class="console-boot">正在加载控制台…</div></div>
<div id="console-palette" class="palette" hidden></div>
<div id="console-toast" class="toast" role="status" aria-live="polite" hidden></div>
<script src="__CONSOLE_JS__" defer></script>
</body>
</html>
"#;

/// 平台 Web 静态资源（ADR 0107 切片 C / ADR 0110 S3-A）：JS/CSS 来自源码内嵌，
/// WASM 由 `HIVEPOST_WEB_ASSETS_DIR/hivepost_workspace_wasm.wasm` 从构建产物加载
/// （不提交预构建产物）；所有资产按 SHA-256 前 16 位内容寻址并精确白名单匹配。
#[derive(Debug)]
pub struct WebAppAssets {
    app_js_path: String,
    app_css_path: String,
    login_js_path: String,
    login_css_path: String,
    admin_js_path: String,
    admin_css_path: String,
    home_js_path: String,
    home_css_path: String,
    console_js_path: String,
    console_css_path: String,
    wasm: Option<Vec<u8>>,
    wasm_path: Option<String>,
}

fn content_addressed(name: &str, ext: &str, bytes: &[u8]) -> String {
    let hash = &hivepost_core::workspace_vault::sha256_hex(bytes)[..16];
    format!("{name}.{hash}.{ext}")
}

impl WebAppAssets {
    pub fn from_env() -> Self {
        let wasm = std::env::var("HIVEPOST_WEB_ASSETS_DIR")
            .ok()
            .map(|dir| std::path::PathBuf::from(dir).join("hivepost_workspace_wasm.wasm"))
            .and_then(|path| std::fs::read(path).ok());
        Self::new(wasm)
    }

    pub fn new(wasm: Option<Vec<u8>>) -> Self {
        let (wasm_path, wasm) = match wasm {
            Some(bytes) => {
                let hash = &hivepost_core::workspace_vault::sha256_hex(&bytes)[..16];
                (
                    Some(format!("hivepost_workspace_wasm.{hash}.wasm")),
                    Some(bytes),
                )
            }
            None => (None, None),
        };
        Self {
            app_js_path: content_addressed("app", "js", APP_JS.as_bytes()),
            app_css_path: content_addressed("app", "css", APP_CSS.as_bytes()),
            login_js_path: content_addressed("login", "js", LOGIN_JS.as_bytes()),
            login_css_path: content_addressed("login", "css", LOGIN_CSS.as_bytes()),
            admin_js_path: content_addressed("admin", "js", ADMIN_JS.as_bytes()),
            admin_css_path: content_addressed("admin", "css", ADMIN_CSS.as_bytes()),
            home_js_path: content_addressed("home", "js", HOME_JS.as_bytes()),
            home_css_path: content_addressed("home", "css", HOME_CSS.as_bytes()),
            console_js_path: content_addressed("console", "js", CONSOLE_JS.as_bytes()),
            console_css_path: content_addressed("console", "css", CONSOLE_CSS.as_bytes()),
            wasm,
            wasm_path,
        }
    }

    fn asset_url(name: &str) -> String {
        format!("/app/assets/{name}")
    }

    pub fn render_page(&self, site_name: &str) -> String {
        let wasm_attr = self
            .wasm_path
            .as_ref()
            .map(|name| Self::asset_url(name))
            .unwrap_or_default();
        APP_HTML
            .replace("__APP_JS__", &Self::asset_url(&self.app_js_path))
            .replace("__APP_CSS__", &Self::asset_url(&self.app_css_path))
            .replace("__APP_WASM__", &wasm_attr)
            .replace("__BRAND__", &escape_html(site_name))
    }

    pub fn render_login_page(
        &self,
        allowed_next_json: &str,
        site_name: &str,
        maintenance_notice: Option<&str>,
    ) -> String {
        let notice = match maintenance_notice {
            Some(message) => format!(
                "<div class=\"notice\" role=\"status\"><strong>维护模式已开启</strong><span>{}</span></div>",
                escape_html(message)
            ),
            None => String::new(),
        };
        LOGIN_HTML
            .replace("__LOGIN_CSS__", &Self::asset_url(&self.login_css_path))
            .replace("__LOGIN_JS__", &Self::asset_url(&self.login_js_path))
            .replace("__ALLOWED_NEXT__", &escape_html(allowed_next_json))
            .replace("__MAINTENANCE_NOTICE__", &notice)
            .replace("__BRAND__", &escape_html(site_name))
    }

    pub fn render_admin_page(&self, username: &str, site_name: &str) -> String {
        ADMIN_HTML
            .replace("__ADMIN_CSS__", &Self::asset_url(&self.admin_css_path))
            .replace("__ADMIN_JS__", &Self::asset_url(&self.admin_js_path))
            .replace("__USERNAME__", &escape_html(username))
            .replace("__BRAND__", &escape_html(site_name))
    }

    pub fn render_home_page(&self, username: &str, workspace: &str, site_name: &str) -> String {
        HOME_HTML
            .replace("__HOME_CSS__", &Self::asset_url(&self.home_css_path))
            .replace("__HOME_JS__", &Self::asset_url(&self.home_js_path))
            .replace("__USERNAME__", &escape_html(username))
            .replace("__WORKSPACE__", &escape_html(workspace))
            .replace("__BRAND__", &escape_html(site_name))
    }

    pub fn render_console_page(&self, username: &str, workspace: &str, site_name: &str) -> String {
        CONSOLE_HTML
            .replace("__CONSOLE_CSS__", &Self::asset_url(&self.console_css_path))
            .replace("__CONSOLE_JS__", &Self::asset_url(&self.console_js_path))
            .replace("__USERNAME__", &escape_html(username))
            .replace("__WORKSPACE__", &escape_html(workspace))
            .replace("__BRAND__", &escape_html(site_name))
    }

    fn asset(&self, path: &str) -> Option<(&'static str, &[u8])> {
        let js = "text/javascript; charset=utf-8";
        let css = "text/css; charset=utf-8";
        if path == self.app_js_path {
            return Some((js, APP_JS.as_bytes()));
        }
        if path == self.app_css_path {
            return Some((css, APP_CSS.as_bytes()));
        }
        if path == self.login_js_path {
            return Some((js, LOGIN_JS.as_bytes()));
        }
        if path == self.login_css_path {
            return Some((css, LOGIN_CSS.as_bytes()));
        }
        if path == self.admin_js_path {
            return Some((js, ADMIN_JS.as_bytes()));
        }
        if path == self.admin_css_path {
            return Some((css, ADMIN_CSS.as_bytes()));
        }
        if path == self.home_js_path {
            return Some((js, HOME_JS.as_bytes()));
        }
        if path == self.home_css_path {
            return Some((css, HOME_CSS.as_bytes()));
        }
        if path == self.console_js_path {
            return Some((js, CONSOLE_JS.as_bytes()));
        }
        if path == self.console_css_path {
            return Some((css, CONSOLE_CSS.as_bytes()));
        }
        if let (Some(expected), Some(bytes)) = (self.wasm_path.as_deref(), self.wasm.as_deref()) {
            if path == expected {
                return Some(("application/wasm", bytes));
            }
        }
        None
    }
}

#[derive(Clone)]
pub struct PlatformWebState {
    pub auth: Arc<PlatformAuth>,
    pub db: Arc<super::db::PlatformDb>,
    pub e2ee: Arc<super::workspace_e2ee::WorkspaceE2eeRepository>,
    pub kernel: Arc<std::sync::Mutex<Kernel>>,
    pub admin_path: String,
    pub cookie_secure: bool,
    pub allowed_hosts: Arc<BTreeSet<String>>,
    pub bind_host_loopback: bool,
    pub recovery_rate_limiter: Arc<dyn super::recovery_rate::RecoveryRateLimiter>,
    pub web_app: Arc<WebAppAssets>,
    pub data_dir: std::path::PathBuf,
    pub app_runtime: Arc<super::apps::runtime::AppRuntimeRegistry>,
    pub app_request_timeout: std::time::Duration,
    /// 宿主配置的发布者信任根路径（`HIVEPOST_PUBLISHER_REGISTRY`；用于应用下架/公告门控）。
    pub app_publisher_registry: Option<std::path::PathBuf>,
    /// 进程内低基数指标（`/metrics`）。
    pub metrics: Arc<super::metrics::Metrics>,
}

#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub loopback: bool,
    pub source: String,
}

/// 平台模式 Web/认证/最小后台路由（S0-2）；不挂载旧单用户控制台鉴权路径。
pub fn router(state: PlatformWebState) -> Router {
    let admin_path = state.admin_path.clone();
    let admin_route: &'static str = Box::leak(admin_path.clone().into_boxed_str());
    let protected = Router::new()
        .route("/", get(home_page))
        .route("/app", get(web_app_page))
        .route("/app/", get(web_app_page))
        .route(admin_route, get(admin_page))
        .route("/console", get(super::console::console_page))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/auth/password", post(auth_password))
        .route("/api/auth/totp/setup", post(auth_totp_setup))
        .route("/api/auth/totp/confirm", post(auth_totp_confirm))
        .route("/api/auth/totp/disable", post(auth_totp_disable))
        .route(
            "/api/platform/admin/accounts",
            get(list_accounts).post(create_account),
        )
        .route(
            "/api/platform/admin/accounts/{username}/disabled",
            post(set_account_disabled),
        )
        .route(
            "/api/platform/admin/accounts/{username}/instance-admin",
            post(set_account_instance_admin),
        )
        .route(
            "/api/platform/admin/accounts/{username}/password",
            post(reset_account_password),
        )
        .route(
            "/api/platform/admin/accounts/{username}/delete",
            post(delete_account),
        )
        .merge(super::workspace::routes())
        .merge(super::console::routes())
        .merge(super::workspace_e2ee_http::routes())
        .merge(super::admin_plugins::routes())
        .merge(super::instance::routes())
        .merge(super::quota::routes())
        .merge(super::apps::http::routes())
        .merge(super::apps::lifecycle_http::routes())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            protected_guard,
        ));
    let public = Router::new()
        .route("/login", get(login_page))
        .route("/app/assets/{*path}", get(web_app_asset))
        .route("/api/auth/me", get(auth_me))
        .route("/api/auth/setup", post(auth_setup))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/login/totp", post(auth_login_totp))
        .route("/metrics", get(super::metrics::metrics_handler));
    public
        .merge(protected)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            security_guard,
        ))
        .with_state(state)
}

async fn security_guard(
    State(state): State<PlatformWebState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let host_header = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if !host_allowed(host_header, &state.allowed_hosts) {
        return json_error(
            StatusCode::FORBIDDEN,
            "auth.host",
            "Host 不在允许列表内（防 DNS rebinding）",
        );
    }
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    if !origin_allowed(origin, &state.allowed_hosts) {
        return json_error(
            StatusCode::FORBIDDEN,
            "auth.origin",
            "Origin 不在允许列表内",
        );
    }
    if !content_type_acceptable(&request) {
        return json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "auth.content-type",
            "写请求必须使用 application/json",
        );
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let (loopback, source) = match peer {
        Some(addr) => (addr.ip().is_loopback(), addr.ip().to_string()),
        None => (false, "unknown".to_string()),
    };
    request
        .extensions_mut()
        .insert(PeerInfo { loopback, source });
    if request.extensions().get::<RequestContext>().is_none() {
        request.extensions_mut().insert(RequestContext {
            request_id: "req_unknown".to_string(),
        });
    }
    if request.extensions().get::<RequestLogContext>().is_none() {
        request
            .extensions_mut()
            .insert(RequestLogContext::default());
    }
    let is_web_app_page = {
        let path = request.uri().path();
        path == "/app" || path == "/app/"
    };
    let is_console_plugin_page = request.uri().path().starts_with("/console/plugin/");
    let is_platform_app_path = request.uri().path().starts_with("/apps/");
    let metrics_guard = super::metrics::RequestMetricsGuard::start(
        state.metrics.clone(),
        request.method().as_str(),
        request.uri().path(),
    );
    let mut response = next.run(request).await;
    let metrics_status = response.status().as_u16();
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static(if is_console_plugin_page {
            "SAMEORIGIN"
        } else {
            "DENY"
        }),
    );
    // 处理器已显式给出更严格 CSP（如维护提示页：无脚本、仅内联样式）时保留它，其余落默认严格 CSP。
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            header::HeaderValue::from_static(if is_console_plugin_page {
                super::console::PANEL_PAGE_CSP
            } else if is_platform_app_path {
                PLATFORM_APP_CSP
            } else if is_web_app_page {
                APP_CSP
            } else {
                DEFAULT_CSP
            }),
        );
    }
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        header::HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        header::HeaderValue::from_static("same-origin"),
    );
    if state.cookie_secure {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    metrics_guard.finish(metrics_status);
    response
}

async fn protected_guard(
    State(state): State<PlatformWebState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let is_known_page = path == "/"
        || path == state.admin_path
        || path == "/console"
        || path.starts_with("/console/plugin/")
        || path == "/app"
        || path == "/app/"
        || path.starts_with("/apps/");
    let token = cookie_session_token(request.headers());
    let Some(token) = token else {
        return unauthorized_for(&method, &path, is_known_page);
    };
    let session = match state.auth.authenticate(&token).await {
        Ok(Some(session)) => session,
        Ok(None) => return unauthorized_for(&method, &path, is_known_page),
        Err(error) => return error.into_response(),
    };
    if let Some(log_ctx) = request.extensions().get::<RequestLogContext>() {
        log_ctx.set_actor(&session.username);
        log_ctx.set_workspace(session.workspace_id.as_deref().unwrap_or("none"));
    }
    // 维护模式：非实例管理员访问受保护页面/接口一律 503（认证自助接口与实例管理员不受限，
    // 管理员可随时进控制台关闭维护模式）。
    if !session.instance_admin && !path.starts_with("/api/auth/") {
        let (maintenance, message) = super::console::maintenance_status(&state.data_dir);
        if maintenance {
            let site_name = super::console::effective_site_name(&state.data_dir);
            return maintenance_response(&path, &site_name, message.as_deref());
        }
    }
    // 认证加固有限会话（ADR 0110 §4.2）：既有管理员需先按新口令策略改密，
    // 改密前仅允许 me/password/logout 与页面壳；TOTP 绑定为可选设置，不再强制。
    if !restriction_allowed_path(&method, &path, &state.admin_path)
        && session.password_change_required
    {
        return json_error(
            StatusCode::FORBIDDEN,
            "auth.password-change-required",
            "需先按新密码策略修改密码后才能继续",
        );
    }
    if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let provided = request
            .headers()
            .get("x-hivepost-csrf")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if provided.is_empty() || !constant_time_eq(provided, &session.csrf_token) {
            return json_error(
                StatusCode::FORBIDDEN,
                "auth.csrf",
                "CSRF 校验失败，请刷新页面后重试",
            );
        }
    }
    let admin_only = path == state.admin_path || path.starts_with("/api/platform/admin/");
    if admin_only && !session.instance_admin {
        return json_error(
            StatusCode::FORBIDDEN,
            "auth.forbidden",
            "仅实例管理员可访问",
        );
    }
    request.extensions_mut().insert(session);
    next.run(request).await
}

/// 维护模式响应：`/api/*` 返回 503 JSON（`site.maintenance`），页面返回 503 极简提示页
/// （严格 CSP：无脚本；仅允许内联样式；文案做 HTML 转义）。
fn maintenance_response(path: &str, site_name: &str, message: Option<&str>) -> Response {
    let message = message
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(super::console::DEFAULT_MAINTENANCE_MESSAGE);
    if path.starts_with("/api/") {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::RETRY_AFTER, "120"),
            ],
            Json(json!({ "error": message, "code": "site.maintenance" })),
        )
            .into_response();
    }
    let brand = escape_html(site_name);
    let text = escape_html(message);
    let html = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\"><title>{brand} · 维护中</title><style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f6f3;color:#1b1b1f;font-family:system-ui,-apple-system,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif}}main{{max-width:440px;padding:40px 28px;text-align:center}}h1{{margin:0 0 10px;font-size:20px;font-weight:650}}p{{margin:0;color:#52525b;line-height:1.6;white-space:pre-line}}.brand{{display:inline-block;margin-bottom:18px;font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#8a8a93}}</style></head><body><main><div class=\"brand\">{brand}</div><h1>站点维护中</h1><p>{text}</p></main></body></html>"
    );
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::RETRY_AFTER, "120"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
            ),
        ],
        html,
    )
        .into_response()
}

fn restriction_allowed_path(method: &Method, path: &str, admin_path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD)
        && (path == "/"
            || path == admin_path
            || path == "/console"
            || path.starts_with("/console/plugin/")
            || path == "/app"
            || path == "/app/")
    {
        return true;
    }
    matches!(
        path,
        "/api/auth/password"
            | "/api/auth/totp/setup"
            | "/api/auth/totp/confirm"
            | "/api/auth/logout"
    )
}

fn redirect_for_session(session: &PlatformSession, admin_path: &str) -> String {
    if session.password_change_required {
        "/app?onboarding=password".to_string()
    } else if session.instance_admin {
        admin_path.to_string()
    } else {
        "/".to_string()
    }
}

fn unauthorized_for(method: &Method, path: &str, is_known_page: bool) -> Response {
    if matches!(*method, Method::GET | Method::HEAD) && !path.starts_with("/api/") {
        if !is_known_page {
            return json_error(StatusCode::NOT_FOUND, "http.not-found", "未找到页面");
        }
        let location = format!("/login?next={}", percent_encode(path.as_bytes()));
        return Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, location)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    json_error(StatusCode::UNAUTHORIZED, "auth.required", "请先登录")
}

fn host_allowed(host_header: Option<&str>, allowed: &BTreeSet<String>) -> bool {
    match host_header {
        Some(value) => allowed.contains(&value.to_ascii_lowercase()),
        None => false,
    }
}

fn origin_allowed(origin: Option<&str>, allowed: &BTreeSet<String>) -> bool {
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

fn content_type_acceptable(request: &Request<Body>) -> bool {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        return true;
    }
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    // 工作区密文对象 PUT 是唯一允许的 octet-stream 例外（仍需会话 + CSRF + 设备签名）；
    // 其余写请求沿用 application/json 规则。
    if *request.method() == Method::PUT
        && request.uri().path().starts_with("/api/workspaces/")
        && request.uri().path().contains("/objects/")
        && content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/octet-stream")
        })
    {
        return true;
    }
    // 备份导入是唯一允许的 application/zip 例外（仅该路由；仍需会话 + 实例管理员 + CSRF）。
    if *request.method() == Method::POST
        && request.uri().path() == "/api/console/backups/upload"
        && content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/zip")
        })
    {
        return true;
    }
    let has_body = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|length| length > 0)
        .unwrap_or(false)
        || request.headers().contains_key(header::TRANSFER_ENCODING);
    match content_type {
        Some(value) => value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json"),
        None => !has_body,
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
        "hivepost_session={token}; Path=/; HttpOnly; SameSite=Strict{}; Max-Age={}",
        if secure { "; Secure" } else { "" },
        super::auth::SESSION_TTL_SECS
    )
}

fn clear_session_cookie_header(secure: bool) -> String {
    format!(
        "hivepost_session=; Path=/; HttpOnly; SameSite=Strict{}; Max-Age=0",
        if secure { "; Secure" } else { "" }
    )
}

fn percent_encode(raw: &[u8]) -> String {
    let mut out = String::new();
    for byte in raw {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn json_error(status: StatusCode, code: &'static str, message: &str) -> Response {
    (status, Json(json!({ "error": message, "code": code }))).into_response()
}

fn html_response_owned(html: String) -> Response {
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn allowed_login_next_paths(admin_path: &str) -> Vec<String> {
    let mut paths = vec!["/app".to_string(), "/app/".to_string()];
    if !admin_path.is_empty() && !paths.iter().any(|path| path == admin_path) {
        paths.push(admin_path.to_string());
    }
    paths
}

fn escape_html(raw: &str) -> String {
    raw.chars()
        .map(|ch| match ch {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            other => other.to_string(),
        })
        .collect()
}

// -------------------- 页面 --------------------

async fn login_page(State(state): State<PlatformWebState>) -> Response {
    let allowed = serde_json::to_string(&allowed_login_next_paths(&state.admin_path))
        .unwrap_or_else(|_| "[\"/app\",\"/app\"]".to_string());
    let site_name = super::console::effective_site_name(&state.data_dir);
    let (maintenance, message) = super::console::maintenance_status(&state.data_dir);
    let notice = if maintenance {
        Some(
            message
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(super::console::DEFAULT_MAINTENANCE_MESSAGE),
        )
    } else {
        None
    };
    html_response_owned(
        state
            .web_app
            .render_login_page(&allowed, &site_name, notice),
    )
}

async fn web_app_page(State(state): State<PlatformWebState>) -> Response {
    let site_name = super::console::effective_site_name(&state.data_dir);
    html_response_owned(state.web_app.render_page(&site_name))
}

async fn web_app_asset(
    State(state): State<PlatformWebState>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    if path.contains("..") || path.contains('\\') || path.contains('%') {
        return asset_not_found();
    }
    match state.web_app.asset(&path) {
        Some((content_type, bytes)) => {
            let mut response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, content_type)],
                bytes.to_vec(),
            )
                .into_response();
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
            response
        }
        None => asset_not_found(),
    }
}

fn asset_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "not found",
    )
        .into_response()
}

async fn home_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let workspace = session
        .workspace_name
        .as_deref()
        .unwrap_or("尚未加入工作区");
    let site_name = super::console::effective_site_name(&state.data_dir);
    html_response_owned(
        state
            .web_app
            .render_home_page(&session.username, workspace, &site_name),
    )
}

async fn admin_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let site_name = super::console::effective_site_name(&state.data_dir);
    html_response_owned(
        state
            .web_app
            .render_admin_page(&session.username, &site_name),
    )
}

// -------------------- 认证 API --------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsRequest {
    username: String,
    password: String,
}

async fn instance_public_fields(
    state: &PlatformWebState,
    session: Option<&PlatformSession>,
) -> Result<Value, Response> {
    let settings = super::instance::load_profile(&state.db)
        .await
        .map_err(|error| error.into_response())?;
    let installed = {
        let kernel = state.kernel.lock().map_err(|_| {
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "kernel.unavailable",
                "内核状态锁不可用",
            )
        })?;
        super::instance::agent_workbench_installed(&kernel).map_err(|_| {
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal.error",
                "读取插件状态失败",
            )
        })?
    };
    let (password_change_required, totp_enabled) = match session {
        Some(session) => (session.password_change_required, session.totp_enabled),
        None => (false, false),
    };
    Ok(json!({
        "installProfile": settings.install_profile,
        "defaultWorkspaceId": settings.default_workspace_id,
        "agentWorkbenchInstalled": installed,
        "passwordChangeRequired": password_change_required,
        "totpEnabled": totp_enabled,
    }))
}

fn merge_public_fields(target: &mut Value, extra: Value) {
    if let (Some(target), Some(extra)) = (target.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
}

async fn auth_me(
    State(state): State<PlatformWebState>,
    Extension(log_ctx): Extension<RequestLogContext>,
    headers: HeaderMap,
) -> Response {
    let setup_required = match state.auth.setup_required().await {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    if let Some(token) = cookie_session_token(&headers) {
        match state.auth.authenticate(&token).await {
            Ok(Some(session)) => {
                log_ctx.set_actor(&session.username);
                log_ctx.set_workspace(session.workspace_id.as_deref().unwrap_or("none"));
                let workspaces = match state.auth.workspaces_for(&session.account_id).await {
                    Ok(workspaces) => workspaces,
                    Err(error) => return error.into_response(),
                };
                let fields = match instance_public_fields(&state, Some(&session)).await {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let mut body = json!({
                    "authRequired": true,
                    "setupRequired": false,
                    "authenticated": true,
                    "user": user_json(&session, &workspaces),
                    "csrfToken": session.csrf_token,
                    "expiresAtMs": session.expires_at_ms,
                    "redirectTo": redirect_for_session(&session, &state.admin_path),
                });
                merge_public_fields(&mut body, fields);
                return Json(body).into_response();
            }
            Ok(None) => {}
            Err(error) => return error.into_response(),
        }
    }
    let mut body = json!({
        "authRequired": true,
        "setupRequired": setup_required,
        "authenticated": false,
    });
    if !setup_required {
        if let Ok(fields) = instance_public_fields(&state, None).await {
            merge_public_fields(&mut body, fields);
        }
    }
    Json(body).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetupRequest {
    username: String,
    password: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    install_profile: Option<String>,
    #[serde(default)]
    agent_workbench: Option<bool>,
    #[serde(default)]
    workspace_name: Option<String>,
}

async fn auth_setup(
    State(state): State<PlatformWebState>,
    Extension(peer): Extension<PeerInfo>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let request: SetupRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体不是合法 JSON、缺少字段或含未知字段",
            )
        }
    };
    let configured = std::env::var("HIVEPOST_SETUP_TOKEN").ok();
    let provided = headers
        .get("x-hivepost-setup-token")
        .and_then(|value| value.to_str().ok());
    if !setup_allowed_policy(
        peer.loopback,
        state.bind_host_loopback,
        configured.as_deref(),
        provided,
    ) {
        return json_error(
            StatusCode::FORBIDDEN,
            "auth.setup-forbidden",
            "首次初始化管理员需满足本机回环；远程或非回环绑定部署需设置 HIVEPOST_SETUP_TOKEN 并提交 X-Hivepost-Setup-Token 请求头",
        );
    }
    let username = request.username.trim();
    if let Err(error) = super::auth::validate_username(username) {
        return error.into_response();
    }
    let mut options = match super::auth::resolve_setup_options(
        request.install_profile.as_deref(),
        request.agent_workbench,
        request.workspace_name.as_deref(),
    ) {
        Ok(options) => options,
        Err(error) => return error.into_response(),
    };
    options.email = request.email.clone();
    // 若勾选 Agent 工作台：提交前只读校验本地插件包存在且可验签（不落盘）；失败不阻断 setup。
    let precheck: Option<Result<(), &'static str>> = if options.agent_workbench {
        let result = match state.kernel.lock() {
            Ok(kernel) => kernel
                .precheck_source_install(super::instance::AGENT_WORKBENCH_ID)
                .map_err(|error| error.code().unwrap_or("plugin.precheck-failed")),
            Err(_) => Err("kernel.unavailable"),
        };
        Some(result)
    } else {
        None
    };
    match state
        .auth
        .setup(
            username,
            &request.password,
            options.clone(),
            &request_ctx.request_id,
        )
        .await
    {
        Ok(outcome) => {
            let account_id = outcome.issued.session.account_id.clone();
            log_ctx.set_actor(&outcome.issued.session.username);
            log_ctx.set_workspace(
                outcome
                    .issued
                    .session
                    .workspace_id
                    .as_deref()
                    .unwrap_or("none"),
            );
            let mut agent_report = json!({
                "selected": false,
                "installed": false,
                "enabled": false,
                "installFailed": false,
                "retryable": false,
            });
            if options.agent_workbench {
                let install_result = match precheck {
                    Some(Ok(())) => match state.kernel.lock() {
                        Ok(mut kernel) => super::instance::ensure_agent_workbench(&mut kernel)
                            .map(|_| ())
                            .map_err(|error| error.code().unwrap_or("plugin.install-failed")),
                        Err(_) => Err("kernel.unavailable"),
                    },
                    Some(Err(code)) => Err(code),
                    None => Err("plugin.precheck-failed"),
                };
                match install_result {
                    Ok(()) => {
                        agent_report = json!({
                            "selected": true,
                            "installed": true,
                            "enabled": true,
                            "installFailed": false,
                            "retryable": false,
                        });
                        state
                            .auth
                            .record_instance_audit(
                                Some(&account_id),
                                "account",
                                "plugin.install",
                                "success",
                                Some(&request_ctx.request_id),
                                Some("plugin"),
                                Some(super::instance::AGENT_WORKBENCH_ID),
                                json!({"sourceId": super::instance::AGENT_WORKBENCH_ID, "via": "setup"}),
                            )
                            .await;
                        state
                            .auth
                            .record_instance_audit(
                                Some(&account_id),
                                "account",
                                "plugin.enable",
                                "success",
                                Some(&request_ctx.request_id),
                                Some("plugin"),
                                Some(super::instance::AGENT_WORKBENCH_ID),
                                json!({"via": "setup"}),
                            )
                            .await;
                    }
                    Err(code) => {
                        agent_report = json!({
                            "selected": true,
                            "installed": false,
                            "enabled": false,
                            "installFailed": true,
                            "retryable": true,
                        });
                        state
                            .auth
                            .record_instance_audit(
                                Some(&account_id),
                                "account",
                                "instance.agent-workbench.install-failed",
                                "failure",
                                Some(&request_ctx.request_id),
                                Some("plugin"),
                                Some(super::instance::AGENT_WORKBENCH_ID),
                                json!({
                                    "sourceId": super::instance::AGENT_WORKBENCH_ID,
                                    "installProfile": outcome.install_profile.as_str(),
                                    "code": code,
                                }),
                            )
                            .await;
                    }
                }
            }
            let fields = match instance_public_fields(&state, Some(&outcome.issued.session)).await {
                Ok(value) => value,
                Err(response) => return response,
            };
            let mut body = session_json(&outcome.issued, &state.admin_path);
            body["redirectTo"] = json!(redirect_for_session(
                &outcome.issued.session,
                &state.admin_path
            ));
            body["installProfile"] = json!(outcome.install_profile.as_str());
            body["defaultWorkspaceId"] = json!(outcome.default_workspace_id);
            body["defaultWorkspaceName"] = json!(outcome.default_workspace_name);
            body["agentWorkbench"] = agent_report;
            merge_public_fields(&mut body, fields);
            let mut response = Json(body).into_response();
            if let Ok(cookie) = header::HeaderValue::from_str(&session_cookie_header(
                &outcome.issued.token,
                state.cookie_secure,
            )) {
                response.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            response
        }
        Err(error) => error.into_response(),
    }
}

async fn auth_login(
    State(state): State<PlatformWebState>,
    Extension(peer): Extension<PeerInfo>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
    headers: HeaderMap,
    Json(request): Json<CredentialsRequest>,
) -> Response {
    let presented = cookie_session_token(&headers);
    match state
        .auth
        .login(
            request.username.trim(),
            &request.password,
            &peer.source,
            presented.as_deref(),
            &request_ctx.request_id,
        )
        .await
    {
        Ok(LoginOutcome::MfaRequired {
            challenge_id,
            expires_in_secs,
        }) => Json(json!({
            "mfaRequired": true,
            "challengeId": challenge_id,
            "expiresInSec": expires_in_secs,
        }))
        .into_response(),
        Ok(LoginOutcome::Session(issued)) => {
            log_ctx.set_actor(&issued.session.username);
            log_ctx.set_workspace(issued.session.workspace_id.as_deref().unwrap_or("none"));
            let fields = match instance_public_fields(&state, Some(&issued.session)).await {
                Ok(value) => value,
                Err(response) => return response,
            };
            let mut body = session_json(&issued, &state.admin_path);
            merge_public_fields(&mut body, fields);
            let mut response = Json(body).into_response();
            if let Ok(cookie) = header::HeaderValue::from_str(&session_cookie_header(
                &issued.token,
                state.cookie_secure,
            )) {
                response.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            response
        }
        Err(error) => error.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LoginTotpRequest {
    challenge_id: String,
    code: String,
}

async fn auth_login_totp(
    State(state): State<PlatformWebState>,
    Extension(peer): Extension<PeerInfo>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
    headers: HeaderMap,
    Json(request): Json<LoginTotpRequest>,
) -> Response {
    let presented = cookie_session_token(&headers);
    match state
        .auth
        .login_with_totp(
            &request.challenge_id,
            &request.code,
            &peer.source,
            presented.as_deref(),
            &request_ctx.request_id,
        )
        .await
    {
        Ok(issued) => {
            log_ctx.set_actor(&issued.session.username);
            log_ctx.set_workspace(issued.session.workspace_id.as_deref().unwrap_or("none"));
            let fields = match instance_public_fields(&state, Some(&issued.session)).await {
                Ok(value) => value,
                Err(response) => return response,
            };
            let mut body = session_json(&issued, &state.admin_path);
            merge_public_fields(&mut body, fields);
            let mut response = Json(body).into_response();
            if let Ok(cookie) = header::HeaderValue::from_str(&session_cookie_header(
                &issued.token,
                state.cookie_secure,
            )) {
                response.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            response
        }
        Err(error) => error.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

async fn auth_password(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(peer): Extension<PeerInfo>,
    Extension(request_ctx): Extension<RequestContext>,
    body: axum::body::Bytes,
) -> Response {
    let request: ChangePasswordRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体必须包含 currentPassword 与 newPassword 且不得含未知字段",
            )
        }
    };
    match state
        .auth
        .change_password(
            &session,
            &request.current_password,
            &request.new_password,
            &peer.source,
            &request_ctx.request_id,
        )
        .await
    {
        Ok(()) => Json(json!({
            "ok": true,
            "passwordChangeRequired": false,
            "totpEnabled": session.totp_enabled,
        }))
        .into_response(),
        Err(error) => error.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TotpSetupRequest {
    password: String,
    #[serde(default)]
    code: Option<String>,
}

async fn auth_totp_setup(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(peer): Extension<PeerInfo>,
    Extension(request_ctx): Extension<RequestContext>,
    body: axum::body::Bytes,
) -> Response {
    let request: TotpSetupRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体必须包含 password（可选 code）且不得含未知字段",
            )
        }
    };
    let issuer = super::console::effective_site_name(&state.data_dir);
    match state
        .auth
        .totp_setup(
            &session,
            &request.password,
            request.code.as_deref(),
            &peer.source,
            &request_ctx.request_id,
            &issuer,
        )
        .await
    {
        Ok(value) => {
            let mut response = Json(value).into_response();
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(error) => error.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TotpCodeRequest {
    code: String,
}

async fn auth_totp_confirm(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: axum::body::Bytes,
) -> Response {
    let request: TotpCodeRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体必须包含 code 且不得含未知字段",
            )
        }
    };
    match state
        .auth
        .totp_confirm(&session, &request.code, &request_ctx.request_id)
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TotpDisableRequest {
    password: String,
    code: String,
}

async fn auth_totp_disable(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(peer): Extension<PeerInfo>,
    Extension(request_ctx): Extension<RequestContext>,
    body: axum::body::Bytes,
) -> Response {
    let request: TotpDisableRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体必须包含 password 与 code 且不得含未知字段",
            )
        }
    };
    match state
        .auth
        .totp_disable(
            &session,
            &request.password,
            &request.code,
            &peer.source,
            &request_ctx.request_id,
        )
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn auth_logout(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
) -> Response {
    match state.auth.logout(&session, &request_ctx.request_id).await {
        Ok(()) => {
            log_ctx.set_actor(&session.username);
            log_ctx.set_workspace(session.workspace_id.as_deref().unwrap_or("none"));
            let mut response = Json(json!({ "authenticated": false })).into_response();
            if let Ok(cookie) =
                header::HeaderValue::from_str(&clear_session_cookie_header(state.cookie_secure))
            {
                response.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            response
        }
        Err(error) => error.into_response(),
    }
}

// -------------------- 实例后台 API --------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateAccountRequest {
    username: String,
    password: String,
    #[serde(default)]
    instance_admin: bool,
    #[serde(default)]
    workspace_role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisabledRequest {
    disabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct InstanceAdminRequest {
    instance_admin: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordRequest {
    password: String,
}

async fn list_accounts(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    match state.auth.list_accounts(&session).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn create_account(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<CreateAccountRequest>,
) -> Response {
    match state
        .auth
        .create_account(
            &session,
            &request.username,
            &request.password,
            request.instance_admin,
            request.workspace_role.as_deref(),
            &request_ctx.request_id,
        )
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn set_account_disabled(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(username): AxumPath<String>,
    Json(request): Json<DisabledRequest>,
) -> Response {
    match state
        .auth
        .set_account_disabled(
            &session,
            &username,
            request.disabled,
            &request_ctx.request_id,
        )
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn set_account_instance_admin(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(username): AxumPath<String>,
    Json(request): Json<InstanceAdminRequest>,
) -> Response {
    match state
        .auth
        .set_instance_admin(
            &session,
            &username,
            request.instance_admin,
            &request_ctx.request_id,
        )
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn reset_account_password(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(username): AxumPath<String>,
    Json(request): Json<PasswordRequest>,
) -> Response {
    match state
        .auth
        .set_account_password(
            &session,
            &username,
            &request.password,
            &request_ctx.request_id,
        )
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn delete_account(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(username): AxumPath<String>,
) -> Response {
    match state
        .auth
        .delete_account(&session, &username, &request_ctx.request_id)
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

// -------------------- 辅助 --------------------

fn session_json(issued: &super::auth::IssuedSession, admin_path: &str) -> Value {
    json!({
        "authRequired": true,
        "setupRequired": false,
        "authenticated": true,
        "user": user_json(&issued.session, &issued.workspaces),
        "csrfToken": issued.csrf_token,
        "expiresAtMs": issued.expires_at_ms,
        "redirectTo": redirect_for_session(&issued.session, admin_path),
    })
}

fn user_json(session: &PlatformSession, workspaces: &[super::auth::WorkspaceView]) -> Value {
    let mut capabilities: Vec<&str> = Vec::new();
    if session.instance_admin {
        capabilities.push("instance.admin");
    }
    if let Some(role) = session.workspace_role.as_deref() {
        match role {
            "workspace_owner" => capabilities.push("workspace.owner"),
            "workspace_admin" => capabilities.push("workspace.admin"),
            "workspace_editor" => capabilities.push("workspace.editor"),
            "workspace_viewer" => capabilities.push("workspace.viewer"),
            _ => {}
        }
    }
    let role = if session.instance_admin {
        "instance_admin"
    } else {
        session.workspace_role.as_deref().unwrap_or("user")
    };
    let role_label = match role {
        "instance_admin" => "实例管理员",
        "workspace_owner" => "工作区所有者",
        "workspace_admin" => "工作区管理员",
        "workspace_editor" => "工作区编辑者",
        "workspace_viewer" => "工作区查看者",
        _ => "普通用户",
    };
    let workspace_list: Vec<Value> = workspaces
        .iter()
        .map(|workspace| {
            json!({
                "id": workspace.id,
                "slug": workspace.slug,
                "name": workspace.name,
                "role": workspace.role,
            })
        })
        .collect();
    json!({
        "id": session.account_id,
        "username": session.username,
        "displayName": session.display_name,
        "role": role,
        "roleLabel": role_label,
        "instanceAdmin": session.instance_admin,
        "instanceRoles": if session.instance_admin { vec!["instance_admin"] } else { Vec::<&str>::new() },
        "workspaceId": session.workspace_id,
        "workspaceRole": session.workspace_role,
        "workspaceSlug": session.workspace_slug,
        "workspaceName": session.workspace_name,
        "workspaces": workspace_list,
        "capabilities": capabilities,
    })
}

/// 首次初始化策略：配置一次性 setup token 时必须匹配请求头；
/// 未配置时仅允许「连接来源回环 + 宿主绑定回环」的本机初始化。
pub fn setup_allowed_policy(
    peer_loopback: bool,
    bound_loopback: bool,
    configured_token: Option<&str>,
    provided_token: Option<&str>,
) -> bool {
    match configured_token
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(expected) => provided_token
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|provided| constant_time_eq(expected, provided))
            .unwrap_or(false),
        None => peer_loopback && bound_loopback,
    }
}

const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="zh-CN" data-brand="__BRAND__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>登录 · __BRAND__</title>
<link rel="stylesheet" href="__LOGIN_CSS__">
</head>
<body data-allowed-next="__ALLOWED_NEXT__">
<main class="box">
  <h1 id="title">登录 __BRAND__</h1>
  <p class="sub" id="sub">请输入账号与密码。</p>
  __MAINTENANCE_NOTICE__
  <form id="auth-form" autocomplete="off" aria-busy="false">
    <div id="setup-token-row" class="hidden">
      <label for="setup-token">初始化令牌（部署配置了 HIVEPOST_SETUP_TOKEN 时填写）</label>
      <input id="setup-token" name="setup-token" type="password" maxlength="256" autocomplete="off" spellcheck="false">
    </div>
    <label for="username">用户名</label>
    <input id="username" name="username" type="text" maxlength="32" autocomplete="username" required>
    <label for="password">密码</label>
    <input id="password" name="password" type="password" maxlength="128" autocomplete="current-password" spellcheck="false" required>
    <div id="confirm-row" class="hidden">
      <label for="confirm">确认密码</label>
      <input id="confirm" name="confirm" type="password" maxlength="128" autocomplete="new-password" spellcheck="false">
    </div>
    <fieldset id="profile-row" class="profiles hidden">
      <legend>安装档位</legend>
      <label class="profile-card" for="profile-personal">
        <input type="radio" id="profile-personal" name="install-profile" value="personal" checked>
        <span class="profile-title">个人</span>
        <span class="profile-desc">单个默认工作区；隐藏邀请与工作区切换。</span>
      </label>
      <label class="profile-card" for="profile-team">
        <input type="radio" id="profile-team" name="install-profile" value="team">
        <span class="profile-title">团队</span>
        <span class="profile-desc">默认团队工作区；可创建多个工作区并邀请成员。</span>
      </label>
      <label class="profile-card" for="profile-blank">
        <input type="radio" id="profile-blank" name="install-profile" value="blank">
        <span class="profile-title">空白</span>
        <span class="profile-desc">不创建默认工作区；首次进入后自行创建工作区。</span>
      </label>
    </fieldset>
    <div id="agent-row" class="check hidden">
      <input id="agent-workbench" name="agent-workbench" type="checkbox" checked>
      <label for="agent-workbench">安装并启用「Agent 工作台」插件</label>
      <p class="hint" id="agent-hint">仅安装并启用插件，不自动授予任何权限；不调用外部模型/网络；写动作仍需人工确认；可在管理后台重试或卸载。</p>
    </div>
    <div id="workspace-name-row" class="hidden">
      <label for="setup-workspace-name">默认工作区名称（1–80 字，可选）</label>
      <input id="setup-workspace-name" name="setup-workspace-name" type="text" maxlength="80" autocomplete="off" placeholder="我的工作区">
    </div>
    <div id="error" class="error" role="alert" aria-live="assertive" hidden></div>
    <p id="progress" class="progress" role="status" aria-live="polite"></p>
    <button id="submit" type="submit">登录</button>
  </form>
  <form id="totp-form" class="hidden" autocomplete="off" aria-busy="false">
    <p class="hint">密码校验通过。请输入认证器中的 6 位验证码，或一个一次性恢复码。</p>
    <label for="totp-code">TOTP 验证码或恢复码</label>
    <input id="totp-code" name="totp-code" type="text" maxlength="32" inputmode="text" autocomplete="one-time-code" spellcheck="false" required>
    <button id="totp-submit" type="submit">验证并登录</button>
  </form>
  <p class="note">会话 12 小时有效；登录后的写操作会校验 CSRF 令牌。首次部署在完成管理员初始化前不会创建任何默认账号。管理员密码至少 12 个字符且不得为常见弱密码或包含用户名；两步验证（TOTP）为可选安全设置，可在控制台「设置 → 账号与安全」绑定。个人/团队档会创建默认普通工作区；可选择是否安装 Agent 工作台插件（不自动授予权限）。</p>
</main>
<script src="__LOGIN_JS__" defer></script>
</body>
</html>
"#;

const ADMIN_HTML: &str = r#"<!doctype html>
<html lang="zh-CN" data-brand="__BRAND__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__BRAND__ 实例管理后台</title>
<link rel="stylesheet" href="__ADMIN_CSS__">
</head>
<body>
<main>
<header>
  <h1>实例管理后台</h1>
  <div class="header-actions"><span>管理员：<strong>__USERNAME__</strong></span> <a class="button-link" href="/console">站点控制台</a> <a class="button-link" href="/app">进入工作台</a> <button id="logout" type="button">退出登录</button></div>
</header>
<p id="admin-error" class="error" role="alert" aria-live="assertive" hidden></p>
<p id="admin-status" class="status" role="status" aria-live="polite"></p>

<section id="profile-section" aria-labelledby="profile-heading" aria-busy="true">
  <h2 class="section-title" id="profile-heading">安装档位（使用模式）</h2>
  <p id="profile-current" class="hint" role="status">正在读取实例档位…</p>
  <p class="hint">安装时默认使用「个人」档位；进入后台后可按需切换。切换只改变可用功能与默认工作区策略，<strong>不会删除或迁移已有数据</strong>。</p>
  <p id="legacy-notice" class="notice" hidden>既有实例保留 <code>legacy_seed</code> 合成种子区（ws_default）；真实数据请使用普通工作区，或按需在「设置 → 保险柜（可选）」启用保险柜。</p>
  <form id="profile-form">
    <div class="profile-grid" role="radiogroup" aria-label="安装档位">
      <label class="profile-option" for="profile-personal" data-profile="personal">
        <input class="profile-radio" type="radio" id="profile-personal" name="installProfile" value="personal">
        <span class="profile-preview" aria-hidden="true">
          <svg viewBox="0 0 240 132" role="img" aria-label="个人档界面示意">
            <rect class="w-bg" x="0" y="0" width="240" height="132" rx="10"/>
            <rect class="w-side" x="8" y="8" width="58" height="116" rx="8"/>
            <rect class="w-line w-strong" x="16" y="18" width="38" height="7" rx="3.5"/>
            <rect class="w-line" x="16" y="34" width="30" height="6" rx="3"/>
            <rect class="w-line w-faint" x="16" y="48" width="24" height="6" rx="3"/>
            <rect class="w-panel" x="76" y="8" width="156" height="32" rx="8"/>
            <rect class="w-line w-strong" x="88" y="20" width="66" height="8" rx="4"/>
            <rect class="w-chip" x="182" y="18" width="38" height="12" rx="6"/>
            <rect class="w-panel" x="76" y="48" width="156" height="32" rx="8"/>
            <rect class="w-line" x="88" y="60" width="48" height="7" rx="3.5"/>
            <rect class="w-panel" x="76" y="88" width="156" height="36" rx="8"/>
            <rect class="w-line w-faint" x="88" y="100" width="96" height="6" rx="3"/>
            <rect class="w-line w-faint" x="88" y="110" width="72" height="6" rx="3"/>
          </svg>
        </span>
        <span class="profile-option-head">
          <strong>个人</strong>
          <span class="profile-badge" data-profile-badge="personal" hidden>当前档位</span>
        </span>
        <span class="profile-option-desc">适合一个人使用：默认一个工作区，界面更简洁，隐藏邀请与工作区切换。</span>
        <span class="profile-option-points">最多 1 个活动普通工作区 · 可另开 1 个保险柜工作区 · 无邀请/切换</span>
      </label>
      <label class="profile-option" for="profile-team" data-profile="team">
        <input class="profile-radio" type="radio" id="profile-team" name="installProfile" value="team">
        <span class="profile-preview" aria-hidden="true">
          <svg viewBox="0 0 240 132" role="img" aria-label="团队档界面示意">
            <rect class="w-bg" x="0" y="0" width="240" height="132" rx="10"/>
            <rect class="w-side" x="8" y="8" width="66" height="116" rx="8"/>
            <rect class="w-line w-strong" x="16" y="16" width="40" height="7" rx="3.5"/>
            <rect class="w-panel" x="14" y="30" width="54" height="16" rx="5"/>
            <rect class="w-line w-faint" x="20" y="35" width="34" height="5" rx="2.5"/>
            <rect class="w-panel" x="14" y="50" width="54" height="16" rx="5"/>
            <rect class="w-line w-faint" x="20" y="55" width="28" height="5" rx="2.5"/>
            <rect class="w-panel" x="14" y="70" width="54" height="16" rx="5"/>
            <rect class="w-line w-faint" x="20" y="75" width="38" height="5" rx="2.5"/>
            <rect class="w-chip-soft" x="14" y="98" width="54" height="16" rx="5"/>
            <rect class="w-chip" x="22" y="103" width="38" height="6" rx="3"/>
            <rect class="w-panel" x="84" y="8" width="148" height="34" rx="8"/>
            <rect class="w-line w-strong" x="96" y="20" width="60" height="8" rx="4"/>
            <circle class="w-avatar" cx="196" cy="24" r="7"/>
            <circle class="w-avatar" cx="184" cy="24" r="7"/>
            <rect class="w-chip" x="204" y="19" width="22" height="10" rx="5"/>
            <rect class="w-panel" x="84" y="50" width="70" height="34" rx="8"/>
            <rect class="w-line w-faint" x="94" y="60" width="44" height="6" rx="3"/>
            <rect class="w-line w-faint" x="94" y="70" width="30" height="6" rx="3"/>
            <rect class="w-panel" x="162" y="50" width="70" height="34" rx="8"/>
            <rect class="w-line w-faint" x="172" y="60" width="44" height="6" rx="3"/>
            <rect class="w-line w-faint" x="172" y="70" width="30" height="6" rx="3"/>
            <rect class="w-panel" x="84" y="90" width="148" height="34" rx="8"/>
            <rect class="w-line w-faint" x="94" y="104" width="110" height="6" rx="3"/>
          </svg>
        </span>
        <span class="profile-option-head">
          <strong>团队</strong>
          <span class="profile-badge" data-profile-badge="team" hidden>当前档位</span>
        </span>
        <span class="profile-option-desc">适合多人协作：可创建多个工作区、邀请成员并按角色协作。</span>
        <span class="profile-option-points">多工作区 · 邀请成员与成员管理 · 创建默认团队工作区</span>
      </label>
      <label class="profile-option" for="profile-blank" data-profile="blank">
        <input class="profile-radio" type="radio" id="profile-blank" name="installProfile" value="blank">
        <span class="profile-preview" aria-hidden="true">
          <svg viewBox="0 0 240 132" role="img" aria-label="空白档界面示意">
            <rect class="w-bg" x="0" y="0" width="240" height="132" rx="10"/>
            <rect class="w-side" x="8" y="8" width="58" height="116" rx="8"/>
            <rect class="w-line w-strong" x="16" y="18" width="38" height="7" rx="3.5"/>
            <rect class="w-line w-faint" x="16" y="34" width="28" height="6" rx="3"/>
            <rect class="w-dash" x="80" y="16" width="152" height="100" rx="10"/>
            <circle class="w-plus" cx="156" cy="48" r="14"/>
            <rect class="w-plus-mark" x="154" y="40" width="4" height="16" rx="2"/>
            <rect class="w-plus-mark" x="148" y="46" width="16" height="4" rx="2"/>
            <rect class="w-line w-strong" x="112" y="72" width="88" height="8" rx="4"/>
            <rect class="w-chip" x="126" y="90" width="60" height="14" rx="7"/>
          </svg>
        </span>
        <span class="profile-option-head">
          <strong>空白</strong>
          <span class="profile-badge" data-profile-badge="blank" hidden>当前档位</span>
        </span>
        <span class="profile-option-desc">适合想从零开始的人：不预建任何工作区，首次进入后自行创建。</span>
        <span class="profile-option-points">无默认工作区 · 可自行创建工作区与邀请成员</span>
      </label>
    </div>
    <div class="actions"><button type="submit" id="profile-save">保存档位</button></div>
  </form>
</section>

<section id="plugins-section" aria-labelledby="plugins-heading" aria-busy="true">
  <h2 class="section-title" id="plugins-heading">实例插件</h2>
  <div id="agent-warning" class="notice warn" role="alert" hidden>
    <p id="agent-warning-text">已勾选 Agent 工作台但尚未安装/启用，可在此重试安装。</p>
    <button type="button" id="agent-retry">重试安装并启用 Agent 工作台</button>
  </div>
  <p id="plugins-empty" class="hint" hidden>暂无已安装插件。</p>
  <ul id="plugins-list" class="plugins-list"></ul>
  <p class="hint">仅从服务端本地 <code>--plugins-dir</code> 安装；Agent 工作台默认不授予任何权限。</p>
</section>

<section id="ops-section" aria-labelledby="ops-heading" aria-busy="true">
  <h2 class="section-title" id="ops-heading">备份调度状态</h2>
  <p class="hint">只读摘要：由 <code>hivepost-server-ops backup-scheduled</code> 在每次定时备份后写入 <code>data_dir/ops/backup-status.json</code>；不显示密码、连接串或密钥。</p>
  <p id="backup-status-summary" class="hint" role="status">正在读取备份状态…</p>
</section>

<section id="accounts-section" aria-labelledby="accounts-heading" aria-busy="true">
  <h2 class="section-title" id="accounts-heading">实例账号</h2>
  <div class="table-wrap">
  <table>
    <caption class="sr-only">实例账号列表</caption>
    <thead><tr><th scope="col">用户名</th><th scope="col">实例管理员</th><th scope="col">工作区角色</th><th scope="col">状态</th></tr></thead>
    <tbody id="accounts"><tr><td colspan="4">加载中…</td></tr></tbody>
  </table>
  </div>
</section>
</main>
<script src="__ADMIN_JS__" defer></script>
</body>
</html>
"#;

const HOME_HTML: &str = r#"<!doctype html>
<html lang="zh-CN" data-brand="__BRAND__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__BRAND__ 工作区</title>
<link rel="stylesheet" href="__HOME_CSS__">
</head>
<body>
<main>
<h1>__BRAND__ 工作区</h1>
<p>已登录：<strong id="user-name">__USERNAME__</strong></p>
<p>当前工作区：<span id="workspace-name">__WORKSPACE__</span></p>
<p>这里是登录后的工作区首页（S0-2 最小骨架；完整工作台与记录能力在后续切片提供）。</p>
<p><a href="/console">进入站点控制台</a></p>
<button id="logout" type="button">退出登录</button>
</main>
<script src="__HOME_JS__" defer></script>
</body>
</html>
"#;

const APP_HTML: &str = r#"<!doctype html>
<html lang="zh-CN" data-brand="__BRAND__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>__BRAND__ 工作区</title>
<link rel="stylesheet" href="__APP_CSS__">
</head>
<body data-wasm-asset="__APP_WASM__">
<main id="app">
<h1>__BRAND__ 工作区</h1>
<p id="status">正在加载…</p>
<noscript>需要启用 JavaScript 才能使用 Web 工作台。</noscript>
</main>
<script src="__APP_JS__" defer></script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_login_next_paths_whitelist_app_and_admin_only() {
        assert_eq!(
            allowed_login_next_paths("/admin"),
            vec![
                "/app".to_string(),
                "/app/".to_string(),
                "/admin".to_string()
            ]
        );
        assert_eq!(
            allowed_login_next_paths("/app"),
            vec!["/app".to_string(), "/app/".to_string()]
        );
        let assets = WebAppAssets::new(None);
        let html = assets.render_login_page("[\"/app\",\"/app/\",\"/admin\"]", "HivePost", None);
        assert!(html.contains(
            "data-allowed-next=\"[&quot;/app&quot;,&quot;/app/&quot;,&quot;/admin&quot;]\""
        ));
        assert!(html.contains("/app/assets/login."));
        assert!(html.contains("src=\"/app/assets/login."));
        assert!(html.contains("href=\"/app/assets/login."));
        assert!(!html.contains("<style"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("style="));
        assert!(LOGIN_JS.contains("dataset.allowedNext"));
        assert!(LOGIN_JS.contains("ALLOWED_NEXT.includes(next)"));
        assert!(LOGIN_JS.contains("safeNextTarget"));
        assert!(!LOGIN_JS.contains("next.startsWith('/')"));
    }

    #[test]
    fn pages_render_effective_site_name_and_maintenance_notice_safely() {
        let assets = WebAppAssets::new(None);
        let login =
            assets.render_login_page("[\"/app\"]", "我的 <站点>", Some("升级中 & <b>稍候</b>"));
        assert!(
            login.contains("<title>登录 · 我的 &lt;站点&gt;</title>"),
            "{login}"
        );
        assert!(login.contains("登录 我的 &lt;站点&gt;"), "{login}");
        assert!(login.contains("维护模式已开启"), "{login}");
        assert!(
            login.contains("升级中 &amp; &lt;b&gt;稍候&lt;/b&gt;"),
            "{login}"
        );
        assert!(!login.contains("<b>稍候"), "维护提示文案必须转义：{login}");
        assert!(!login.contains("__MAINTENANCE_NOTICE__"));
        // 未开启维护时不留公告占位。
        let plain = assets.render_login_page("[\"/app\"]", "HivePost", None);
        assert!(!plain.contains("维护模式已开启"));
        assert!(!plain.contains("class=\"notice\""));
        assert!(!plain.contains("__MAINTENANCE_NOTICE__"));

        let app = assets.render_page("我的站点");
        assert!(app.contains("<title>我的站点 工作区</title>"), "{app}");
        let admin = assets.render_admin_page("owner", "我的站点");
        assert!(
            admin.contains("<title>我的站点 实例管理后台</title>"),
            "{admin}"
        );
        let home = assets.render_home_page("owner", "默认工作区", "我的站点");
        assert!(home.contains("<title>我的站点 工作区</title>"), "{home}");
        assert!(home.contains("<h1>我的站点 工作区</h1>"), "{home}");
        let console = assets.render_console_page("owner", "默认工作区", "我的站点");
        assert!(
            console.contains("<title>我的站点 控制台</title>"),
            "{console}"
        );
        assert!(console.contains("data-brand=\"我的站点\""), "{console}");

        // 维护提示响应：API 为 503 JSON，页面为 503 提示页。
        let json_resp = maintenance_response("/api/state", "我的站点", Some("升级 & <结束>"));
        assert_eq!(json_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let html_resp = maintenance_response("/app", "我的 <站点>", Some("升级 & <结束>"));
        assert_eq!(html_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn web_app_assets_are_content_addressed_and_whitelisted() {
        let assets = WebAppAssets::new(Some(b"\0asm\x01\0\0\0synthetic".to_vec()));
        let page = assets.render_page("HivePost");
        assert!(page.contains("/app/assets/app."));
        assert!(page.contains("/app/assets/hivepost_workspace_wasm."));
        let js_name = assets.app_js_path.clone();
        let css_name = assets.app_css_path.clone();
        let wasm_name = assets.wasm_path.clone().unwrap();
        assert_eq!(
            assets.asset(&js_name).unwrap().0,
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            assets.asset(&css_name).unwrap().0,
            "text/css; charset=utf-8"
        );
        assert_eq!(assets.asset(&wasm_name).unwrap().0, "application/wasm");
        for (path, content_type, marker) in [
            (
                assets.login_js_path.clone(),
                "text/javascript; charset=utf-8",
                "ALLOWED_NEXT",
            ),
            (
                assets.login_css_path.clone(),
                "text/css; charset=utf-8",
                ".box",
            ),
            (
                assets.admin_js_path.clone(),
                "text/javascript; charset=utf-8",
                "api/platform/admin/accounts",
            ),
            (
                assets.admin_css_path.clone(),
                "text/css; charset=utf-8",
                ".section-title",
            ),
            (
                assets.home_js_path.clone(),
                "text/javascript; charset=utf-8",
                "logout",
            ),
            (
                assets.home_css_path.clone(),
                "text/css; charset=utf-8",
                "button",
            ),
            (
                assets.console_js_path.clone(),
                "text/javascript; charset=utf-8",
                "console",
            ),
            (
                assets.console_css_path.clone(),
                "text/css; charset=utf-8",
                ".console-root",
            ),
        ] {
            let (kind, bytes) = assets.asset(&path).unwrap();
            assert_eq!(kind, content_type);
            assert!(std::str::from_utf8(bytes).unwrap().contains(marker));
        }
        assert!(assets.asset("../app.js").is_none());
        assert!(assets.asset("unknown.js").is_none());
        let empty = WebAppAssets::new(None);
        assert!(empty.wasm_path.is_none());
        assert!(!empty
            .render_page("HivePost")
            .contains("hivepost_workspace_wasm"));

        let admin_html = assets.render_admin_page("<admin>", "HivePost");
        assert!(admin_html.contains("/app/assets/admin."));
        assert!(admin_html.contains("&lt;admin&gt;"));
        assert!(!admin_html.contains("<style"));
        assert!(!admin_html.contains("<script>"));
        assert!(!admin_html.contains("style="));
        let home_html = assets.render_home_page("alice", "ws_demo", "HivePost");
        assert!(home_html.contains("/app/assets/home."));
        assert!(home_html.contains("alice"));
        assert!(!home_html.contains("<style"));
        assert!(!home_html.contains("<script>"));
        for template in [LOGIN_HTML, ADMIN_HTML, HOME_HTML, APP_HTML, CONSOLE_HTML] {
            assert!(!template.contains("<style"));
            assert!(!template.contains("<script>"));
            assert!(!template.contains("style="));
            assert!(!template.contains("onclick="));
            assert!(!template.contains("onsubmit="));
        }
        assert!(!DEFAULT_CSP.contains("unsafe-inline"));
        assert!(!APP_CSP.contains("unsafe-inline"));
        assert!(APP_CSP.contains("script-src 'self' 'wasm-unsafe-eval'"));
        assert!(!DEFAULT_CSP.contains("wasm-unsafe-eval"));
        assert!(DEFAULT_CSP.contains("script-src 'self'"));
    }

    #[test]
    fn setup_policy_requires_token_when_configured_or_non_loopback_bind() {
        assert!(setup_allowed_policy(true, true, None, None));
        assert!(!setup_allowed_policy(false, true, None, None));
        assert!(!setup_allowed_policy(true, false, None, None));
        assert!(setup_allowed_policy(
            true,
            true,
            Some("setup-token"),
            Some("setup-token")
        ));
        assert!(!setup_allowed_policy(true, true, Some("setup-token"), None));
        assert!(!setup_allowed_policy(
            true,
            true,
            Some("setup-token"),
            Some("wrong-token")
        ));
        assert!(!setup_allowed_policy(
            false,
            false,
            Some("setup-token"),
            None
        ));
    }

    #[test]
    fn redirect_next_parameter_is_percent_encoded() {
        assert_eq!(percent_encode(b"/ops-panel"), "%2Fops-panel");
        assert_eq!(percent_encode(b"/a b"), "%2Fa%20b");
    }
}
