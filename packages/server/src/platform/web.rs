use super::auth::{LoginOutcome, PlatformAuth, PlatformSession};
use super::recovery_rate::RecoveryRateAttempt;
use super::routing::{HandoffTarget, HostAction};
const PASSWORD_RESET_TTL_SECS: u64 = 30 * 60;
const INVITE_TTL_SECS: u64 = 7 * 24 * 3600;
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

/// 平台 Web 统一严格 CSP（ADR 0110 S3-A）：`/login`、`/console` 与静态资产无
/// `'unsafe-inline'`；仅工作区页面 `/` 在 `script-src` 追加 `'wasm-unsafe-eval'`。
const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const APP_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
/// 服务端应用只读页面/资产严格 CSP（ADR 0109 §5.2；无内联脚本/第三方资源）。
pub const PLATFORM_APP_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
const APP_JS: &str = include_str!("web_app/app.js");
const APP_CSS: &str = include_str!("web_app/app.css");
pub const I18N_JS: &str = include_str!("web_app/i18n.js");
const LOGIN_JS: &str = include_str!("web_app/login.js");
const LOGIN_CSS: &str = include_str!("web_app/login.css");
const CONSOLE_JS: &str = include_str!("web_app/console.js");
const CONSOLE_CSS: &str = include_str!("web_app/console.css");
const STUDIO_JS: &str = include_str!("web_app/studio.js");
const STUDIO_CSS: &str = include_str!("web_app/studio.css");
const PUBLIC_CSS: &str = include_str!("web_app/public.css");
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
<script src="__I18N_JS__" defer></script>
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
    i18n_js_path: String,
    console_js_path: String,
    console_css_path: String,
    studio_js_path: String,
    studio_css_path: String,
    public_css_path: String,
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
            i18n_js_path: content_addressed("i18n", "js", I18N_JS.as_bytes()),
            console_js_path: content_addressed("console", "js", CONSOLE_JS.as_bytes()),
            console_css_path: content_addressed("console", "css", CONSOLE_CSS.as_bytes()),
            studio_js_path: content_addressed("studio", "js", STUDIO_JS.as_bytes()),
            studio_css_path: content_addressed("studio", "css", STUDIO_CSS.as_bytes()),
            public_css_path: content_addressed("public", "css", PUBLIC_CSS.as_bytes()),
            wasm,
            wasm_path,
        }
    }

    fn asset_url(name: &str) -> String {
        format!("/assets/{name}")
    }

    /// 公开只读页使用的外置样式表地址（内容寻址，随二进制内嵌）。
    pub fn public_css_url(&self) -> String {
        Self::asset_url(&self.public_css_path)
    }

    pub fn render_page(&self, site_name: &str) -> String {
        self.render_app_page(
            site_name,
            "workspace",
            "工作区",
            "<p class=\"hint\" id=\"app-view-hint\">工作区 · Agent 工作台 · 首次体验 · 设置 · 保险柜（可选）</p>",
            "需要启用 JavaScript 才能使用 Web 工作区。",
        )
    }

    /// `/account` 独立页面壳：只渲染账户设置视图（账号与安全 / TOTP / 隐私导出），
    /// 与 `/workspace` 的工作区、保险柜、首次体验视图分离；由同一 `app.js` 按视图构建。
    pub fn render_account_page(&self, site_name: &str, username: &str, is_admin: bool) -> String {
        let space_href = format!("/space/{}", percent_encode(username.trim().as_bytes()));
        let mut quick_nav = "<nav class=\"view-nav\" id=\"account-quick-nav\" aria-label=\"账户导航\"><a href=\"/workspace\">进入工作区</a><a href=\"/workspace#agent-workbench\">Agent 工作台</a><a href=\"/studio\">创作台</a>".to_string();
        if !username.trim().is_empty() {
            quick_nav.push_str(&format!(
                "<a href=\"{}\">我的个人空间</a>",
                escape_html(&space_href)
            ));
        }
        if is_admin {
            quick_nav.push_str("<a href=\"/console\">控制台</a>");
        }
        quick_nav.push_str("</nav>");
        let hint = format!(
            "<p class=\"hint\" id=\"app-view-hint\">公开资料 · 账号与安全 · 修改口令 · TOTP 两步验证 · 隐私与数据导出</p>{}",
            quick_nav
        );
        self.render_app_page(
            site_name,
            "account",
            "账户设置",
            &hint,
            "需要启用 JavaScript 才能使用账户设置。",
        )
    }

    fn render_app_page(
        &self,
        site_name: &str,
        view: &str,
        view_title: &str,
        view_hint: &str,
        noscript: &str,
    ) -> String {
        let wasm_attr = self
            .wasm_path
            .as_ref()
            .map(|name| Self::asset_url(name))
            .unwrap_or_default();
        APP_HTML
            .replace("__APP_JS__", &Self::asset_url(&self.app_js_path))
            .replace("__APP_CSS__", &Self::asset_url(&self.app_css_path))
            .replace("__APP_WASM__", &wasm_attr)
            .replace("__I18N_JS__", &Self::asset_url(&self.i18n_js_path))
            .replace("__BRAND__", &escape_html(site_name))
            .replace("__APP_VIEW__", view)
            .replace("__VIEW_TITLE__", view_title)
            .replace("__VIEW_HINT__", view_hint)
            .replace("__NOSCRIPT__", noscript)
    }

    pub fn render_studio_page(&self, site_name: &str, username: &str, is_admin: bool) -> String {
        let space_href = format!("/space/{}", percent_encode(username.trim().as_bytes()));
        let mut quick_nav = String::from(
            "<nav class=\"studio-nav\" id=\"studio-quick-nav\" aria-label=\"创作台导航\"><a href=\"/workspace\">进入工作区</a><a href=\"/workspace#agent-workbench\">Agent 工作台</a><a href=\"/account\">账户设置</a>",
        );
        if !username.trim().is_empty() {
            quick_nav.push_str(&format!(
                "<a href=\"{}\">我的个人空间</a>",
                escape_html(&space_href)
            ));
        }
        if is_admin {
            quick_nav.push_str("<a href=\"/console\">控制台</a>");
        }
        quick_nav.push_str("</nav>");
        STUDIO_HTML
            .replace("__STUDIO_JS__", &Self::asset_url(&self.studio_js_path))
            .replace("__STUDIO_CSS__", &Self::asset_url(&self.studio_css_path))
            .replace("__I18N_JS__", &Self::asset_url(&self.i18n_js_path))
            .replace("__BRAND__", &escape_html(site_name))
            .replace("__STUDIO_QUICK_NAV__", &quick_nav)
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
            .replace("__I18N_JS__", &Self::asset_url(&self.i18n_js_path))
            .replace("__ALLOWED_NEXT__", &escape_html(allowed_next_json))
            .replace("__MAINTENANCE_NOTICE__", &notice)
            .replace("__BRAND__", &escape_html(site_name))
    }

    pub fn render_console_page(&self, username: &str, workspace: &str, site_name: &str) -> String {
        CONSOLE_HTML
            .replace("__CONSOLE_CSS__", &Self::asset_url(&self.console_css_path))
            .replace("__CONSOLE_JS__", &Self::asset_url(&self.console_js_path))
            .replace("__I18N_JS__", &Self::asset_url(&self.i18n_js_path))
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
        if path == self.i18n_js_path {
            return Some((js, I18N_JS.as_bytes()));
        }
        if path == self.console_js_path {
            return Some((js, CONSOLE_JS.as_bytes()));
        }
        if path == self.console_css_path {
            return Some((css, CONSOLE_CSS.as_bytes()));
        }
        if path == self.studio_js_path {
            return Some((js, STUDIO_JS.as_bytes()));
        }
        if path == self.studio_css_path {
            return Some((css, STUDIO_CSS.as_bytes()));
        }
        if path == self.public_css_path {
            return Some((css, PUBLIC_CSS.as_bytes()));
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
    /// MCP HTTP 端点（`/mcp`）的本地 Bearer 令牌（`HIVEPOST_MCP_TOKEN`）；为空时不启用。
    pub mcp_token: Option<String>,
    /// 宿主内置只读工具注册表（`pluginId = "host"`，与插件动作共用待确认与审计链路）。
    pub host_tools: Arc<std::sync::Mutex<super::host_tools::HostToolRegistry>>,
    /// Agent 第一方系统应用的本机状态（对话/运行，`data/ops/agent.json`）。
    pub agent: Arc<std::sync::Mutex<super::agent::AgentStore>>,
    /// Agent 桌面桥状态（配对节点与本地能力任务，`data/ops/agent-bridge.json`）。
    pub bridge: Arc<std::sync::Mutex<super::agent_bridge::AgentBridgeStore>>,
    /// 作用域 API Token 状态（仅哈希，`data/ops/api-tokens.json`）。
    pub api_tokens: Arc<std::sync::Mutex<super::api_tokens::ApiTokenStore>>,
    /// Webhook 订阅与签名投递状态（`data/ops/webhooks.json`）。
    pub webhooks: Arc<std::sync::Mutex<super::webhooks::WebhookStore>>,
    /// 路由绑定表（`config/routes.json`，后置配置；未配置时为内置默认纯路径绑定）。
    pub routing: Arc<super::routing::RoutingStore>,
}

impl PlatformWebState {
    /// 会话 Cookie 的 `Domain=` 作用域：仅当绑定表显式启用 `sessionScope: shared-parent`
    /// 时共享到规范主域名，否则保持主机绑定 Cookie。
    fn cookie_domain(&self) -> Option<String> {
        self.routing.current().cookie_domain().map(str::to_string)
    }

    /// Host 守卫：基础允许集合（回环/绑定地址/`HIVEPOST_ALLOWED_HOSTS`）∪ 绑定表的精确主机
    /// 与规范主域名（热加载后立即生效）。
    pub(crate) fn host_allowed(&self, host_header: Option<&str>) -> bool {
        let Some(value) = host_header else {
            return false;
        };
        let lower = value.trim().to_ascii_lowercase();
        self.allowed_hosts.contains(&lower) || self.routing.current().allows_host(&lower)
    }

    /// Origin 守卫：Origin 的 authority 与 Host 使用同一允许集合（跨站写请求 fail-closed）。
    fn origin_allowed(&self, origin: Option<&str>) -> bool {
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
        self.host_allowed(Some(authority))
    }
}

#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub loopback: bool,
    pub source: String,
}

/// 平台模式 Web/认证/最小后台路由（S0-2）；不挂载旧单用户控制台鉴权路径。
pub fn router(state: PlatformWebState) -> Router {
    let protected = Router::new()
        .route("/workspace", get(web_app_page))
        .route("/studio", get(studio_page))
        .route("/account", get(account_page))
        .route("/console", get(super::console::console_page))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/auth/handoff", post(auth_handoff_issue))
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
        .merge(super::privacy::routes())
        .merge(super::profile::routes())
        .merge(super::tenant_domains::routes())
        .merge(super::console::routes())
        .merge(super::routing_console::routes())
        .merge(super::content::console_routes())
        .merge(super::content::studio_routes())
        .merge(super::media::studio_routes())
        .merge(super::media::console_routes())
        .merge(super::workspace_e2ee_http::routes())
        .merge(super::admin_plugins::routes())
        .merge(super::instance::routes())
        .merge(super::quota::routes())
        .merge(super::capability_api::routes())
        .merge(super::event_api::routes())
        .merge(super::api_tokens::console_routes())
        .merge(super::webhooks::console_routes())
        .merge(super::agent::routes())
        .merge(super::agent::member_routes())
        .merge(super::agent_bridge::console_routes())
        .merge(super::updates::console_routes())
        .merge(super::notices::console_routes())
        .merge(super::extension_updates::console_routes())
        .merge(super::rollback_points::console_routes())
        .merge(super::apps::http::routes())
        .merge(super::apps::lifecycle_http::routes())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            protected_guard,
        ));
    let public = Router::new()
        .route("/login", get(login_page))
        .route("/assets/{*path}", get(web_app_asset))
        .route("/api/auth/me", get(auth_me))
        .route("/api/auth/setup", post(auth_setup))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/login/totp", post(auth_login_totp))
        .route("/api/auth/handoff/exchange", post(auth_handoff_exchange))
        .route(
            "/api/auth/password-reset/request",
            post(password_reset_request),
        )
        .route(
            "/api/auth/password-reset/confirm",
            post(password_reset_confirm),
        )
        .route("/metrics", get(super::metrics::metrics_handler))
        .route("/mcp", post(super::capability_api::mcp_endpoint))
        .merge(super::integrations_api::routes())
        .merge(super::agent_bridge::node_routes())
        .merge(super::public_site::routes())
        .merge(super::media::public_routes())
        .merge(super::external_users::routes());
    let app = public
        .merge(protected)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            security_guard,
        ))
        .with_state(state.clone());
    // 子域名主机分发必须先于路由匹配执行（内部路径改写后要由主路由重新匹配，例如
    // `studio.<base>/` → `/studio`）：外层 Router 只用 `fallback_service` 承载完整内层路由，
    // 因此该中间件对每个请求最先运行（Host/Origin 守卫 → 子域名分发 → 内层路由）。
    Router::new()
        .fallback_service(app)
        .layer(axum::middleware::from_fn_with_state(state, host_dispatch))
}

/// 主机分发中间件（路由匹配之前）：先做 Host/Origin 守卫（防 DNS rebinding / 跨站写），
/// 再按 `HIVEPOST_BASE_DOMAIN` 执行子域名分发——规范跳转（302 no-store）、内部路径改写
/// （`space.<base>/{handle}` → `/space/{handle}`、`studio.<base>/` → `/studio`）或直接拒绝。
async fn host_dispatch(
    State(state): State<PlatformWebState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let host_header = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if !state.host_allowed(host_header) {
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
    if !state.origin_allowed(origin) {
        return json_error(
            StatusCode::FORBIDDEN,
            "auth.origin",
            "Origin 不在允许列表内",
        );
    }
    let scheme = if state.cookie_secure { "https" } else { "http" };
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let table = state.routing.current();
    match table.resolve(scheme, host_header, request.method(), path_and_query) {
        HostAction::Continue {
            rewritten_path: None,
        } => {}
        HostAction::Continue {
            rewritten_path: Some(rewritten),
        } => {
            let query = request
                .uri()
                .query()
                .map(|value| format!("?{value}"))
                .unwrap_or_default();
            match format!("{rewritten}{query}").parse::<axum::http::Uri>() {
                Ok(uri) => *request.uri_mut() = uri,
                Err(_) => return json_error(StatusCode::BAD_REQUEST, "http.uri", "请求路径非法"),
            }
        }
        HostAction::Redirect { location, status } => return redirect_response(status, &location),
        HostAction::Reject {
            status,
            code,
            message,
        } => return json_error(status, code, message),
    }
    next.run(request).await
}

async fn security_guard(
    State(state): State<PlatformWebState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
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
    let is_studio_page = request.uri().path() == "/studio";
    let is_web_app_page = matches!(request.uri().path(), "/workspace" | "/account");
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
            } else if is_studio_page {
                PLATFORM_APP_CSP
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
    let is_known_page = path == "/workspace"
        || path == "/account"
        || path == "/studio"
        || path == "/console"
        || path.starts_with("/console/plugin/")
        || path.starts_with("/apps/");
    let token = cookie_session_token(request.headers());
    let Some(token) = token else {
        return unauthorized_for(&state, request.headers(), &method, &path, is_known_page);
    };
    let session = match state.auth.authenticate(&token).await {
        Ok(Some(session)) => session,
        Ok(None) => {
            return unauthorized_for(&state, request.headers(), &method, &path, is_known_page)
        }
        Err(error) => return error.into_response(),
    };
    if let Some(log_ctx) = request.extensions().get::<RequestLogContext>() {
        log_ctx.set_actor(&session.username);
        log_ctx.set_workspace(session.workspace_id.as_deref().unwrap_or("none"));
    }
    // 控制台页面仅实例管理员可进；普通成员一律回到自己的公开个人空间。
    if path == "/console" && !session.instance_admin {
        return Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, member_space_path(&session.public_handle))
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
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
    if !restriction_allowed_path(&method, &path) && session.password_change_required {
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
    if path.starts_with("/api/platform/admin/") && !session.instance_admin {
        return json_error(
            StatusCode::FORBIDDEN,
            "auth.forbidden",
            "仅实例管理员可访问",
        );
    }
    if path.starts_with("/api/console/") && !session.instance_admin {
        return json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可访问控制台",
        );
    }
    request.extensions_mut().insert(session);
    next.run(request).await
}

/// 维护模式响应：`/api/*` 返回 503 JSON（`site.maintenance`），页面返回 503 极简提示页
/// （严格 CSP：无脚本；仅允许内联样式；文案做 HTML 转义）。
pub(crate) fn maintenance_response(path: &str, site_name: &str, message: Option<&str>) -> Response {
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

fn restriction_allowed_path(method: &Method, path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD)
        && (path == "/workspace"
            || path == "/account"
            || path == "/studio"
            || path == "/console"
            || path.starts_with("/console/plugin/"))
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

fn member_space_path(username: &str) -> String {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return "/workspace".to_string();
    }
    format!("/space/{}", percent_encode(trimmed.as_bytes()))
}

fn redirect_for_session(session: &PlatformSession) -> String {
    if session.password_change_required {
        "/account?onboarding=password".to_string()
    } else if session.instance_admin {
        "/console".to_string()
    } else {
        member_space_path(&session.public_handle)
    }
}

fn unauthorized_for(
    state: &PlatformWebState,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
    is_known_page: bool,
) -> Response {
    if matches!(*method, Method::GET | Method::HEAD) && !path.starts_with("/api/") {
        if !is_known_page {
            return json_error(StatusCode::NOT_FOUND, "http.not-found", "未找到页面");
        }
        // 精确绑定主机（如 `studio.<base>` / `admin.<base>`）上的受保护页面：统一回规范主域名
        // 登录页，登录后按 `next` 回到规范地址（跨主机共享会话由 `sessionScope: shared-parent` 显式启用）。
        let scheme = if state.cookie_secure { "https" } else { "http" };
        let host = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok());
        let table = state.routing.current();
        let login_origin = if table.is_secondary_host(host) {
            table.primary_origin(scheme, host).unwrap_or_default()
        } else {
            String::new()
        };
        let location = format!(
            "{login_origin}/login?next={}",
            percent_encode(path.as_bytes())
        );
        return redirect_response(StatusCode::FOUND, &location);
    }
    json_error(StatusCode::UNAUTHORIZED, "auth.required", "请先登录")
}

/// 跳转响应：`302`（临时）附 `Cache-Control: no-store`，`301`（永久）允许缓存。
fn redirect_response(status: StatusCode, location: &str) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(header::LOCATION, location);
    if status == StatusCode::FOUND {
        builder = builder.header(header::CACHE_CONTROL, "no-store");
    }
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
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
    // 租户主机一次性登录交接落地路径（页面表单 POST）：只接受 application/x-www-form-urlencoded
    // （其它内容类型 415 fail-closed），仅此一条最小页面路径例外（仍需 Host/Origin 守卫与路由分发）。
    if request.uri().path() == "/_handoff" {
        return *request.method() == Method::POST
            && content_type.is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
    }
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
    // 媒体上传路由接受原始 binary 字节（服务端按魔数嗅探 MIME；仍需会话 + CSRF；
    // 控制台接口仅实例管理员，创作台接口归属上传账号且只做图片上传）。
    if *request.method() == Method::POST
        && matches!(
            request.uri().path(),
            "/api/console/content/media/upload" | "/api/studio/content/media/upload"
        )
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
    // 备份导入与升级离线包上传是仅有的 application/zip 例外（仅该两条路由；仍需会话 + 实例管理员 + CSRF）。
    if *request.method() == Method::POST
        && matches!(
            request.uri().path(),
            "/api/console/backups/upload"
                | "/api/console/updates/upgrade/stage/upload"
                | "/api/console/updates/extensions/upload"
        )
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

pub(crate) fn cookie_session_token(headers: &HeaderMap) -> Option<String> {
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

pub(crate) fn session_cookie_header(token: &str, secure: bool, domain: Option<&str>) -> String {
    let domain_attr = domain
        .map(|value| format!("; Domain={value}"))
        .unwrap_or_default();
    format!(
        "hivepost_session={token}; Path=/; HttpOnly; SameSite=Strict{}{domain_attr}; Max-Age={}",
        if secure { "; Secure" } else { "" },
        super::auth::SESSION_TTL_SECS
    )
}

fn clear_session_cookie_header(secure: bool, domain: Option<&str>) -> String {
    let domain_attr = domain
        .map(|value| format!("; Domain={value}"))
        .unwrap_or_default();
    format!(
        "hivepost_session=; Path=/; HttpOnly; SameSite=Strict{}{domain_attr}; Max-Age=0",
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

/// 登录交接目标失败统一文案（不区分未绑定/保留字/旧 handle/停用账号/当前主机等具体原因）。
const HANDOFF_TARGET_ERROR: &str = "目标主机不可用";

fn allowed_login_next_paths() -> Vec<String> {
    vec![
        "/workspace".to_string(),
        "/console".to_string(),
        "/account".to_string(),
        "/studio".to_string(),
    ]
}

/// 主机间登录交接的 next 校验：只允许安全站内相对路径并命中既有登录 next 白名单
/// （拒绝 `//`、`scheme://`、反斜杠、控制字符/空白、查询片段与白名单外路径）。
fn validate_handoff_next_path(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.len() > 256 {
        return Err("nextPath 需为白名单内的站内相对路径");
    }
    if raw
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    {
        return Err("nextPath 不能包含控制字符、空白或反斜杠");
    }
    if raw.starts_with("//") || raw.contains("://") {
        return Err("nextPath 必须是站内相对路径，不能是协议地址或协议相对地址");
    }
    if !raw.starts_with('/') || raw.contains('?') || raw.contains('#') {
        return Err("nextPath 需为白名单内的站内相对路径（不含查询串或片段）");
    }
    if !allowed_login_next_paths()
        .iter()
        .any(|allowed| allowed == raw)
    {
        return Err("nextPath 不在允许的登录后落点白名单内");
    }
    Ok(raw.to_string())
}

/// 租户主机目标的 next 校验：只接受 `/`（缺省等价 `/`）；拒绝其它路径与非法输入
///（租户主机只读公开空间，`/workspace` 等在白名单内的路径在租户主机会立即跳回主域名）。
fn validate_tenant_handoff_next_path(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.len() > 256 {
        return Err("租户主机登录后仅接受根路径 /");
    }
    if raw
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    {
        return Err("nextPath 不能包含控制字符、空白或反斜杠");
    }
    if raw.starts_with("//") || raw.contains("://") {
        return Err("nextPath 必须是站内相对路径，不能是协议地址或协议相对地址");
    }
    if raw != "/" {
        return Err("租户主机登录后仅接受根路径 /");
    }
    Ok("/".to_string())
}

fn with_no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn sanitize_audit_host(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| !ch.is_control())
        .take(255)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 登录交接审计：仅记元信息（accountId / targetHost / reason / TTL / requestId），
/// 绝不落明文 code 或 next 路径内容。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_handoff_audit(
    state: &PlatformWebState,
    actor_id: Option<&str>,
    action: &'static str,
    outcome: &'static str,
    reason: &str,
    target_host: &str,
    request_id: &str,
    extra: Value,
) {
    let target = sanitize_audit_host(target_host);
    let mut detail = json!({
        "accountId": actor_id,
        "targetHost": target,
        "reason": reason,
        "requestId": request_id,
    });
    if action == "auth.handoff.issue" {
        detail["ttlSecs"] = json!(super::auth::HANDOFF_CODE_TTL_SECS);
    }
    if let (Some(detail_map), Some(extra_map)) = (detail.as_object_mut(), extra.as_object()) {
        for (key, value) in extra_map {
            detail_map.insert(key.clone(), value.clone());
        }
    }
    state
        .auth
        .record_instance_audit(
            actor_id,
            if actor_id.is_some() {
                "account"
            } else {
                "system"
            },
            action,
            outcome,
            Some(request_id),
            Some("host"),
            Some(&target),
            detail,
        )
        .await;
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
    let allowed = serde_json::to_string(&allowed_login_next_paths())
        .unwrap_or_else(|_| "[\"/workspace\",\"/console\",\"/account\",\"/studio\"]".to_string());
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
    let mut response = html_response_owned(
        state
            .web_app
            .render_login_page(&allowed, &site_name, notice),
    );
    if let Ok(csp) = header::HeaderValue::from_str(&login_page_csp(&state)) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    response
}

/// 登录页 CSP：沿用严格 `DEFAULT_CSP`；仅当绑定表存在租户主机时，把租户主机来源追加到
/// `form-action`（登录成功后外链脚本以跨源表单 POST 一次性 code 到租户主机 `/_handoff`）。
/// 无租户绑定时与 `DEFAULT_CSP` 完全一致；脚本/样式/连接等其余策略不变。
fn login_page_csp(state: &PlatformWebState) -> String {
    let scheme = if state.cookie_secure { "https" } else { "http" };
    state
        .routing
        .current()
        .with_tenant_form_action(DEFAULT_CSP, scheme)
}

async fn web_app_page(State(state): State<PlatformWebState>) -> Response {
    let site_name = super::console::effective_site_name(&state.data_dir);
    html_response_owned(state.web_app.render_page(&site_name))
}

async fn account_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let site_name = super::console::effective_site_name(&state.data_dir);
    html_response_owned(state.web_app.render_account_page(
        &site_name,
        &session.public_handle,
        session.instance_admin,
    ))
}

async fn studio_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let site_name = super::console::effective_site_name(&state.data_dir);
    html_response_owned(state.web_app.render_studio_page(
        &site_name,
        &session.public_handle,
        session.instance_admin,
    ))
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
                    "redirectTo": redirect_for_session(&session),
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
            let mut body = session_json(&outcome.issued);
            body["redirectTo"] = json!(redirect_for_session(&outcome.issued.session));
            body["installProfile"] = json!(outcome.install_profile.as_str());
            body["defaultWorkspaceId"] = json!(outcome.default_workspace_id);
            body["defaultWorkspaceName"] = json!(outcome.default_workspace_name);
            body["agentWorkbench"] = agent_report;
            merge_public_fields(&mut body, fields);
            let mut response = Json(body).into_response();
            if let Ok(cookie) = header::HeaderValue::from_str(&session_cookie_header(
                &outcome.issued.token,
                state.cookie_secure,
                state.cookie_domain().as_deref(),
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
            let mut body = session_json(&issued);
            merge_public_fields(&mut body, fields);
            let mut response = Json(body).into_response();
            if let Ok(cookie) = header::HeaderValue::from_str(&session_cookie_header(
                &issued.token,
                state.cookie_secure,
                state.cookie_domain().as_deref(),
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
            let mut body = session_json(&issued);
            merge_public_fields(&mut body, fields);
            let mut response = Json(body).into_response();
            if let Ok(cookie) = header::HeaderValue::from_str(&session_cookie_header(
                &issued.token,
                state.cookie_secure,
                state.cookie_domain().as_deref(),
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
            if let Ok(cookie) = header::HeaderValue::from_str(&clear_session_cookie_header(
                state.cookie_secure,
                state.cookie_domain().as_deref(),
            )) {
                response.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            response
        }
        Err(error) => error.into_response(),
    }
}

// -------------------- 主机间登录交接（host-only + 一次性 code） --------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HandoffIssueRequest {
    target_host: String,
    #[serde(default)]
    next_path: Option<String>,
}

/// 发起主机间登录交接：登录态 + CSRF；目标主机必须是当前生效绑定表的精确主机绑定或规范主域名，
/// 拒绝当前主机/未绑定主机/非法输入；返回一次性 code（仅本次响应回显，库中只存哈希）。
async fn auth_handoff_issue(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let request_id = request_ctx.request_id.clone();
    let account_id = session.account_id.clone();
    let request: HandoffIssueRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => {
            record_handoff_audit(
                &state,
                Some(&account_id),
                "auth.handoff.issue",
                "failure",
                "validation",
                "",
                &request_id,
                json!({}),
            )
            .await;
            return with_no_store(json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体必须包含 targetHost（可选 nextPath）且不得含未知字段",
            ));
        }
    };
    let table = state.routing.current();
    let target: HandoffTarget = match table.handoff_target(&request.target_host) {
        Ok(target) => target,
        Err(_) => {
            record_handoff_audit(
                &state,
                Some(&account_id),
                "auth.handoff.issue",
                "failure",
                "auth.handoff-target",
                &request.target_host,
                &request_id,
                json!({}),
            )
            .await;
            return with_no_store(json_error(
                StatusCode::BAD_REQUEST,
                "auth.handoff-target",
                HANDOFF_TARGET_ERROR,
            ));
        }
    };
    let target_host = target.host().to_string();
    let tenant_handle = target.tenant_handle().map(str::to_string);
    let current_host = super::routing::request_host_lower(&headers).unwrap_or_default();
    if current_host == target_host {
        record_handoff_audit(
            &state,
            Some(&account_id),
            "auth.handoff.issue",
            "failure",
            "current-host",
            &target_host,
            &request_id,
            json!({}),
        )
        .await;
        return with_no_store(json_error(
            StatusCode::BAD_REQUEST,
            "auth.handoff-target",
            HANDOFF_TARGET_ERROR,
        ));
    }
    // 租户目标（通配 `{handle}.<base>` 或自定义域）：派生 handle 必须是某启用账号的**当前**公开
    // handle（旧 handle/停用/不存在/保留字一律同一 400 文案，不向调用方区分具体原因）。
    if let Some(handle) = tenant_handle.as_deref() {
        let valid = matches!(
            super::content::active_public_handle_exists(&state, handle).await,
            Ok(true)
        );
        if !valid {
            record_handoff_audit(
                &state,
                Some(&account_id),
                "auth.handoff.issue",
                "failure",
                "auth.handoff-target",
                &target_host,
                &request_id,
                json!({}),
            )
            .await;
            return with_no_store(json_error(
                StatusCode::BAD_REQUEST,
                "auth.handoff-target",
                HANDOFF_TARGET_ERROR,
            ));
        }
    }
    let next_path = match request.next_path.as_deref() {
        None => tenant_handle.as_ref().map(|_| "/".to_string()),
        Some(raw) => {
            let validated = if tenant_handle.is_some() {
                validate_tenant_handoff_next_path(raw)
            } else {
                validate_handoff_next_path(raw)
            };
            match validated {
                Ok(path) => Some(path),
                Err(message) => {
                    record_handoff_audit(
                        &state,
                        Some(&account_id),
                        "auth.handoff.issue",
                        "failure",
                        "auth.handoff-next",
                        &target_host,
                        &request_id,
                        json!({}),
                    )
                    .await;
                    return with_no_store(json_error(
                        StatusCode::BAD_REQUEST,
                        "auth.handoff-next",
                        message,
                    ));
                }
            }
        }
    };
    match state
        .auth
        .issue_handoff(&session, &target_host, next_path.as_deref(), &request_id)
        .await
    {
        Ok(ticket) => {
            record_handoff_audit(
                &state,
                Some(&account_id),
                "auth.handoff.issue",
                "success",
                "issued",
                &ticket.target_host,
                &request_id,
                json!({ "hasNextPath": ticket.next_path.is_some() }),
            )
            .await;
            with_no_store(
                Json(json!({
                    "code": ticket.code,
                    "targetHost": ticket.target_host,
                    "expiresInSec": ticket.expires_in_secs,
                    "expiresAtMs": ticket.expires_at_ms,
                    "nextPath": ticket.next_path,
                }))
                .into_response(),
            )
        }
        Err(error) => {
            record_handoff_audit(
                &state,
                Some(&account_id),
                "auth.handoff.issue",
                "failure",
                error.code,
                &target_host,
                &request_id,
                json!({}),
            )
            .await;
            with_no_store(error.into_response())
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HandoffExchangeRequest {
    code: String,
    #[serde(default)]
    next_path: Option<String>,
}

/// 兑换主机间登录交接 code：公开路由（protected_guard 之外，经 Host/Origin 守卫）；
/// 原子单次消费后签发目标主机 host-only 会话（Set-Cookie 永不带 Domain，no-store）；
/// 错误统一 `auth.handoff-invalid`，不泄露码存在性/状态细节。
async fn auth_handoff_exchange(
    State(state): State<PlatformWebState>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let request_id = request_ctx.request_id.clone();
    let target_host = super::routing::request_host_lower(&headers).unwrap_or_default();
    let request: HandoffExchangeRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => {
            record_handoff_audit(
                &state,
                None,
                "auth.handoff.exchange",
                "failure",
                "validation",
                &target_host,
                &request_id,
                json!({}),
            )
            .await;
            return with_no_store(json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体必须包含 code（可选 nextPath）且不得含未知字段",
            ));
        }
    };
    let requested_next = match request.next_path.as_deref() {
        None => None,
        Some(raw) => {
            let tenant_target = state
                .routing
                .current()
                .tenant_handle_for_host(Some(&target_host))
                .is_some();
            let validated = if tenant_target {
                validate_tenant_handoff_next_path(raw)
            } else {
                validate_handoff_next_path(raw)
            };
            match validated {
                Ok(path) => Some(path),
                Err(message) => {
                    record_handoff_audit(
                        &state,
                        None,
                        "auth.handoff.exchange",
                        "failure",
                        "auth.handoff-next",
                        &target_host,
                        &request_id,
                        json!({}),
                    )
                    .await;
                    return with_no_store(json_error(
                        StatusCode::BAD_REQUEST,
                        "auth.handoff-next",
                        message,
                    ));
                }
            }
        }
    };
    if target_host.is_empty() {
        return with_no_store(json_error(
            StatusCode::UNAUTHORIZED,
            "auth.handoff-invalid",
            "登录交接码无效、已过期或不属于此主机",
        ));
    }
    let presented = cookie_session_token(&headers);
    match state
        .auth
        .exchange_handoff(
            &request.code,
            &target_host,
            presented.as_deref(),
            &request_id,
        )
        .await
    {
        Ok((issued, stored_next)) => {
            log_ctx.set_actor(&issued.session.username);
            log_ctx.set_workspace(issued.session.workspace_id.as_deref().unwrap_or("none"));
            let mut body = session_json(&issued);
            if let Some(path) = requested_next.or(stored_next) {
                body["redirectTo"] = json!(path);
            }
            let fields = match instance_public_fields(&state, Some(&issued.session)).await {
                Ok(value) => value,
                Err(response) => return with_no_store(response),
            };
            merge_public_fields(&mut body, fields);
            let mut response = Json(body).into_response();
            // host-only：签发目标主机主机绑定会话，Set-Cookie 永不带 Domain。
            if let Ok(cookie) = header::HeaderValue::from_str(&session_cookie_header(
                &issued.token,
                state.cookie_secure,
                None,
            )) {
                response.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            with_no_store(response)
        }
        Err(error) => with_no_store(error.into_response()),
    }
}

// -------------------- 实例后台 API --------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateAccountRequest {
    username: String,
    password: String,
    #[serde(default)]
    email: Option<String>,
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
    headers: HeaderMap,
    Json(request): Json<CreateAccountRequest>,
) -> Response {
    let email = request
        .email
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    match state
        .auth
        .create_account(
            &session,
            &request.username,
            &request.password,
            email.as_deref(),
            request.instance_admin,
            request.workspace_role.as_deref(),
            &request_ctx.request_id,
        )
        .await
    {
        Ok(value) => {
            if let Some(email) = email.as_deref() {
                if let Some(record) = issue_and_send_account_invite(
                    &state,
                    request.username.trim(),
                    email,
                    &request_base_url(&headers),
                )
                .await
                {
                    state
                        .auth
                        .record_instance_audit(
                            Some(&session.account_id),
                            "account",
                            "account.invite.sent",
                            "success",
                            Some(&request_ctx.request_id),
                            Some("account"),
                            Some(request.username.trim()),
                            json!({ "status": record.status, "reason": record.reason }),
                        )
                        .await;
                }
            }
            Json(value).into_response()
        }
        Err(error) => error.into_response(),
    }
}

pub(crate) fn request_base_url(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("localhost");
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .map(|value| {
            if value.eq_ignore_ascii_case("https") {
                "https"
            } else {
                "http"
            }
        })
        .unwrap_or("http");
    format!("{scheme}://{host}")
}

/// 为已有邮箱的新账号签发邀请令牌并发送设置口令邮件；返回通知记录（失败不阻断账号创建）。
pub(crate) async fn issue_and_send_account_invite(
    state: &PlatformWebState,
    username: &str,
    email: &str,
    base_url: &str,
) -> Option<super::notify::NotificationRecord> {
    let _ = email;
    let ticket = state
        .auth
        .issue_account_action_token(username, "invite", INVITE_TTL_SECS)
        .await
        .ok()
        .flatten()?;
    let site_name = super::console::effective_site_name(&state.data_dir);
    let link = format!("{base_url}/login?reset={}", ticket.token);
    let data_dir = state.data_dir.clone();
    let to = ticket.email.clone();
    let username = ticket.username.clone();
    tokio::task::spawn_blocking(move || {
        super::notify::notify_account_invite(
            &data_dir,
            &to,
            &site_name,
            &username,
            &link,
            INVITE_TTL_SECS / 3600,
            super::site_backup::now_unix_ms(),
        )
    })
    .await
    .ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PasswordResetRequestBody {
    identifier: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PasswordResetConfirmBody {
    token: String,
    password: String,
}

fn password_reset_accepted() -> Response {
    Json(json!({
        "ok": true,
        "message": "如果该账号绑定了邮箱且站点已启用邮件服务，重置链接已发送，请查收邮件。",
    }))
    .into_response()
}

/// 忘记口令：按用户名或邮箱申请重置。无论账号是否存在/是否有邮箱都返回同一提示，
/// 避免账号枚举；限速沿用恢复限速器（按标识与来源 IP）。
async fn password_reset_request(
    State(state): State<PlatformWebState>,
    Extension(peer): Extension<PeerInfo>,
    Extension(request_ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Json(request): Json<PasswordResetRequestBody>,
) -> Response {
    let identifier = request.identifier.trim().to_string();
    if identifier.is_empty()
        || identifier.chars().count() > 254
        || identifier.chars().any(char::is_control)
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "auth.validation",
            "请输入用户名或邮箱",
        );
    }
    let bucket_identifier = identifier.to_lowercase();
    let allowed = state
        .recovery_rate_limiter
        .allow_attempt(&RecoveryRateAttempt {
            account_id: "password-reset",
            workspace_id: &bucket_identifier,
            source_ip: &peer.source,
        })
        .await;
    match allowed {
        Ok(true) => {}
        Ok(false) => {
            return json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "auth.rate-limited",
                "请求过于频繁，请稍后再试",
            );
        }
        Err(_) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "platform.unavailable",
                "限速服务暂不可用，请稍后再试",
            );
        }
    }
    let ticket = match state
        .auth
        .issue_account_action_token(&identifier, "password_reset", PASSWORD_RESET_TTL_SECS)
        .await
    {
        Ok(Some(ticket)) => ticket,
        Ok(None) => return password_reset_accepted(),
        Err(error) => return error.into_response(),
    };
    let base_url = request_base_url(&headers);
    let link = format!("{base_url}/login?reset={}", ticket.token);
    let site_name = super::console::effective_site_name(&state.data_dir);
    let data_dir = state.data_dir.clone();
    let to = ticket.email.clone();
    let username = ticket.username.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        super::notify::notify_password_reset(
            &data_dir,
            &to,
            &site_name,
            &username,
            &link,
            PASSWORD_RESET_TTL_SECS / 60,
            super::site_backup::now_unix_ms(),
        )
    })
    .await
    .ok();
    let delivered = outcome
        .as_ref()
        .map(|record| record.status == "sent")
        .unwrap_or(false);
    state
        .auth
        .record_instance_audit(
            None,
            "system",
            "account.password-reset.requested",
            "success",
            Some(&request_ctx.request_id),
            Some("account"),
            Some(&ticket.account_id),
            json!({ "delivered": delivered }),
        )
        .await;
    password_reset_accepted()
}

/// 使用一次性令牌设置新口令（邀请/忘记口令共用）；令牌单次有效、限时、过期即拒。
async fn password_reset_confirm(
    State(state): State<PlatformWebState>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<PasswordResetConfirmBody>,
) -> Response {
    match state
        .auth
        .complete_account_action_token(&request.token, &request.password, &request_ctx.request_id)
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

fn session_json(issued: &super::auth::IssuedSession) -> Value {
    json!({
        "authRequired": true,
        "setupRequired": false,
        "authenticated": true,
        "user": user_json(&issued.session, &issued.workspaces),
        "csrfToken": issued.csrf_token,
        "expiresAtMs": issued.expires_at_ms,
        "redirectTo": redirect_for_session(&issued.session),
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
        "publicHandle": session.public_handle,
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
  <button id="forgot-link" class="link-btn" type="button">忘记密码？</button>
  <form id="reset-request-form" class="hidden" autocomplete="off" aria-busy="false">
    <p class="hint">输入账号用户名或绑定的邮箱，我们会向绑定邮箱发送一次性重置链接（30 分钟内有效）。</p>
    <label for="reset-identifier">用户名或邮箱</label>
    <input id="reset-identifier" name="reset-identifier" type="text" maxlength="254" autocomplete="username" spellcheck="false" required>
    <div id="reset-request-error" class="error" role="alert" aria-live="assertive" hidden></div>
    <p id="reset-request-progress" class="progress" role="status" aria-live="polite"></p>
    <button id="reset-request-submit" type="submit">发送重置邮件</button>
    <button id="reset-request-back" class="link-btn" type="button">返回登录</button>
  </form>
  <form id="reset-confirm-form" class="hidden" autocomplete="off" aria-busy="false">
    <p class="hint">请通过邮件中的链接设置新密码（至少 12 位，不能包含用户名；设置后其他会话会失效）。</p>
    <label for="reset-password">新密码</label>
    <input id="reset-password" name="reset-password" type="password" maxlength="128" autocomplete="new-password" spellcheck="false" required>
    <label for="reset-password-confirm">确认新密码</label>
    <input id="reset-password-confirm" name="reset-password-confirm" type="password" maxlength="128" autocomplete="new-password" spellcheck="false" required>
    <div id="reset-confirm-error" class="error" role="alert" aria-live="assertive" hidden></div>
    <p id="reset-confirm-progress" class="progress" role="status" aria-live="polite"></p>
    <button id="reset-confirm-submit" type="submit">设置新密码</button>
    <button id="reset-confirm-back" class="link-btn" type="button">返回登录</button>
  </form>
  <form id="totp-form" class="hidden" autocomplete="off" aria-busy="false">
    <p class="hint">密码校验通过。请输入认证器中的 6 位验证码，或一个一次性恢复码。</p>
    <label for="totp-code">TOTP 验证码或恢复码</label>
    <input id="totp-code" name="totp-code" type="text" maxlength="32" inputmode="text" autocomplete="one-time-code" spellcheck="false" required>
    <button id="totp-submit" type="submit">验证并登录</button>
  </form>
  <button id="lang-toggle" class="link-btn" type="button">EN</button>
  <p class="note">会话 12 小时有效；登录后的写操作会校验 CSRF 令牌。首次部署在完成管理员初始化前不会创建任何默认账号。管理员密码至少 12 个字符且不得为常见弱密码或包含用户名；两步验证（TOTP）为可选安全设置，可在登录后的「账户设置」（/account）绑定与导出本人数据。个人/团队档会创建默认普通工作区；可选择是否安装 Agent 工作台插件（不自动授予权限）。</p>
</main>
<script src="__LOGIN_JS__" defer></script>
<script src="__I18N_JS__" defer></script>
</body>
</html>
"#;

const APP_HTML: &str = r#"<!doctype html>
<html lang="zh-CN" data-brand="__BRAND__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>__BRAND__ __VIEW_TITLE__</title>
<link rel="stylesheet" href="__APP_CSS__">
</head>
<body data-wasm-asset="__APP_WASM__" data-app-view="__APP_VIEW__">
<main id="app" data-view="__APP_VIEW__">
<h1>__BRAND__ __VIEW_TITLE__</h1>
__VIEW_HINT__
<p id="status">正在加载…</p>
<noscript>__NOSCRIPT__</noscript>
</main>
<script src="__APP_JS__" defer></script>
<script src="__I18N_JS__" defer></script>
</body>
</html>
"#;

const STUDIO_HTML: &str = r#"<!doctype html>
<html lang="zh-CN" data-brand="__BRAND__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>__BRAND__ 创作台</title>
<link rel="stylesheet" href="__STUDIO_CSS__">
</head>
<body data-studio-shell="true">
<main id="studio-root">
<h1>__BRAND__ 创作台</h1>
__STUDIO_QUICK_NAV__
<p id="studio-status" role="status">正在加载…</p>
<noscript>需要启用 JavaScript 才能使用创作台。</noscript>
</main>
<script src="__STUDIO_JS__" defer></script>
<script src="__I18N_JS__" defer></script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_login_next_paths_whitelist_workspace_console_and_account() {
        assert_eq!(
            allowed_login_next_paths(),
            vec![
                "/workspace".to_string(),
                "/console".to_string(),
                "/account".to_string(),
                "/studio".to_string()
            ]
        );
        let assets = WebAppAssets::new(None);
        let html = assets.render_login_page(
            "[\"/workspace\",\"/console\",\"/account\",\"/studio\"]",
            "HivePost",
            None,
        );
        assert!(html.contains(
            "data-allowed-next=\"[&quot;/workspace&quot;,&quot;/console&quot;,&quot;/account&quot;,&quot;/studio&quot;]\""
        ));
        assert!(html.contains("/assets/login."));
        assert!(html.contains("src=\"/assets/login."));
        assert!(html.contains("href=\"/assets/login."));
        assert!(!html.contains("<style"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("style="));
        assert!(LOGIN_JS.contains("dataset.allowedNext"));
        assert!(LOGIN_JS.contains("ALLOWED_NEXT.includes(next)"));
        assert!(LOGIN_JS.contains("safeNextTarget"));
        assert!(LOGIN_JS.contains("next === \"/account\""));
        assert!(LOGIN_JS.contains("next === \"/studio\""));
        assert!(!LOGIN_JS.contains("next.startsWith('/')"));
    }

    #[test]
    fn tenant_login_return_flow_script_and_csp_are_narrow() {
        // 登录页脚本：跨源表单 POST 到服务端返回的 targetHost（禁止用 URL 参数拼主机/内联样式）。
        assert!(LOGIN_JS.contains("returnToTenant"));
        assert!(LOGIN_JS.contains("handoffToTenant"));
        assert!(LOGIN_JS.contains("\"X-Hivepost-CSRF\""));
        assert!(LOGIN_JS
            .contains("form.action = location.protocol + \"//\" + targetHost + \"/_handoff\""));
        assert!(LOGIN_JS.contains("form.hidden = true"));
        assert!(!LOGIN_JS.contains("innerHTML"));
        assert!(!LOGIN_JS.contains("style="));
        assert!(!LOGIN_JS.contains("style.display"));
        assert!(!LOGIN_JS.contains("returnToTenant + \"/_handoff\""));
        // 登录页模板/数据属性不变，返回租户参数只由脚本读取，不注入模板。
        let assets = WebAppAssets::new(None);
        let html = assets.render_login_page(
            "[\"/workspace\",\"/console\",\"/account\",\"/studio\"]",
            "HivePost",
            None,
        );
        assert!(html.contains(
            "data-allowed-next=\"[&quot;/workspace&quot;,&quot;/console&quot;,&quot;/account&quot;,&quot;/studio&quot;]\""
        ));
        assert!(!html.contains("returnToTenant"));
        assert!(!html.contains("_handoff"));
        // 默认绑定表无租户主机：登录页 CSP 与 DEFAULT_CSP 完全一致。
        assert_eq!(
            DEFAULT_CSP,
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        );
        // 租户表单 next 校验：仅 `/`（缺省等价 `/`）；其余一律拒绝。
        assert_eq!(validate_tenant_handoff_next_path("/"), Ok("/".to_string()));
        for bad in [
            "",
            "/workspace",
            "/console",
            "/account",
            "/studio",
            "//evil.test",
            "https://evil.test",
            "/\\evil.test",
            "/\n",
        ] {
            assert!(validate_tenant_handoff_next_path(bad).is_err(), "{bad}");
        }
        assert_eq!(
            validate_handoff_next_path("/workspace"),
            Ok("/workspace".to_string())
        );
        assert!(validate_handoff_next_path("/").is_err());
    }

    #[test]
    fn account_page_shell_is_separate_from_workspace() {
        let assets = WebAppAssets::new(Some(b"\0asm\x01\0\0\0synthetic".to_vec()));
        let account = assets.render_account_page("我的站点", "owner", true);
        assert!(
            account.contains("<title>我的站点 账户设置</title>"),
            "{account}"
        );
        assert!(account.contains("<h1>我的站点 账户设置</h1>"), "{account}");
        assert!(account.contains("data-app-view=\"account\""), "{account}");
        assert!(account.contains("账号与安全"), "{account}");
        assert!(account.contains("隐私与数据导出"), "{account}");
        assert!(account.contains("href=\"/workspace\""), "{account}");
        assert!(account.contains("href=\"/studio\""), "{account}");
        assert!(account.contains("href=\"/console\""), "{account}");
        assert!(account.contains("href=\"/space/owner\""), "{account}");
        assert!(!account.contains("<style"));
        assert!(!account.contains("<script>"));
        assert!(!account.contains("style="));
        assert!(!account.contains("onclick="));
        assert!(!account.contains("__APP_VIEW__"));
        assert!(!account.contains("__VIEW_HINT__"));
        let member_account = assets.render_account_page("站点", "member", false);
        assert!(member_account.contains("href=\"/workspace\""));
        assert!(!member_account.contains("href=\"/console\""));
        assert!(member_account.contains("href=\"/space/member\""));

        let workspace = assets.render_page("我的站点");
        assert!(workspace.contains("data-app-view=\"workspace\""));
        assert!(workspace.contains("<title>我的站点 工作区</title>"));
        assert!(!workspace.contains("账号与安全"), "{workspace}");
        assert!(!workspace.contains("security-panel"), "{workspace}");
        assert!(!workspace.contains("隐私与数据导出"), "{workspace}");
        assert!(!workspace.contains("href=\"/account\""), "{workspace}");
        // 同一 app.js 按视图切换；账号面板仅在 account 视图创建。
        assert!(APP_JS.contains("data-view"));
        assert!(APP_JS.contains("IS_ACCOUNT_VIEW"));
        assert!(APP_JS.contains("if (IS_ACCOUNT_VIEW)"));
        assert!(APP_JS.contains("security-panel"));
        assert!(APP_JS.contains("privacy-export-button"));
        assert!(APP_JS.contains("/api/account/privacy/export"));
        assert!(APP_JS.contains("nav-account-link"));
        assert!(APP_JS.contains("nav-workspace-link"));
        assert!(APP_JS.contains("nav-studio-link"));
        assert!(APP_JS.contains("/account?onboarding=password"));
        assert!(APP_JS.contains("/api/account/profile"));
        assert!(APP_JS.contains("profile-form"));
        assert!(APP_JS.contains("profile-avatar-upload"));
        assert!(APP_JS.contains("renderPublicProfileSection"));
        assert!(APP_JS.contains("publicHandle"));
        assert!(APP_JS.contains("/api/account/domain-requests"));
        assert!(APP_JS.contains("domain-request-form"));
        assert!(APP_JS.contains("domain-request-dns"));

        // 创作台页面壳与资源分离：登录后成员/管理员共用，含严格 CSP 外置资源。
        let studio = assets.render_studio_page("我的站点", "member", false);
        assert!(
            studio.contains("<title>我的站点 创作台</title>"),
            "{studio}"
        );
        assert!(studio.contains("<h1>我的站点 创作台</h1>"), "{studio}");
        assert!(studio.contains("data-studio-shell=\"true\""), "{studio}");
        assert!(studio.contains("href=\"/workspace\""), "{studio}");
        assert!(studio.contains("href=\"/account\""), "{studio}");
        assert!(studio.contains("href=\"/space/member\""), "{studio}");
        assert!(!studio.contains("href=\"/console\""), "{studio}");
        assert!(studio.contains("/assets/studio."), "{studio}");
        assert!(!studio.contains("<style"));
        assert!(!studio.contains("<script>"));
        assert!(!studio.contains("style="));
        assert!(!studio.contains("onclick="));
        assert!(!studio.contains("__STUDIO_QUICK_NAV__"));
        let studio_admin = assets.render_studio_page("我的站点", "owner", true);
        assert!(studio_admin.contains("href=\"/console\""), "{studio_admin}");
        for marker in [
            "/api/studio/content",
            "/api/studio/content/entries",
            "/api/studio/content/preview",
            "/api/studio/content/media/upload",
            "studio-entry-form",
            "studio-entry-list",
            "studio-new-entry",
            "studio-save-draft",
            "studio-publish",
            "studio-blocks",
            "studio-add-block",
            "studio-preview",
            "studio-featured",
            "studio-media-picker",
            "studio-media-grid",
            "/api/auth/me",
        ] {
            assert!(STUDIO_JS.contains(marker), "studio.js 缺少 {marker}");
        }
        for marker in [
            ".studio-card",
            ".studio-row",
            ".studio-editor",
            ".studio-badge",
            ".studio-block",
            ".studio-preview-doc",
            ".studio-media-grid",
            ".studio-modal",
        ] {
            assert!(STUDIO_CSS.contains(marker), "studio.css 缺少 {marker}");
        }
    }

    #[test]
    fn pages_render_effective_site_name_and_maintenance_notice_safely() {
        let assets = WebAppAssets::new(None);
        let login =
            assets.render_login_page("[\"/\"]", "我的 <站点>", Some("升级中 & <b>稍候</b>"));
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
        let plain = assets.render_login_page("[\"/\"]", "HivePost", None);
        assert!(!plain.contains("维护模式已开启"));
        assert!(!plain.contains("class=\"notice\""));
        assert!(!plain.contains("__MAINTENANCE_NOTICE__"));

        let app = assets.render_page("我的站点");
        assert!(app.contains("<title>我的站点 工作区</title>"), "{app}");
        assert!(app.contains("<h1>我的站点 工作区</h1>"), "{app}");
        let console = assets.render_console_page("owner", "默认工作区", "我的站点");
        assert!(
            console.contains("<title>我的站点 控制台</title>"),
            "{console}"
        );
        assert!(console.contains("data-brand=\"我的站点\""), "{console}");

        // 维护提示响应：API 为 503 JSON，页面为 503 提示页。
        let json_resp = maintenance_response("/api/state", "我的站点", Some("升级 & <结束>"));
        assert_eq!(json_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let html_resp = maintenance_response("/", "我的 <站点>", Some("升级 & <结束>"));
        assert_eq!(html_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn web_app_assets_are_content_addressed_and_whitelisted() {
        let assets = WebAppAssets::new(Some(b"\0asm\x01\0\0\0synthetic".to_vec()));
        let page = assets.render_page("HivePost");
        assert!(page.contains("/assets/app."));
        assert!(page.contains("/assets/hivepost_workspace_wasm."));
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
                assets.console_js_path.clone(),
                "text/javascript; charset=utf-8",
                "console",
            ),
            (
                assets.console_css_path.clone(),
                "text/css; charset=utf-8",
                ".console-root",
            ),
            (
                assets.studio_js_path.clone(),
                "text/javascript; charset=utf-8",
                "studio",
            ),
            (
                assets.studio_css_path.clone(),
                "text/css; charset=utf-8",
                ".studio-card",
            ),
        ] {
            let (kind, bytes) = assets.asset(&path).unwrap();
            assert_eq!(kind, content_type);
            assert!(std::str::from_utf8(bytes).unwrap().contains(marker));
        }
        assert!(assets.asset("../app.js").is_none());
        assert!(assets.asset("unknown.js").is_none());
        let (i18n_kind, i18n_bytes) = assets.asset(&assets.i18n_js_path).expect("i18n 资产可访问");
        assert_eq!(i18n_kind, "text/javascript; charset=utf-8");
        let i18n_text = std::str::from_utf8(i18n_bytes).unwrap();
        assert!(i18n_text.contains("Forgot password?"));
        let public_url = assets.public_css_url();
        assert!(public_url.starts_with("/assets/public.") && public_url.ends_with(".css"));
        let public_name = public_url.trim_start_matches("/assets/");
        let (public_kind, public_bytes) = assets.asset(public_name).expect("公开页样式资产可访问");
        assert_eq!(public_kind, "text/css; charset=utf-8");
        assert!(std::str::from_utf8(public_bytes)
            .unwrap()
            .contains(".hp-public"));
        assert!(page.contains("/assets/i18n."));
        let login_page = assets.render_login_page("[\"/\"]", "站点", None);
        assert!(login_page.contains("/assets/i18n."));
        let console_page = assets.render_console_page("owner", "工作区", "站点");
        assert!(console_page.contains("/assets/i18n."));
        let empty = WebAppAssets::new(None);
        assert!(empty.wasm_path.is_none());
        assert!(!empty
            .render_page("HivePost")
            .contains("hivepost_workspace_wasm"));

        for template in [LOGIN_HTML, APP_HTML, STUDIO_HTML, CONSOLE_HTML] {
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
    fn console_assets_expose_tokens_skeletons_and_settings_search() {
        let mut defined = std::collections::BTreeSet::new();
        for line in CONSOLE_CSS.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("--") {
                if let Some((name, _)) = rest.split_once(':') {
                    defined.insert(format!("--{}", name.trim()));
                }
            }
        }
        for required in [
            "--bg",
            "--accent",
            "--overlay",
            "--overlay-strong",
            "--on-solid",
            "--surface-frame",
            "--surface-qr",
            "--space-4",
            "--sidebar-width",
            "--radius-sm",
            "--radius-md",
            "--radius-pill",
            "--shadow-modal",
            "--z-toast",
            "--text-base",
            "--weight-bold",
            "--leading-normal",
            "--duration-fast",
            "--skeleton-base",
            "--skeleton-highlight",
        ] {
            assert!(defined.contains(required), "缺少设计令牌 {required}");
        }
        let mut rest = CONSOLE_CSS;
        while let Some(idx) = rest.find("var(--") {
            let after = &rest[idx + "var(--".len()..];
            let name = after.split([')', ',']).next().unwrap_or_default().trim();
            assert!(
                defined.contains(&format!("--{name}")),
                "引用了未定义令牌 --{name}"
            );
            rest = after;
        }
        let dark_part = CONSOLE_CSS
            .split("[data-color-scheme=\"dark\"]")
            .nth(1)
            .unwrap_or_default();
        for required in [
            "--bg:",
            "--overlay:",
            "--skeleton-base:",
            "--skeleton-highlight:",
        ] {
            assert!(dark_part.contains(required), "暗色主题缺少 {required}");
        }
        for marker in [
            ".skeleton",
            "@keyframes skeleton-shimmer",
            "prefers-reduced-motion",
            ".settings-search",
            ".state-card",
            ".batch-bar",
            ".batch-check-cell",
            ".media-card.is-selected",
            ".theme-shot-wrap",
            ".theme-shot",
            ".agent-context-sources",
            ".agent-context-meta",
            ".agent-citation",
            ".agent-streaming",
            ".agent-msg.is-streaming",
            ".agent-conv-toolbar",
            ".agent-msg-copy",
            ".agent-rename-form",
            ".agent-run-detail",
            ".agent-context-list",
            ".content-blocks",
            ".content-block",
            ".content-preview-doc",
            ".content-preview-issue",
        ] {
            assert!(CONSOLE_CSS.contains(marker), "console.css 缺少 {marker}");
        }
        assert!(PUBLIC_CSS.contains(".hp-plugin-block"));
        assert!(!CONSOLE_CSS.contains("font-size: 12.5px"));
        assert!(!CONSOLE_CSS.contains("border-radius: 999px"));
        for marker in [
            "SETTINGS_CATEGORIES",
            "filterSettingsCategories",
            "settingsHitsBanner",
            "skeletonView",
            "skeletonInline",
            "errorStateCard",
            "settingsQuery",
            "搜索设置项…",
            "没有找到匹配的设置项",
            "createBatchBar",
            "runBatchItems",
            "showBatchResultDialog",
            "reportBatchOutcome",
            "batchSelectionIds",
            "batchSelectionPrune",
            "runContentBatchStatus",
            "runContentBatchDelete",
            "runMediaBatchDelete",
            "runBackupBatchDelete",
            "contentSelected",
            "mediaSelected",
            "backupSelected",
            "batch-check-cell",
            "media-select-row",
            "batch-inline-check",
            "theme-shot-wrap",
            "theme-shot",
            "/screenshot",
            "/preview",
            "pluginEvents",
            "eventSource === 'plugin'",
            "event-publish-target",
            "event-publish-payload",
            "/api/console/events/publish",
            "recentEvents",
            "integrations",
            "viewIntegrations",
            "/api/console/integrations/tokens",
            "/api/console/integrations/webhooks",
            "integrationReveal",
            "X-HivePost-Signature",
            "api/integrations/v1/events",
            "integration-scopes",
            "renderAgentContextCard",
            "renderAgentContextMeta",
            "saveAgentContext",
            "agentContextFormFrom",
            "/api/console/agent/context",
            "host__context-search",
            "apiNdjson",
            "agentStreaming",
            "agentStreamEventHandler",
            "?stream=1",
            "取消生成",
            "正在生成…",
            "filterAgentConversations",
            "renameAgentConversation",
            "/rename",
            "agent-msg-copy",
            "agentRunFocus",
            "renderAgentRunDetail",
            "agent-rename-input",
            "agent-conv-search",
            "agent-conv-status",
            "pluginBlocksBox",
            "renderContentBlockCard",
            "renderContentBlocks",
            "createContentBlock",
            "/api/console/content/preview",
            "content-preview-doc",
            "content-block-add",
            "pluginBlocks",
            "routing",
            "viewRouting",
            "/api/console/routing",
            "/api/console/routing/preview",
            "saveRoutingDraft",
            "routing.confirm-required",
            "routingDraftFrom",
            "routingBindingRow",
            "resetRoutingDefaults",
            "runRoutingPreview",
            "routingPreviewHost",
            "routing-preview-result",
            "routing-binding-row",
            "/api/console/routing/domain-requests",
            "viewRoutingDomainRequests",
            "approveRoutingDomainRequest",
            "rejectRoutingDomainRequest",
            "routing-domain-requests-card",
        ] {
            assert!(CONSOLE_JS.contains(marker), "console.js 缺少 {marker}");
        }
        for id in [
            "'site'",
            "'mode'",
            "'smtp'",
            "'maintenance'",
            "'backup'",
            "'account'",
            "'about'",
        ] {
            assert!(
                CONSOLE_JS.contains(&format!("id: {id}")),
                "设置搜索索引缺少分类 {id}"
            );
        }
        for call in [
            "loadingCard('正在读取站点概况…', 'overview')",
            "loadingCard(state.routeError || '正在读取内容…', 'table')",
            "loadingCard(state.routeError || '正在读取媒体库…', 'grid')",
            "loadingCard('正在读取站点设置…', 'form')",
            "loadingCard('正在读取备份状态…', 'cards')",
            "skeletonInline('正在读取定时备份计划…')",
            "skeletonInline('正在读取保留策略…')",
            "loadingCard('正在读取集成配置…', 'cards')",
            "loadingCard('正在读取路由绑定…', 'cards')",
        ] {
            assert!(
                CONSOLE_JS.contains(call),
                "console.js 缺少骨架屏接入 {call}"
            );
        }
        for entry in [
            "'搜索设置项…': 'Search settings…'",
            "'清空搜索': 'Clear search'",
            "'没有找到匹配的设置项': 'No matching settings found'",
            "'加载失败': 'Failed to load'",
            "'集成': 'Integrations'",
            "'创建 API Token': 'Create API token'",
            "'Webhook 签名密钥': 'Webhook signing secret'",
            "'集成接口（Bearer Token）': 'Integration API (Bearer token)'",
            "'批量删除': 'Batch delete'",
            "'批量操作部分失败': 'Some batch actions failed'",
            "'选中的恢复前安全备份默认受保护，确认后还需要再次显式确认。被恢复计划引用的备份会被服务端拒绝删除。':",
            "'预览': 'Preview'",
            "'主题预览图': 'Theme preview image'",
            "'插件自定义事件': 'Plugin custom events'",
            "'发布插件事件': 'Publish plugin event'",
            "'事件已发布：{kind}': 'Event published: {kind}'",
            "'插件事件': 'Plugin event'",
            "'站点上下文': 'Site context'",
            "'保存上下文配置': 'Save context settings'",
            "'上下文引用': 'Context citations'",
            "'已选 {n} 个来源': 'Selected {n} sources'",
            "'正在生成…': 'Generating…'",
            "'取消生成': 'Cancel generation'",
            "'流式响应失败': 'Streaming response failed'",
            "'搜索对话标题或 ID…': 'Search conversation title or ID…'",
            "'全部状态': 'All statuses'",
            "'显示 {shown} / {total} 个对话': 'Showing {shown} of {total} conversations'",
            "'重命名': 'Rename'",
            "'对话已重命名': 'Conversation renamed'",
            "'复制引用': 'Copy citations'",
            "'片段 {n} 字符': 'Snippet {n} chars'",
            "'运行详情': 'Run details'",
            "'查看详情': 'View details'",
            "'查看中': 'Viewing'",
            "'模型调用 {n} 次': 'Model calls: {n}'",
            "'输入 {p} · 输出 {c} · 总计 {t} Token': 'Prompt {p} · Completion {c} · Total {t} tokens'",
            "'自定义块': 'Custom blocks'",
            "'正文区块': 'Body blocks'",
            "'添加区块': 'Add block'",
            "'预览 / 校验': 'Preview / validate'",
            "'校验通过，共 {n} 个区块': 'Validated: {n} blocks'",
            "'校验未通过，共 {n} 个问题': 'Validation failed: {n} issues'",
            "'插件自定义块': 'Plugin custom blocks'",
            "'上传图片': 'Upload image'",
            "'选择封面图': 'Choose featured image'",
            "'媒体库暂无图片，可在上方上传。': 'No images in the library yet. Upload one above.'",
            "'按文件名或 alt 搜索图片…': 'Search images by filename or alt…'",
            "'公开资料': 'Public profile'",
            "'保存公开资料': 'Save public profile'",
            "'查看公开主页': 'View public page'",
            "'模型网关：{gateway} · 工具策略：{policy} · 上下文来源：{sources} · 定时任务：{tasks} 个 · 桌面桥节点：{nodes} 个（只读）':",
            "'工具结果 · {tool}': 'Tool result · {tool}'",
            "'调用工具 {tool}': 'Tool call: {tool}'",
            "'等待工具审批（{count} 个待处理调用）': 'Waiting for tool approval ({count} pending calls)'",
            "'你 · {time}': 'You · {time}",
            "'Agent · 正在回复…': 'Agent · replying…'",
            "'Agent · 正在取消…': 'Agent · cancelling…'",
            "'路由与域名': 'Routing & domains'",
            "'编辑路由绑定表并预览 Host + method + path 的解析结果；控制台只做表的编辑器，分发规则不变。':",
            "'环境变量 {name}': 'Environment variable {name}'",
            "'内置默认（纯路径模型）': 'Built-in defaults (path-only model)'",
            "'当前生效绑定（只读）': 'Active bindings (read-only)'",
            "'确认危险的路由变更': 'Confirm dangerous routing changes'",
            "'恢复内置默认路由': 'Restore built-in default routing'",
            "'解析预览': 'Resolution preview'",
            "'预览解析': 'Preview resolution'",
            "'路由绑定已保存并热加载生效': 'Route bindings saved and hot-reloaded'",
            "'删除或更换 canonical 绑定（该业务面规范入口会改变）': 'Remove or replace a canonical binding (the surface canonical entry changes)'",
            "'自定义域名': 'Custom domain'",
            "'路由与租户域': 'Routing & tenant domains'",
            "'同步租户绑定 handle': 'Sync tenant binding handle'",
            "'已同步租户绑定 handle 并热加载生效': 'Tenant binding handle synced and hot-reloaded'",
            "'批准自定义域申请': 'Approve custom domain request'",
            "'拒绝自定义域申请': 'Reject custom domain request'",
        ] {
            assert!(I18N_JS.contains(entry), "i18n.js 缺少词条 {entry}");
        }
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
