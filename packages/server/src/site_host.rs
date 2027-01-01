//! 站点目录模式与安装向导（WordPress 式交付形态）。
//!
//! 用 `--site-dir <dir>`（或 `HIVEPOST_SITE_ROOT`）启动时，一个目录就是一个站点：
//! - `config/hivepost.json` 存在 → 已安装：按站点配置（PG 连接串、监听地址、站点名）进入平台模式，
//!   数据/主题/插件/应用/备份都在站点目录下；
//! - 不存在 → 未安装：只提供安装向导（`/` 页面 + `/api/install/test-db` + `/api/install/run`），
//!   向导完成「测试 PG 连接 → 迁移建库 → 建首位管理员与默认工作区 → 原子写入 config/hivepost.json」
//!   后在同一进程内切到已安装路由（无需重启）。
//!
//! 安装策略与平台首次初始化一致：默认仅允许本机回环；远程安装需设置 `HIVEPOST_SETUP_TOKEN`
//! 并在 `X-Hivepost-Setup-Token` 请求头提交一次性令牌。安装失败（含数据库已有账号、配置写入失败）
//! 不会残留半安装状态供误用：配置只在账号创建成功后写入。
//!
//! 覆盖升级：zip 发行包覆盖解压只替换程序与内置资产；启动时先跑 [`hivepost_host::site_upgrade`]
//! （站点状态/迁移链，拒绝降级与数据超前），连接数据库时平台底座自动应用待执行的数据库迁移，
//! 内核构造时自动对齐内核状态（`align_state`）。

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hivepost_core::error::KernelError;
use hivepost_core::kernel::Kernel;
use hivepost_host::site::{SiteConfig, SiteLayout, SITE_CONFIG_REL_PATH, SITE_CONFIG_SCHEMA};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;

use crate::entry::{
    build_kernel, build_platform_router, ensure_platform_hsm_key, is_loopback, open_platform_db,
    KernelBoot, PlatformRouterBoot, PLATFORM_STARTUP_LOCK_KEY,
};
use crate::ext::product;
use crate::health::{self, HealthState};
use crate::logging::StructuredLogger;
use crate::platform::auth::{resolve_setup_options, validate_email, PlatformAuth};
use crate::platform::config::DatabaseConfig;
use crate::platform::db::{connect_verified, PlatformDb};
use crate::platform::metrics::Metrics;
use crate::platform::web::setup_allowed_policy;

const INSTALL_HTML: &str = include_str!("platform/web_app/install.html");
const INSTALL_CSS: &str = include_str!("platform/web_app/install.css");
const INSTALL_JS: &str = include_str!("platform/web_app/install.js");
const INSTALL_I18N_JS: &str = include_str!("platform/web_app/i18n.js");

const INSTALL_CSP: &str = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const INSTALL_BODY_LIMIT_BYTES: usize = 64 * 1024;

/// 站点目录模式启动参数（由 `entry::run_main` 从命令行/环境变量解析后传入）。
pub struct SiteRunArgs {
    pub site_dir: PathBuf,
    pub host: String,
    pub port: u16,
    pub host_explicit: bool,
    pub port_explicit: bool,
    pub hsm_key_arg: Option<String>,
    pub publisher_registry: Option<PathBuf>,
    pub registry_sync_url: Option<String>,
    pub registry_sync_interval_ms: Option<u64>,
    pub registry_envelope: Option<PathBuf>,
    pub logger: Arc<StructuredLogger>,
}

/// 站点运行期引导配置（启动已安装站点与安装完成后热切换共用；可克隆进安装状态）。
#[derive(Clone)]
struct SiteBoot {
    hsm_key_arg: Option<String>,
    publisher_registry: Option<PathBuf>,
    registry_sync_url: Option<String>,
    registry_sync_interval_ms: Option<u64>,
    registry_envelope: Option<PathBuf>,
    logger: Arc<StructuredLogger>,
}

impl SiteBoot {
    fn from_args(args: &SiteRunArgs) -> Self {
        Self {
            hsm_key_arg: args.hsm_key_arg.clone(),
            publisher_registry: args.publisher_registry.clone(),
            registry_sync_url: args.registry_sync_url.clone(),
            registry_sync_interval_ms: args.registry_sync_interval_ms,
            registry_envelope: args.registry_envelope.clone(),
            logger: args.logger.clone(),
        }
    }
}

/// 站点目录模式入口。
pub async fn run_site(args: SiteRunArgs) -> ExitCode {
    let layout = SiteLayout::new(args.site_dir.clone());
    if let Err(e) = layout.ensure_dirs() {
        eprintln!("站点目录初始化失败：{e}");
        return ExitCode::from(1);
    }
    // 覆盖升级自动迁移（站点侧）：先校验降级/超前并应用待执行的站点迁移，再接触数据库与内核。
    let upgrade = match hivepost_host::site_upgrade::apply_site_upgrade(&layout, program_version())
    {
        Ok(report) => report,
        Err(e) => {
            eprintln!(
                "站点升级检查失败（{}）：{e}",
                e.code().unwrap_or("site.state")
            );
            return ExitCode::from(1);
        }
    };
    if upgrade.upgraded() {
        let from = upgrade.from_version.as_deref().unwrap_or("未知");
        if upgrade.applied_migrations.is_empty() {
            println!(
                "站点已从 {from} 升级到 {}（无待应用的站点迁移；数据库 schema 迁移在连接数据库时自动执行）",
                upgrade.to_version
            );
        } else {
            println!(
                "站点已从 {from} 升级到 {}（应用 {} 项站点迁移：{}；数据库 schema 迁移在连接数据库时自动执行）",
                upgrade.to_version,
                upgrade.applied_migrations.len(),
                upgrade.applied_migrations.join("、")
            );
        }
    } else if upgrade.fresh {
        println!(
            "站点状态已初始化（站点 schema v{} · 程序 {}）",
            upgrade.to_schema, upgrade.to_version
        );
    }
    // 站点目录并入宿主主题/应用搜索路径（宿主按环境变量动态发现，不写死站点路径）。
    append_env_dir(hivepost_host::theme::THEMES_DIR_ENV, &layout.themes_dir());
    append_env_dir(
        hivepost_host::app_manifest::APPS_DIR_ENV,
        &layout.apps_dir(),
    );
    // 站点 plugins/ 为空时把内置默认插件复制进站点（站点目录自包含；已有插件时不覆盖）。
    if let Err(e) = seed_site_plugins(&layout) {
        eprintln!("站点插件初始化失败：{e}");
        return ExitCode::from(1);
    }
    let config = match SiteConfig::load(&layout) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("站点配置错误（{}）：{e}", e.code().unwrap_or("site.config"));
            return ExitCode::from(1);
        }
    };
    // 生效监听地址：命令行显式指定优先；否则已安装站点按 config.listen；未安装用命令行默认。
    let (host, port) = match &config {
        Some(cfg) if !args.host_explicit && !args.port_explicit => {
            parse_listen(&cfg.listen).unwrap_or_else(|| (args.host.clone(), args.port))
        }
        _ => (args.host.clone(), args.port),
    };
    let boot = SiteBoot::from_args(&args);
    match config {
        Some(cfg) => run_installed(layout, cfg, host, port, boot).await,
        None => run_uninstalled(layout, host, port, boot).await,
    }
}

async fn run_installed(
    layout: SiteLayout,
    cfg: SiteConfig,
    host: String,
    port: u16,
    boot: SiteBoot,
) -> ExitCode {
    let cookie_secure = cookie_secure(&host);
    let db_config = match DatabaseConfig::parse(&cfg.database_url) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("站点配置错误（{}）：{}", e.code, e.message);
            return ExitCode::from(1);
        }
    };
    let db = match open_platform_db(db_config).await {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let (app, setup_required) =
        match assemble_installed(&layout, db, &host, port, cookie_secure, &boot).await {
            Ok(value) => value,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        };
    let addr = format!("{host}:{port}");
    let listener = match crate::platform::deployment::bind_listener_with_retry(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("监听 {addr} 失败：{e}");
            return ExitCode::from(1);
        }
    };
    if !is_loopback(&host) {
        eprintln!(
            "警告：站点绑定在非回环地址 {host}：必须以 HTTPS 反向代理对外提供服务；会话 Cookie 已附带 Secure 属性（若直接以明文 HTTP 访问将无法保持登录）。"
        );
    }
    let site_name = crate::platform::console::effective_site_name(&layout.data_dir());
    println!(
        "「{site_name}」站点已启动（站点目录 {} · 配置 {} · 监听 {addr} · 登录入口 /login）",
        layout.root().display(),
        SITE_CONFIG_REL_PATH
    );
    if setup_required {
        println!(
            "首次启动：请打开 /login 初始化首个实例管理员（无默认账号）；远程或非回环绑定部署需设置 HIVEPOST_SETUP_TOKEN 并提交 X-Hivepost-Setup-Token，完成后立即清除该环境变量。"
        );
    }
    if let Some(plan) = crate::platform::site_backup::read_restore_plan(&layout.data_dir()) {
        let backup_dir =
            crate::platform::site_backup::backups_dir(&layout.data_dir()).join(&plan.backup_name);
        println!(
            "提示：检测到已安排的恢复任务（备份 {}，安排人 {}）；请停服后执行：hivepost-server-ops restore-site \"{}\" --site-dir \"{}\" --password-file <口令文件>",
            plan.backup_name,
            plan.requested_by,
            backup_dir.display(),
            layout.root().display()
        );
    }
    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(crate::platform::deployment::shutdown_signal())
    .await
    {
        eprintln!("服务退出：{e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// 组装已安装平台的运行态：启动期 advisory lock 内完成 HSM 密钥、内核构造与默认插件引导，
/// 再构造完整平台 HTTP 路由（启动与安装向导完成后的热切换共用）。
async fn assemble_installed(
    layout: &SiteLayout,
    db: Arc<PlatformDb>,
    host: &str,
    port: u16,
    cookie_secure: bool,
    boot: &SiteBoot,
) -> Result<(Router, bool), String> {
    let data_dir = layout.data_dir();
    db.acquire_session_advisory_lock(PLATFORM_STARTUP_LOCK_KEY)
        .await
        .map_err(|e| format!("平台启动串行化失败（{}）：{}", e.code, e.message))?;
    let prepared: Result<(Kernel, String), String> = (|| {
        let hsm_key_hex = ensure_platform_hsm_key(&data_dir, boot.hsm_key_arg.clone())?;
        let kernel = build_kernel(KernelBoot {
            data_dir: data_dir.clone(),
            sources_dir: layout.plugins_dir(),
            hsm_key_hex: hsm_key_hex.clone(),
            publisher_registry: boot.publisher_registry.clone(),
            registry_envelope: boot.registry_envelope.clone(),
            registry_sync_url: boot.registry_sync_url.clone(),
            registry_sync_interval_ms: boot.registry_sync_interval_ms,
        })?;
        Ok((kernel, hsm_key_hex))
    })();
    db.release_session_advisory_lock(PLATFORM_STARTUP_LOCK_KEY)
        .await;
    let (kernel, hsm_key_hex) = prepared?;
    build_platform_router(PlatformRouterBoot {
        db,
        kernel,
        data_dir: &data_dir,
        host,
        port,
        cookie_secure,
        hsm_key_hex: &hsm_key_hex,
        logger: boot.logger.clone(),
        app_publisher_registry: boot.publisher_registry.clone(),
        routes_path: layout.root().join("config").join("routes.json"),
    })
    .await
}

async fn run_uninstalled(layout: SiteLayout, host: String, port: u16, boot: SiteBoot) -> ExitCode {
    let installed: Arc<RwLock<Option<Router>>> = Arc::new(RwLock::new(None));
    let state = InstallState {
        layout: layout.clone(),
        host: host.clone(),
        port,
        cookie_secure: cookie_secure(&host),
        boot,
        installed: installed.clone(),
        installing: Arc::new(Mutex::new(())),
    };
    let install_app = install_routes().with_state(state);
    let ready_flag = installed.clone();
    let ready_check: health::ReadyCheck = Arc::new(move || {
        let flag = ready_flag.clone();
        Box::pin(async move { flag.read().await.is_some() })
    });
    let health_routes = health::routes(HealthState {
        ready_check: Some(ready_check),
        data_dir: layout.data_dir(),
    });
    let install_app = install_app.merge(health_routes);
    let app = Router::new()
        .fallback(site_dispatch)
        .with_state(SiteSwitch {
            install: install_app,
            installed,
        });
    let addr = format!("{host}:{port}");
    let listener = match crate::platform::deployment::bind_listener_with_retry(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("监听 {addr} 失败：{e}");
            return ExitCode::from(1);
        }
    };
    println!(
        "{} 站点尚未安装：请打开 http://{addr}/ 进入安装向导（站点目录 {}；安装完成后写 {}）",
        product().brand(),
        layout.root().display(),
        SITE_CONFIG_REL_PATH
    );
    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    {
        eprintln!("服务退出：{e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// 站点级模式切换：安装完成前走安装向导路由，完成后整站切到已安装平台路由（含健康探针与日志）。
#[derive(Clone)]
struct SiteSwitch {
    install: Router,
    installed: Arc<RwLock<Option<Router>>>,
}

async fn site_dispatch(State(switch): State<SiteSwitch>, req: Request) -> Response {
    let router = match switch.installed.read().await.clone() {
        Some(router) => router,
        None => switch.install.clone(),
    };
    match router.oneshot(req).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

#[derive(Clone)]
struct InstallState {
    layout: SiteLayout,
    host: String,
    port: u16,
    cookie_secure: bool,
    boot: SiteBoot,
    installed: Arc<RwLock<Option<Router>>>,
    installing: Arc<Mutex<()>>,
}

fn install_routes() -> Router<InstallState> {
    Router::new()
        .route("/", get(install_index))
        .route("/install.css", get(install_css))
        .route("/install.js", get(install_js))
        .route("/i18n.js", get(install_i18n_js))
        .route(
            "/api/install/test-db",
            post(install_test_db).layer(axum::extract::DefaultBodyLimit::max(
                INSTALL_BODY_LIMIT_BYTES,
            )),
        )
        .route(
            "/api/install/run",
            post(install_run).layer(axum::extract::DefaultBodyLimit::max(
                INSTALL_BODY_LIMIT_BYTES,
            )),
        )
}

async fn install_index(State(state): State<InstallState>) -> Response {
    if state.installed.read().await.is_some() {
        return RedirectTo::login();
    }
    let html = INSTALL_HTML.replace("__BRAND__", product().brand());
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, INSTALL_CSP),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response()
}

struct RedirectTo;

impl RedirectTo {
    fn login() -> Response {
        (StatusCode::SEE_OTHER, [(header::LOCATION, "/login")]).into_response()
    }
}

async fn install_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        INSTALL_CSS,
    )
        .into_response()
}

async fn install_i18n_js() -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        INSTALL_I18N_JS,
    )
        .into_response()
}

async fn install_js() -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        INSTALL_JS,
    )
        .into_response()
}

fn api_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": message.into(), "code": code })),
    )
        .into_response()
}

/// 安装请求策略：与平台首次初始化一致（回环，或配置并提交一次性 setup 令牌）。
fn install_allowed(
    headers: &HeaderMap,
    peer_loopback: bool,
    state: &InstallState,
) -> Result<(), Response> {
    let configured = std::env::var("HIVEPOST_SETUP_TOKEN").ok();
    let provided = headers
        .get("x-hivepost-setup-token")
        .and_then(|value| value.to_str().ok());
    if setup_allowed_policy(
        peer_loopback,
        is_loopback(&state.host),
        configured.as_deref(),
        provided,
    ) {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::FORBIDDEN,
            "install.forbidden",
            "首次安装仅允许本机回环访问；远程或非回环部署需设置 HIVEPOST_SETUP_TOKEN 并在 X-Hivepost-Setup-Token 请求头提供该一次性令牌",
        ))
    }
}

fn parse_json<T: serde::de::DeserializeOwned>(
    body: &Bytes,
    code: &'static str,
) -> Result<T, Response> {
    serde_json::from_slice::<T>(body).map_err(|_| {
        api_error(
            StatusCode::BAD_REQUEST,
            code,
            "请求体不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TestDbRequest {
    database_url: String,
}

async fn install_test_db(
    State(state): State<InstallState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = install_allowed(&headers, peer.ip().is_loopback(), &state) {
        return response;
    }
    if state.installed.read().await.is_some() {
        return api_error(
            StatusCode::CONFLICT,
            "install.already-installed",
            "站点已经安装完成",
        );
    }
    let request: TestDbRequest = match parse_json(&body, "install.shape") {
        Ok(value) => value,
        Err(response) => return response,
    };
    let db_config = match DatabaseConfig::parse(&request.database_url) {
        Ok(value) => value,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e.code, e.message),
    };
    let client = match connect_verified(&db_config).await {
        Ok(client) => client,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e.code, e.message),
    };
    // 只读探测库里是否已有站点账号（有则提醒换空库；不阻断测试连接本身）。
    let initialized = match client
        .query_one(
            "SELECT to_regclass('hivepost_platform.accounts')::text",
            &[],
        )
        .await
    {
        Ok(row) => {
            let table: Option<String> = row.get(0);
            match table {
                Some(_) => client
                    .query_one("SELECT count(*) FROM hivepost_platform.accounts", &[])
                    .await
                    .map(|r| r.get::<_, i64>(0) > 0)
                    .unwrap_or(false),
                None => false,
            }
        }
        Err(_) => false,
    };
    Json(json!({
        "ok": true,
        "target": db_config.display(),
        "initialized": initialized,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstallRunRequest {
    database_url: String,
    site_name: String,
    admin_username: String,
    admin_email: String,
    admin_password: String,
    #[serde(default)]
    listen: Option<String>,
}

async fn install_run(
    State(state): State<InstallState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = install_allowed(&headers, peer.ip().is_loopback(), &state) {
        return response;
    }
    if state.installed.read().await.is_some() {
        return api_error(
            StatusCode::CONFLICT,
            "install.already-installed",
            "站点已经安装完成",
        );
    }
    let _guard = match state.installing.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            return api_error(
                StatusCode::CONFLICT,
                "install.in-progress",
                "已有安装请求正在执行，请稍候",
            )
        }
    };
    if state.installed.read().await.is_some() {
        return api_error(
            StatusCode::CONFLICT,
            "install.already-installed",
            "站点已经安装完成",
        );
    }
    let request: InstallRunRequest = match parse_json(&body, "install.shape") {
        Ok(value) => value,
        Err(response) => return response,
    };
    // 站点名称（必填，1–80 字符，不含控制字符；同时作为默认工作区名称）。
    let site_name = request.site_name.trim().to_string();
    if site_name.is_empty()
        || site_name.chars().count() > 80
        || site_name.chars().any(char::is_control)
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "install.shape",
            "站点名称必填，需为 1–80 个字符且不含控制字符",
        );
    }
    // 管理员邮箱（必填，格式见 validate_email；用于账号登记与“用户名或邮箱”登录）。
    if let Err(err) = validate_email(&request.admin_email) {
        return err.into_response();
    }
    // 监听地址：显式传入优先，否则沿用当前实例的监听地址。
    let listen = request
        .listen
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}:{}", state.host, state.port));
    let db_config = match DatabaseConfig::parse(&request.database_url) {
        Ok(value) => value,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e.code, e.message),
    };
    // 安装向导不给用户出选择题：档位固定为个人（建一个默认工作区，名称=站点名称），
    // Agent 工作台默认不启用（避免安装期产生插件副作用）。
    let mut options = match resolve_setup_options(Some("personal"), Some(false), Some(&site_name)) {
        Ok(options) => options,
        Err(err) => return err.into_response(),
    };
    options.email = Some(request.admin_email.trim().to_string());
    // 配置目录可写性预检：失败时不留半安装状态。
    if let Err(message) = probe_config_writable(&state.layout) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "install.io", message);
    }
    let db = match open_platform_db(db_config).await {
        Ok(db) => db,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, "install.database-error", e),
    };
    if let Err(e) = db
        .acquire_session_advisory_lock(PLATFORM_STARTUP_LOCK_KEY)
        .await
    {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "install.busy",
            format!("平台启动串行化失败（{}）：{}", e.code, e.message),
        );
    }
    let request_id = format!("install-{}", hex::encode(rand::random::<[u8; 8]>()));
    let prepared: Result<(Kernel, String), Response> = prepare_install(
        &state,
        &db,
        &request,
        &request_id,
        options,
        site_name.clone(),
        listen,
    )
    .await;
    db.release_session_advisory_lock(PLATFORM_STARTUP_LOCK_KEY)
        .await;
    let (kernel, hsm_key_hex) = match prepared {
        Ok(value) => value,
        Err(response) => return response,
    };
    let router = match build_platform_router(PlatformRouterBoot {
        db,
        kernel,
        data_dir: &state.layout.data_dir(),
        host: &state.host,
        port: state.port,
        cookie_secure: state.cookie_secure,
        hsm_key_hex: &hsm_key_hex,
        logger: state.boot.logger.clone(),
        app_publisher_registry: state.boot.publisher_registry.clone(),
        routes_path: state.layout.root().join("config").join("routes.json"),
    })
    .await
    {
        Ok((router, _setup_required)) => router,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "install.internal", e),
    };
    *state.installed.write().await = Some(router);
    println!(
        "站点安装完成：{}（站点目录 {} · 管理员 {} · 登录入口 /login）",
        site_name,
        state.layout.root().display(),
        request.admin_username.trim()
    );
    Json(json!({
        "ok": true,
        "next": "/login",
        "siteName": site_name,
        "adminUsername": request.admin_username.trim(),
        "adminEmail": request.admin_email.trim(),
    }))
    .into_response()
}

/// 安装的准备阶段（数据库锁内）：建首位管理员 → 写站点配置。任一步失败都不写配置/不切路由。
async fn prepare_install(
    state: &InstallState,
    db: &Arc<PlatformDb>,
    request: &InstallRunRequest,
    request_id: &str,
    options: crate::platform::auth::SetupOptions,
    site_name: String,
    listen: String,
) -> Result<(Kernel, String), Response> {
    let data_dir = state.layout.data_dir();
    let hsm_key_hex = ensure_platform_hsm_key(&data_dir, state.boot.hsm_key_arg.clone())
        .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, "install.hsm", e))?;
    let kernel = build_kernel(KernelBoot {
        data_dir,
        sources_dir: state.layout.plugins_dir(),
        hsm_key_hex: hsm_key_hex.clone(),
        publisher_registry: state.boot.publisher_registry.clone(),
        registry_envelope: state.boot.registry_envelope.clone(),
        registry_sync_url: state.boot.registry_sync_url.clone(),
        registry_sync_interval_ms: state.boot.registry_sync_interval_ms,
    })
    .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, "install.kernel", e))?;
    let mut hsm_key_bytes = [0u8; 32];
    if let Ok(decoded) = hex::decode(&hsm_key_hex) {
        if decoded.len() == 32 {
            hsm_key_bytes.copy_from_slice(&decoded);
        }
    }
    let auth = Arc::new(PlatformAuth::new(
        db.clone(),
        hsm_key_bytes,
        Arc::new(Metrics::new()),
    ));
    match auth.setup_required().await {
        Ok(true) => {}
        Ok(false) => return Err(api_error(
            StatusCode::CONFLICT,
            "install.database-initialized",
            "该数据库已经有站点数据（已初始化管理员）；请换一个空数据库，或直接使用已有站点的配置",
        )),
        Err(_) => {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "install.database-error",
                "无法读取数据库初始化状态",
            ))
        }
    }
    if let Err(err) = auth
        .setup(
            request.admin_username.trim(),
            &request.admin_password,
            options,
            request_id,
        )
        .await
    {
        return Err(err.into_response());
    }
    let config = SiteConfig {
        schema: SITE_CONFIG_SCHEMA,
        listen,
        database_url: request.database_url.trim().to_string(),
        site_name: Some(site_name),
    };
    if let Err(e) = config.validate() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "site.config",
            format!("{e}"),
        ));
    }
    if let Err(e) = config.save(&state.layout) {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "install.config-write",
            format!("写入站点配置失败：{e}"),
        ));
    }
    Ok((kernel, hsm_key_hex))
}

fn probe_config_writable(layout: &SiteLayout) -> Result<(), String> {
    if let Err(e) = layout.ensure_dirs() {
        return Err(format!("站点目录不可用：{e}"));
    }
    let probe = layout.root().join("config").join(".install-probe");
    fs::write(&probe, b"ok").map_err(|e| format!("站点配置目录不可写：{e}"))?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// 监听地址解析（`host:port`，IPv6 用 `rsplit_once(':')` 取最后一段端口）。
fn parse_listen(listen: &str) -> Option<(String, u16)> {
    let (host, port) = listen.trim().rsplit_once(':')?;
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    let port: u16 = port.trim().parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

fn cookie_secure(host: &str) -> bool {
    hivepost_host::api::AppState::cookie_secure_from_env() || !is_loopback(host)
}

/// 当前程序版本（站点状态记录/升级判定用）。
fn program_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn seed_site_plugins(layout: &SiteLayout) -> Result<(), KernelError> {
    let plugins_dir = layout.plugins_dir();
    let has_plugin = fs::read_dir(&plugins_dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .any(|entry| entry.path().is_dir() && entry.path().join("plugin.json").is_file())
        })
        .unwrap_or(false);
    if has_plugin {
        return Ok(());
    }
    let defaults = product().default_plugin_sources();
    if !defaults.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(&defaults).map_err(|e| {
        KernelError::coded(
            "site.io",
            format!("读取默认插件目录失败（{}）：{e}", defaults.display()),
        )
    })?;
    for entry in entries.filter_map(|e| e.ok()) {
        let src = entry.path();
        if src.is_dir() && src.join("plugin.json").is_file() {
            let dst = plugins_dir.join(entry.file_name());
            if !dst.exists() {
                copy_dir_all(&src, &dst).map_err(|e| {
                    KernelError::coded(
                        "site.io",
                        format!("复制默认插件失败（{}）：{e}", dst.display()),
                    )
                })?;
            }
        }
    }
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_all(&entry.path(), &to)?;
        } else {
            fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// 把站点目录追加到宿主使用的目录列表环境变量（已包含则跳过）。
fn append_env_dir(key: &str, dir: &Path) {
    let mut paths: Vec<PathBuf> = std::env::var_os(key)
        .map(|raw| std::env::split_paths(&raw).collect())
        .unwrap_or_default();
    if !paths.iter().any(|p| p == dir) {
        paths.push(dir.to_path_buf());
        if let Ok(joined) = std::env::join_paths(paths) {
            std::env::set_var(key, joined);
        }
    }
}
