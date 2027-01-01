use crate::health::{self, HealthState};
use crate::logging::{self, LogLayerState, StructuredLogger};
#[cfg(feature = "platform")]
use crate::platform::{
    auth::PlatformAuth,
    config::{DatabaseConfig, PlatformConfig},
    db::PlatformDb,
    recovery_rate::PgRecoveryRateLimiter,
    web::{self as platform_web, PlatformWebState},
    workspace_e2ee::WorkspaceE2eeRepository,
};
use axum::{
    http::header,
    middleware,
    response::{Html, IntoResponse},
    routing::get,
    Router,
};
use hivepost_core::auth::ServerAuth;
use hivepost_core::kernel::{HostProfile, Kernel};
use hivepost_core::sync_relay::{SyncRelayConfig, SyncRelayLimits};
use hivepost_core::web_assets::{APP_JS, INDEX_HTML, PANEL_SDK_JS, STYLE_CSS};
use hivepost_host::api::{self, AppState};
use rand::rngs::OsRng;
use rand::RngCore;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const DEFAULT_PORT: u16 = 4318;
const PLATFORM_KEY_FILE: &str = "platform-hsm.key";

/// 服务器宿主声明的真实能力集（ADR 0084：能力由宿主侧声明并注入 HostProfile，内核不再内置）。
const SERVER_CAPABILITIES: &[&str] = &[
    "wasm-engine",
    "crypto-sha256",
    "js-runtime",
    "cloud-recovery",
    "always-online",
    "pick-write",
    "network",
    "public-entry",
];

fn server_host_profile(platform_hsm_key_hex: &str) -> HostProfile {
    HostProfile::new(
        "服务器参考宿主",
        env!("CARGO_PKG_VERSION"),
        SERVER_CAPABILITIES,
    )
    .with_platform_hsm_key(platform_hsm_key_hex)
    .with_default_plugins(&["fact-log", "user-admin"])
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn app_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

async fn style_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE_CSS,
    )
}

async fn panel_sdk_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        PANEL_SDK_JS,
    )
}

/// 默认路径：打包版按 exe 相邻的 `../plugins` / `./plugins` 找插件目录；
/// 开发期（target/release 或 target/debug）回退到源码目录的 plugins 与 .data-server。
fn default_paths() -> (PathBuf, PathBuf) {
    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let candidates = [
                exe_dir.parent().map(|parent| parent.join("plugins")),
                Some(exe_dir.join("plugins")),
            ];
            if let Some(plugins) = candidates.into_iter().flatten().find(|dir| dir.is_dir()) {
                let data_dir = env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(".data-server");
                return (data_dir, plugins);
            }
        }
    }
    // 开发期回退：合并开源内核插件与本仓产品种子（packages/host/seed）。
    let data_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("hivepost")
        .join("packages")
        .join("core")
        .join(".data-server");
    (data_dir, crate::ext::product().default_plugin_sources())
}

fn env_flag(name: &str) -> bool {
    env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn env_parse<T: std::str::FromStr>(name: &str, default: T) -> Result<T, String> {
    match env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<T>()
            .map_err(|_| format!("{name} 不是合法数值")),
        _ => Ok(default),
    }
}

/// 自托管 HTTP 同步中继配置（ADR 0090）：默认关闭；启用时必须显式提供 ≥16 字符令牌与合法限额。
pub fn sync_relay_config_from_env() -> Result<Option<SyncRelayConfig>, String> {
    if !env_flag("HIVEPOST_SYNC_RELAY") {
        return Ok(None);
    }
    let token = env::var("HIVEPOST_SYNC_RELAY_TOKEN").unwrap_or_default();
    let mut limits = SyncRelayLimits::default();
    limits.max_envelope_bytes = env_parse(
        "HIVEPOST_SYNC_RELAY_MAX_ENVELOPE_BYTES",
        limits.max_envelope_bytes,
    )?;
    limits.max_mailbox_envelopes = env_parse(
        "HIVEPOST_SYNC_RELAY_MAX_MAILBOX_ENVELOPES",
        limits.max_mailbox_envelopes,
    )?;
    limits.max_mailbox_bytes = env_parse(
        "HIVEPOST_SYNC_RELAY_MAX_MAILBOX_BYTES",
        limits.max_mailbox_bytes,
    )?;
    limits.max_requests_per_window = env_parse(
        "HIVEPOST_SYNC_RELAY_MAX_REQUESTS_PER_WINDOW",
        limits.max_requests_per_window,
    )?;
    let allow_remote = env_flag("HIVEPOST_SYNC_RELAY_ALLOW_REMOTE");
    let config = SyncRelayConfig::new(&token, allow_remote, limits)?;
    Ok(Some(config))
}

/// 服务器宿主命令行参数（未传入的字段沿用默认值/环境变量；`site_dir` 进入 WordPress 式站点目录模式）。
#[derive(Debug, Clone)]
pub(crate) struct ServerArgs {
    pub data_dir: PathBuf,
    pub sources_dir: PathBuf,
    pub host: String,
    pub port: u16,
    pub hsm_key: Option<String>,
    pub publisher_registry: Option<PathBuf>,
    pub registry_sync_url: Option<String>,
    pub registry_sync_interval_ms: Option<u64>,
    pub registry_envelope: Option<PathBuf>,
    /// 站点目录模式（`--site-dir` 或 `HIVEPOST_SITE_ROOT`）：配置/数据/主题/插件/应用/备份都在该目录下。
    pub site_dir: Option<PathBuf>,
    pub host_explicit: bool,
    pub port_explicit: bool,
}

fn parse_args() -> Result<ServerArgs, String> {
    let (mut data_dir, mut sources_dir) = default_paths();
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = DEFAULT_PORT;
    let mut hsm_key: Option<String> = env::var("HIVEPOST_PLATFORM_HSM_KEY").ok();
    let mut publisher_registry: Option<PathBuf> = env::var("HIVEPOST_PUBLISHER_REGISTRY")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from);
    let mut registry_sync_url: Option<String> = env::var("HIVEPOST_REGISTRY_SYNC_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let mut registry_sync_interval_ms: Option<u64> = env::var("HIVEPOST_REGISTRY_SYNC_INTERVAL_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    let mut registry_envelope: Option<PathBuf> = env::var("HIVEPOST_REGISTRY_ENVELOPE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut site_dir: Option<PathBuf> = env::var("HIVEPOST_SITE_ROOT")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut host_explicit = false;
    let mut port_explicit = false;
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                data_dir = PathBuf::from(args.get(i).ok_or("--data-dir 缺少值")?);
            }
            "--plugins-dir" => {
                i += 1;
                sources_dir = PathBuf::from(args.get(i).ok_or("--plugins-dir 缺少值")?);
            }
            "--site-dir" => {
                i += 1;
                site_dir = Some(PathBuf::from(args.get(i).ok_or("--site-dir 缺少值")?));
            }
            "--host" => {
                i += 1;
                host = args.get(i).ok_or("--host 缺少值")?.clone();
                host_explicit = true;
            }
            "--port" => {
                i += 1;
                port = args
                    .get(i)
                    .ok_or("--port 缺少值")?
                    .parse()
                    .map_err(|_| "--port 不是合法端口")?;
                port_explicit = true;
            }
            "--platform-hsm-key" => {
                i += 1;
                hsm_key = Some(args.get(i).ok_or("--platform-hsm-key 缺少值")?.clone());
            }
            "--publisher-registry" => {
                i += 1;
                publisher_registry = Some(PathBuf::from(
                    args.get(i).ok_or("--publisher-registry 缺少值")?,
                ));
            }
            "--registry-sync-url" => {
                i += 1;
                registry_sync_url = Some(
                    args.get(i)
                        .ok_or("--registry-sync-url 缺少值")?
                        .trim()
                        .to_string(),
                );
            }
            "--registry-sync-interval-ms" => {
                i += 1;
                registry_sync_interval_ms = Some(
                    args.get(i)
                        .ok_or("--registry-sync-interval-ms 缺少值")?
                        .parse()
                        .map_err(|_| "--registry-sync-interval-ms 不是合法毫秒数")?,
                );
            }
            "--registry-envelope" => {
                i += 1;
                registry_envelope = Some(PathBuf::from(
                    args.get(i).ok_or("--registry-envelope 缺少值")?,
                ));
            }
            "--help" | "-h" => {
                println!(
                    "hivepost-server [--site-dir <dir>] [--data-dir <dir>] [--plugins-dir <dir>] [--host <addr>] [--port <port>] [--platform-hsm-key <hex32>] [--publisher-registry <path>] [--registry-sync-url <url>] [--registry-sync-interval-ms <n>] [--registry-envelope <path>]\n  --site-dir 缺省时：若 exe 所在目录含 config/ 与 plugins/（发行包解压目录），自动作为站点根。"
                );
                std::process::exit(0);
            }
            other => return Err(format!("未知参数：{other}")),
        }
        i += 1;
    }
    // 发行包形态：未显式指定站点目录时，若 exe 所在目录是站点根（config/ + plugins/），
    // 默认把 exe 目录当站点根（解压即用；覆盖升级后直接运行新程序即自动迁移）。
    if site_dir.is_none() {
        if let Ok(exe) = env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                if hivepost_host::site::looks_like_site_root(exe_dir) {
                    site_dir = Some(exe_dir.to_path_buf());
                }
            }
        }
    }
    Ok(ServerArgs {
        data_dir,
        sources_dir,
        host,
        port,
        hsm_key,
        publisher_registry,
        registry_sync_url,
        registry_sync_interval_ms,
        registry_envelope,
        site_dir,
        host_explicit,
        port_explicit,
    })
}

fn normalize_key_hex(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let bytes = hex::decode(&trimmed).map_err(|_| "平台 HSM 密钥不是合法 hex".to_string())?;
    if bytes.len() != 32 {
        return Err(format!(
            "平台 HSM 密钥必须是 32 字节（64 位 hex），实际 {} 字节",
            bytes.len()
        ));
    }
    Ok(hex::encode(bytes))
}

fn write_private_file(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
    }
    Ok(())
}

/// 参考服务器宿主的模拟平台 HSM 密钥：显式传入优先，否则在数据目录 host/ 下生成并复用。
/// 并发首次启动时以 `create_new` 原子创建；遇 `AlreadyExists` 读取既有文件并校验为
/// 合法 32 字节 hex（ADR 0106 §4.4 启动加固），保证同机多实例采用同一密钥。
pub(crate) fn ensure_platform_hsm_key(
    data_dir: &Path,
    explicit: Option<String>,
) -> Result<String, String> {
    if let Some(raw) = explicit {
        return normalize_key_hex(&raw);
    }
    let key_path = data_dir.join("host").join(PLATFORM_KEY_FILE);
    if key_path.is_file() {
        let raw = fs::read_to_string(&key_path).map_err(|e| format!("读取平台密钥失败：{e}"))?;
        return normalize_key_hex(&raw);
    }
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let key_hex = hex::encode(bytes);
    match write_private_file(&key_path, &format!("{key_hex}\n")) {
        Ok(()) => Ok(key_hex),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let raw =
                fs::read_to_string(&key_path).map_err(|e| format!("读取平台密钥失败：{e}"))?;
            normalize_key_hex(&raw)
        }
        Err(error) => Err(format!("写入平台密钥失败：{error}")),
    }
}

pub(crate) fn is_loopback(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// 单用户一人一柜模式的路由装配（不依赖平台 feature 与 PostgreSQL）。
async fn build_single_user_routes(
    kernel: Kernel,
    host: &str,
    port: u16,
    data_dir: &Path,
    cookie_secure: bool,
    sync_relay_config: Option<SyncRelayConfig>,
    logger: Arc<StructuredLogger>,
) -> Result<(Router, bool), String> {
    let auth_store =
        Arc::new(ServerAuth::load(data_dir).map_err(|e| format!("加载服务器账号失败：{e}"))?);
    let setup_required = auth_store.setup_required();
    let mcp_token = env::var("HIVEPOST_MCP_TOKEN").ok();
    let mcp_token_enabled = mcp_token
        .as_deref()
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false);
    let mut app_state = AppState::with_auth(kernel, host, port, auth_store.clone())
        .with_cookie_secure(cookie_secure)
        .with_mcp_token(mcp_token);
    if let Some(config) = sync_relay_config {
        let allow_remote = config.allow_remote;
        app_state = app_state
            .with_sync_relay_persistent(config, data_dir)
            .map_err(|e| format!("同步中继初始化失败：{e}"))?;
        if allow_remote {
            eprintln!(
                "警告：同步中继已允许非回环来源（HIVEPOST_SYNC_RELAY_ALLOW_REMOTE=1）：必须置于 HTTPS 反向代理之后，并限制来源 IP/限速。"
            );
        }
        println!(
            "同步中继已启用：/api/sync/relay/mailboxes/{{deviceId}}（设备签名 + 中继令牌鉴权；状态持久化到 data_dir/sync-relay/）"
        );
    }
    app_state.spawn_registry_auto_sync();
    let ui_routes = Router::new()
        .route("/", get(index))
        .route("/admin", get(index))
        .route("/app.js", get(app_js))
        .route("/panel-sdk.js", get(panel_sdk_js))
        .route("/style.css", get(style_css));
    let health_routes = health::routes(HealthState {
        ready_check: None,
        data_dir: data_dir.to_path_buf(),
    });
    let routes = crate::ext::product().extend_api_routes(api::api_routes());
    let guarded = api::guarded(routes.merge(ui_routes), app_state);
    let log_layer = LogLayerState {
        logger,
        auth: Some(auth_store),
        mcp_token_enabled,
        platform_mode: false,
    };
    Ok((
        health_routes
            .merge(guarded)
            .layer(middleware::from_fn_with_state(
                log_layer,
                logging::request_log_middleware,
            )),
        setup_required,
    ))
}

/// 平台模式启动期固定键 PG 会话级 advisory lock：串行化数据目录初始化/内核状态对齐/默认插件引导
/// （ADR 0106 §4.4；异常退出连接断开由 PG 自动释放持有者锁）。
#[cfg(feature = "platform")]
pub(crate) const PLATFORM_STARTUP_LOCK_KEY: i64 = 0x4850_5030_0003;

/// 连接平台数据库并执行版本化迁移（启动/安装向导共用）。
#[cfg(feature = "platform")]
pub(crate) async fn open_platform_db(db_config: DatabaseConfig) -> Result<Arc<PlatformDb>, String> {
    match PlatformDb::open(db_config).await {
        Ok((db, report)) => {
            println!(
                "平台数据库已连接并完成迁移：{}（schema v{}，本次应用 {} 项迁移）",
                db.display(),
                report.to_version,
                report.applied.len()
            );
            Ok(Arc::new(db))
        }
        Err(e) => Err(format!("平台数据库错误（{}）：{}", e.code, e.message)),
    }
}

/// 内核构造参数（启动与安装向导共用）。
pub(crate) struct KernelBoot {
    pub data_dir: PathBuf,
    pub sources_dir: PathBuf,
    pub hsm_key_hex: String,
    pub publisher_registry: Option<PathBuf>,
    pub registry_envelope: Option<PathBuf>,
    pub registry_sync_url: Option<String>,
    pub registry_sync_interval_ms: Option<u64>,
}

/// 构造服务器内核并完成产品扩展、发布者信任根、状态对齐与默认插件引导（幂等）。
pub(crate) fn build_kernel(boot: KernelBoot) -> Result<Kernel, String> {
    let kernel = Kernel::new(
        boot.data_dir,
        boot.sources_dir,
        server_host_profile(&boot.hsm_key_hex).apply_dev_capability_opt_in(),
    )
    .map_err(|e| format!("启动内核失败：{e}"))?;
    let mut kernel = crate::ext::product().configure_kernel(kernel);
    if let Some(path) = boot.publisher_registry {
        kernel = kernel
            .with_publisher_registry_file(&path)
            .map_err(|e| format!("发布者信任根不可用：{e}"))?;
    }
    if let Some(path) = boot.registry_envelope {
        kernel = kernel.with_registry_envelope_file(path);
    }
    if let Some(url) = boot.registry_sync_url {
        kernel = kernel.with_registry_sync(&url, boot.registry_sync_interval_ms);
    }
    kernel
        .align_state()
        .map_err(|e| format!("状态对齐失败：{e}"))?;
    kernel
        .bootstrap_default_plugins()
        .map_err(|e| format!("默认插件引导失败：{e}"))?;
    Ok(kernel)
}

/// 平台模式路由装配参数（环境变量模式与站点目录模式共用）。
#[cfg(feature = "platform")]
pub(crate) struct PlatformRouterBoot<'a> {
    pub db: Arc<PlatformDb>,
    pub kernel: Kernel,
    pub data_dir: &'a Path,
    pub host: &'a str,
    pub port: u16,
    pub cookie_secure: bool,
    pub hsm_key_hex: &'a str,
    pub logger: Arc<StructuredLogger>,
    pub app_publisher_registry: Option<PathBuf>,
}

/// 构造已安装平台的完整 HTTP 路由（健康探针 + 平台页面/API + 请求日志中间件），返回 (router, setup_required)。
#[cfg(feature = "platform")]
pub(crate) async fn build_platform_router(
    boot: PlatformRouterBoot<'_>,
) -> Result<(Router, bool), String> {
    let mut hsm_key_bytes = [0u8; 32];
    if let Ok(decoded) = hex::decode(boot.hsm_key_hex) {
        if decoded.len() == 32 {
            hsm_key_bytes.copy_from_slice(&decoded);
        }
    }
    let metrics = Arc::new(crate::platform::metrics::Metrics::new());
    let platform_auth = Arc::new(PlatformAuth::new(
        boot.db.clone(),
        hsm_key_bytes,
        metrics.clone(),
    ));
    let setup_required = platform_auth
        .setup_required()
        .await
        .map_err(|_| "平台数据库错误（platform.unavailable）：无法读取初始化状态".to_string())?;
    crate::platform::updates::finalize_restart_on_boot(boot.data_dir, &platform_auth).await;
    // 子域名路由（`HIVEPOST_BASE_DOMAIN`）：配置非法在启动期 fail-closed；合法时把派生主机
    // `space.<base>` / `studio.<base>` 并入 Host/Origin 白名单（Host 守卫仍先于子域名分发）。
    let subdomain = match crate::platform::subdomain::SubdomainConfig::from_env() {
        Ok(value) => value.map(Arc::new),
        Err(message) => return Err(format!("子域名配置错误（subdomain.config）：{message}")),
    };
    let mut host_allowlist = api::allowed_hosts_for(boot.host, boot.port);
    if let Some(config) = subdomain.as_deref() {
        host_allowlist.extend(config.allowed_hosts());
    }
    let allowed_hosts = Arc::new(host_allowlist);
    let e2ee = Arc::new(WorkspaceE2eeRepository::new(
        boot.db.clone(),
        boot.data_dir.to_path_buf(),
    ));
    let mcp_token = env::var("HIVEPOST_MCP_TOKEN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let mcp_token_enabled = mcp_token.is_some();
    let web_state = PlatformWebState {
        auth: platform_auth,
        db: boot.db.clone(),
        e2ee,
        kernel: Arc::new(std::sync::Mutex::new(boot.kernel)),
        cookie_secure: boot.cookie_secure,
        allowed_hosts,
        bind_host_loopback: is_loopback(boot.host),
        recovery_rate_limiter: Arc::new(PgRecoveryRateLimiter::with_defaults(boot.db.clone())),
        web_app: Arc::new(platform_web::WebAppAssets::from_env()),
        data_dir: boot.data_dir.to_path_buf(),
        app_runtime: Arc::new(crate::ext::product().first_party_apps()),
        app_request_timeout: crate::platform::apps::runtime::PLATFORM_APP_REQUEST_TIMEOUT,
        app_publisher_registry: boot.app_publisher_registry,
        metrics,
        mcp_token,
        host_tools: Arc::new(std::sync::Mutex::new(
            crate::platform::host_tools::HostToolRegistry::load(boot.data_dir),
        )),
        agent: crate::platform::agent::load_store(boot.data_dir),
        bridge: crate::platform::agent_bridge::load_store(boot.data_dir),
        api_tokens: crate::platform::api_tokens::load_store(boot.data_dir),
        webhooks: crate::platform::webhooks::load_store(boot.data_dir),
        subdomain,
    };
    let routes = platform_web::router(web_state.clone());
    crate::platform::webhooks::spawn_delivery_worker(web_state.clone());
    crate::platform::updates::spawn_switch_request_watcher(web_state);
    let db_health = boot.db.clone();
    let ready_check: crate::health::ReadyCheck = Arc::new(move || {
        let db = db_health.clone();
        Box::pin(async move { db.check_ready().await })
    });
    let health_routes = health::routes(HealthState {
        ready_check: Some(ready_check),
        data_dir: boot.data_dir.to_path_buf(),
    });
    let log_layer = LogLayerState {
        logger: boot.logger,
        auth: None,
        mcp_token_enabled,
        platform_mode: true,
    };
    let router = health_routes
        .merge(routes)
        .layer(middleware::from_fn_with_state(
            log_layer,
            logging::request_log_middleware,
        ));
    Ok((router, setup_required))
}

#[tokio::main]
pub async fn run_main() -> ExitCode {
    // 内部模式：升级 updater helper（Windows 等待旧进程退出后切换 current 并拉起新版本）。
    #[cfg(feature = "platform")]
    {
        let raw_args: Vec<String> = env::args().collect();
        if raw_args.get(1).map(String::as_str)
            == Some(crate::platform::deployment::UPGRADE_HELPER_ARG)
        {
            return match crate::platform::deployment::run_upgrade_helper_cli(&raw_args[2..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("upgrade helper 失败：{e}");
                    ExitCode::from(1)
                }
            };
        }
    }
    crate::ext::product().on_init();
    // 任何未捕获 panic 只输出固定脱敏标记，不向日志泄露堆栈/路径/参数。
    std::panic::set_hook(Box::new(|_| {
        eprintln!("internal panic detected");
    }));
    let args = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("参数错误：{e}");
            return ExitCode::from(2);
        }
    };
    let sync_relay_config = match sync_relay_config_from_env() {
        Ok(value) => value,
        Err(e) => {
            eprintln!("同步中继配置错误：{e}");
            return ExitCode::from(1);
        }
    };
    #[cfg(feature = "platform")]
    let platform_config = match PlatformConfig::from_env() {
        Ok(value) => value,
        Err(e) => {
            eprintln!("启动配置错误（{}）：{}", e.code, e.message);
            return ExitCode::from(1);
        }
    };
    #[cfg(feature = "platform")]
    let log_level = platform_config.log_level;
    #[cfg(not(feature = "platform"))]
    let log_level = match crate::logging::LogLevel::from_env() {
        Ok(level) => level,
        Err(e) => {
            eprintln!("启动配置错误：{e}");
            return ExitCode::from(1);
        }
    };
    let logger = Arc::new(StructuredLogger::stdout(log_level));

    // 站点目录模式（WordPress 式）：站点根下 config/hivepost.json 存在即已安装；不存在则进安装向导。
    #[cfg(feature = "platform")]
    if let Some(site_dir) = args.site_dir.clone() {
        return crate::site_host::run_site(crate::site_host::SiteRunArgs {
            site_dir,
            host: args.host.clone(),
            port: args.port,
            host_explicit: args.host_explicit,
            port_explicit: args.port_explicit,
            hsm_key_arg: args.hsm_key.clone(),
            publisher_registry: args.publisher_registry.clone(),
            registry_sync_url: args.registry_sync_url.clone(),
            registry_sync_interval_ms: args.registry_sync_interval_ms,
            registry_envelope: args.registry_envelope.clone(),
            logger: logger.clone(),
        })
        .await;
    }
    #[cfg(not(feature = "platform"))]
    if args.site_dir.is_some() {
        eprintln!("站点目录模式（--site-dir / HIVEPOST_SITE_ROOT）需要启用 platform feature");
        return ExitCode::from(1);
    }

    let ServerArgs {
        data_dir,
        sources_dir,
        host,
        port,
        hsm_key: hsm_key_arg,
        publisher_registry,
        registry_sync_url,
        registry_sync_interval_ms,
        registry_envelope,
        ..
    } = args;
    #[cfg(feature = "platform")]
    let platform_db = match platform_config.database.clone() {
        Some(db_config) => match open_platform_db(db_config).await {
            Ok(db) => Some(db),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    // 平台模式启动期串行化（覆盖 HSM 密钥创建、Kernel 构造与默认插件引导）。
    #[cfg(feature = "platform")]
    let startup_lock_holder = platform_db.clone();
    #[cfg(feature = "platform")]
    if let Some(db) = startup_lock_holder.as_deref() {
        if let Err(e) = db
            .acquire_session_advisory_lock(PLATFORM_STARTUP_LOCK_KEY)
            .await
        {
            eprintln!("平台启动串行化失败（{}）：{}", e.code, e.message);
            return ExitCode::from(1);
        }
    }
    if let Err(e) = fs::create_dir_all(&data_dir) {
        eprintln!("创建数据目录失败：{e}");
        return ExitCode::from(1);
    }
    let hsm_key_hex = match ensure_platform_hsm_key(&data_dir, hsm_key_arg) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("平台 HSM 密钥不可用：{e}");
            return ExitCode::from(1);
        }
    };
    #[cfg(feature = "platform")]
    let app_publisher_registry = publisher_registry.clone();
    let kernel_result = build_kernel(KernelBoot {
        data_dir: data_dir.clone(),
        sources_dir,
        hsm_key_hex: hsm_key_hex.clone(),
        publisher_registry,
        registry_envelope,
        registry_sync_url,
        registry_sync_interval_ms,
    });
    #[cfg(feature = "platform")]
    if let Some(db) = startup_lock_holder.as_deref() {
        db.release_session_advisory_lock(PLATFORM_STARTUP_LOCK_KEY)
            .await;
    }
    let kernel = match kernel_result {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // 非回环绑定或显式 HIVEPOST_COOKIE_SECURE 时，会话 Cookie 附加 Secure（要求 HTTPS 反向代理）。
    let cookie_secure = AppState::cookie_secure_from_env() || !is_loopback(&host);
    let (app, setup_required, platform_mode) = {
        #[cfg(feature = "platform")]
        {
            if let Some(db) = platform_db {
                match build_platform_router(PlatformRouterBoot {
                    db,
                    kernel,
                    data_dir: &data_dir,
                    host: &host,
                    port,
                    cookie_secure,
                    hsm_key_hex: &hsm_key_hex,
                    logger,
                    app_publisher_registry,
                })
                .await
                {
                    Ok((app, setup_required)) => (app, setup_required, true),
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                let (app, setup_required) = match build_single_user_routes(
                    kernel,
                    &host,
                    port,
                    &data_dir,
                    cookie_secure,
                    sync_relay_config,
                    logger,
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                };
                (app, setup_required, false)
            }
        }
        #[cfg(not(feature = "platform"))]
        {
            let (app, setup_required) = match build_single_user_routes(
                kernel,
                &host,
                port,
                &data_dir,
                cookie_secure,
                sync_relay_config,
                logger,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            (app, setup_required, false)
        }
    };
    let addr = format!("{host}:{port}");
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("监听 {addr} 失败：{e}");
            return ExitCode::from(1);
        }
    };
    if !is_loopback(&host) {
        eprintln!(
            "警告：服务器宿主绑定在非回环地址 {host}：必须以 HTTPS 反向代理对外提供服务；会话 Cookie 已附带 Secure 属性（若直接以明文 HTTP 访问将无法保持登录）。"
        );
        eprintln!(
            "警告：首次初始化管理员默认仅允许本机回环访问；远程部署请设置 HIVEPOST_SETUP_TOKEN 并通过 X-Hivepost-Setup-Token 请求头提交一次性令牌，完成后立即清除该环境变量。"
        );
    }
    if platform_mode {
        println!(
            "{} 服务器宿主已启动（平台模式 · PostgreSQL）：http://{addr} · 数据目录 {} · 登录入口 /login",
            crate::ext::product().brand(),
            data_dir.display()
        );
        if setup_required {
            println!(
                "首次启动：请打开 /login 初始化首个实例管理员（无默认账号）；远程或非回环绑定部署需设置 HIVEPOST_SETUP_TOKEN 并提交 X-Hivepost-Setup-Token，完成后立即清除该环境变量。"
            );
        }
    } else {
        println!(
            "{} 服务器宿主已启动（HTTP · 单用户一人一柜）：http://{addr} · 数据目录 {}",
            crate::ext::product().brand(),
            data_dir.display()
        );
        if setup_required {
            println!(
                "首次启动：请在控制台初始化管理员账号（没有默认账号口令）；远程初始化需 HIVEPOST_SETUP_TOKEN + X-Hivepost-Setup-Token，或先经 SSH 隧道从本机回环完成。"
            );
        }
    }
    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    {
        eprintln!("服务退出：{e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_host_profile_declares_exact_capability_baseline() {
        let profile = server_host_profile(&"5a".repeat(32));
        let mut caps: Vec<&str> = profile.capabilities.iter().map(String::as_str).collect();
        caps.sort();
        let mut declared: Vec<&str> = SERVER_CAPABILITIES.to_vec();
        declared.sort();
        assert_eq!(caps, declared);
        assert_eq!(
            caps,
            vec![
                "always-online",
                "cloud-recovery",
                "crypto-sha256",
                "js-runtime",
                "network",
                "pick-write",
                "public-entry",
                "wasm-engine",
            ]
        );
        assert_eq!(profile.name, "服务器参考宿主");
        assert!(profile.components.is_empty());
        assert_eq!(profile.default_plugins, vec!["fact-log", "user-admin"]);
        assert!(profile.platform_hsm_key.is_some());
        assert!(!profile.capabilities.contains("background-jobs"));
        assert!(!profile.capabilities.contains("payments"));
    }
}
