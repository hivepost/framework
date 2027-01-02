//! 站点控制台（后台）API 与页面入口：总览、站点设置、主题装配与应用目录。
//!
//! 归属通用服务器宿主（HivePost），不写死任何产品域；视图框架与「扩展」页消费的
//! 内核状态（插件/应用/工作区）来自既有工作区 API。所有接口在平台会话守卫之后，
//! 写入要求工作区写权限并记录平台审计事件。

use super::auth::PlatformSession;
use super::backup::{create_backup, verify_backup, CreateBackupOptions};
use super::backup_retention::{self, BackupRetentionConfig};
use super::backup_schedule::{self, BackupScheduleConfig};
use super::backup_status::load_backup_status;
use super::logging::RequestContext;
use super::model_gateway::ModelGatewayConfig;
use super::notify;
use super::site_backup;
use super::smtp;
use super::web::PlatformWebState;
use super::workspace::{audit_workspace, json_error, kernel_error_response, workspace_access};
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use hivepost_core::web_assets::PANEL_SDK_JS;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

const CONSOLE_SETTINGS_SCHEMA: u32 = 1;
const CONSOLE_SETTINGS_REL: &str = "console/settings.json";
const SITE_NAME_MAX_CHARS: usize = 80;
const MAINTENANCE_MESSAGE_MAX_CHARS: usize = 200;
pub(crate) const DEFAULT_MAINTENANCE_MESSAGE: &str = "站点正在维护，请稍后再试。";

/// 控制台插件面板页 CSP：与内核面板 CSP 一致（内联脚本/样式），仅允许被同源控制台嵌入。
pub const PANEL_PAGE_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";

/// 面板页在 </head> 前注入 SDK 与运行时引导（沙箱 iframe 内运行，仅能经宿主桥读数据）。
const PANEL_SDK_BOOTSTRAP: &str = r#"<script data-tl-sdk="v1">(function(){var s=window.TimeloamPanelSdk;if(!s||typeof s.css!=='string'||typeof s.runtime!=='string')return;var st=document.createElement('style');st.setAttribute('data-tl-sdk','v1');st.textContent=s.css;document.head.appendChild(st);var sc=document.createElement('script');sc.setAttribute('data-tl-sdk','v1');sc.textContent=s.runtime;document.head.appendChild(sc);})();</script>"#;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConsoleSettingsFile {
    #[serde(default = "default_schema")]
    schema: u32,
    /// 站点名称覆盖；`None` 时使用产品品牌名作为站点名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    site_name: Option<String>,
    /// 维护模式：开启后非实例管理员访问站点受保护页面/接口一律 503（仅实例管理员可切换）。
    #[serde(default)]
    maintenance_enabled: bool,
    /// 维护提示文案；`None` 时使用默认提示。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maintenance_message: Option<String>,
    /// 定时备份调度配置（仅声明计划；实际执行由系统定时器调用 ops backup-scheduled）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_schedule: Option<BackupScheduleConfig>,
    /// 手动/上传备份保留策略（0 或关闭表示不自动清理；仅实例管理员可改）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_retention: Option<BackupRetentionConfig>,
    /// SMTP 宿主服务配置（口令只写不回显；用于测试发送与后续系统通知）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    smtp: Option<smtp::SmtpConfig>,
    /// Agent 模型网关配置（API Key 只写不回显；OpenAI 兼容 `/chat/completions`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model_gateway: Option<ModelGatewayConfig>,
    /// 升级更新偏好（当前仅更新通道 `stable` / `security`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updates: Option<super::updates::UpdateSettings>,
}

fn default_schema() -> u32 {
    CONSOLE_SETTINGS_SCHEMA
}

fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONSOLE_SETTINGS_REL)
}

fn load_settings(data_dir: &Path) -> ConsoleSettingsFile {
    let path = settings_path(data_dir);
    let Ok(raw) = fs::read_to_string(&path) else {
        return ConsoleSettingsFile::default();
    };
    let Ok(parsed) = serde_json::from_str::<ConsoleSettingsFile>(&raw) else {
        return ConsoleSettingsFile::default();
    };
    if parsed.schema != CONSOLE_SETTINGS_SCHEMA {
        return ConsoleSettingsFile::default();
    }
    parsed
}

/// 读取已保存的 SMTP 配置（供系统通知等宿主服务复用；不含任何对外视图）。
pub(crate) fn saved_smtp_config(data_dir: &Path) -> Option<smtp::SmtpConfig> {
    load_settings(data_dir).smtp
}

/// 读取已保存的模型网关配置（供 Agent 运行时复用；不含任何对外视图）。
pub(crate) fn saved_model_gateway_config(data_dir: &Path) -> Option<ModelGatewayConfig> {
    load_settings(data_dir).model_gateway
}

/// 保存模型网关配置到控制台设置文件（保留其它设置项；Unix 0600）。
pub(crate) fn save_model_gateway_config(
    data_dir: &Path,
    config: &ModelGatewayConfig,
) -> Result<(), String> {
    let mut next = load_settings(data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.model_gateway = Some(config.clone());
    save_settings(data_dir, &next)
}

/// 读取已保存的定时备份计划（未配置时返回默认关闭值）。
pub(crate) fn saved_backup_schedule(data_dir: &Path) -> BackupScheduleConfig {
    load_settings(data_dir).backup_schedule.unwrap_or_default()
}

/// 读取已保存的备份保留策略（缺省/非法值回退默认关闭，避免坏配置自动删备份）。
pub(crate) fn saved_backup_retention(data_dir: &Path) -> BackupRetentionConfig {
    load_settings(data_dir)
        .backup_retention
        .filter(|config| backup_retention::validate_retention(config).is_ok())
        .unwrap_or_default()
}

/// 读取已保存的更新设置（缺省/非法值安全归一化：通道回退 stable，自动安全更新默认关闭，维护窗口默认未启用）。
pub(crate) fn saved_update_settings(data_dir: &Path) -> super::updates::UpdateSettings {
    load_settings(data_dir)
        .updates
        .map(super::updates::UpdateSettings::normalized)
        .unwrap_or_default()
}

/// 读取已保存的更新通道（缺省或非法时回退 `stable`）。
pub(crate) fn saved_update_channel(data_dir: &Path) -> String {
    saved_update_settings(data_dir).channel
}

/// 保存完整更新设置（调用方负责字段校验；保留其它设置项；Unix 0600）。
pub(crate) fn save_update_settings(
    data_dir: &Path,
    settings: &super::updates::UpdateSettings,
) -> Result<(), String> {
    let mut next = load_settings(data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.updates = Some(settings.clone());
    save_settings(data_dir, &next)
}

/// 只保存更新通道（保留自动安全更新开关与维护窗口设置；Unix 0600）。
pub(crate) fn save_update_channel(data_dir: &Path, channel: &str) -> Result<(), String> {
    let mut settings = saved_update_settings(data_dir);
    settings.channel = channel.to_string();
    save_update_settings(data_dir, &settings)
}

fn validate_site_name(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > SITE_NAME_MAX_CHARS || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "站点名称需为 1–{SITE_NAME_MAX_CHARS} 个字符且不含控制字符"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_maintenance_message(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAINTENANCE_MESSAGE_MAX_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(format!(
            "维护提示需为 1–{MAINTENANCE_MESSAGE_MAX_CHARS} 个字符且不含控制字符"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn save_settings(data_dir: &Path, settings: &ConsoleSettingsFile) -> Result<(), String> {
    let path = settings_path(data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建控制台设置目录失败：{e}"))?;
    }
    let body = serde_json::to_vec_pretty(settings).map_err(|e| format!("序列化设置失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body).map_err(|e| format!("写入设置失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 设置文件可能包含 SMTP 口令等敏感值：仅宿主用户可读写。
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("替换设置文件失败：{e}"))?;
    Ok(())
}

/// 站点配置（`<site>/config/hivepost.json`）里的站点名称（安装向导/手工配置写入）。
/// `data_dir` 位于站点目录的 `data/` 子目录下时才读取站点配置；环境变量模式下无站点配置。
fn config_site_name(data_dir: &Path) -> Option<String> {
    if data_dir.file_name().and_then(|name| name.to_str()) != Some("data") {
        return None;
    }
    let root = data_dir.parent()?;
    let layout = hivepost_host::site::SiteLayout::new(root);
    match hivepost_host::site::SiteConfig::load(&layout) {
        Ok(Some(config)) => config
            .site_name
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty()),
        _ => None,
    }
}

/// 站点默认名称：站点配置的 `siteName` 优先，其次产品品牌名。
pub fn default_site_name(data_dir: &Path) -> String {
    config_site_name(data_dir).unwrap_or_else(|| crate::ext::product().brand().to_string())
}

/// 站点生效名称：控制台设置覆盖优先，其次站点配置，最后产品品牌名。
pub fn effective_site_name(data_dir: &Path) -> String {
    load_settings(data_dir)
        .site_name
        .unwrap_or_else(|| default_site_name(data_dir))
}

fn settings_view(data_dir: &Path) -> Value {
    let default_name = default_site_name(data_dir);
    let file = load_settings(data_dir);
    let custom = file.site_name.clone();
    json!({
        "siteName": custom.clone().unwrap_or(default_name.clone()),
        "custom": custom.is_some(),
        "defaultSiteName": default_name,
        "maxLength": SITE_NAME_MAX_CHARS,
        "maintenance": {
            "enabled": file.maintenance_enabled,
            "message": file.maintenance_message.clone().unwrap_or_default(),
            "defaultMessage": DEFAULT_MAINTENANCE_MESSAGE,
            "maxLength": MAINTENANCE_MESSAGE_MAX_CHARS,
        },
    })
}

/// 维护模式运行态（`protected_guard` 用来拦截非实例管理员请求）。
/// 设置文件缺失/损坏时回退为关闭（不因坏文件把所有人锁在门外）。
pub fn maintenance_status(data_dir: &Path) -> (bool, Option<String>) {
    let file = load_settings(data_dir);
    (file.maintenance_enabled, file.maintenance_message)
}

/// 写入维护模式状态（宿主内部使用：回滚点恢复期间自动开启维护并在结束后还原；保留其它设置）。
pub(crate) fn set_maintenance_status(
    data_dir: &Path,
    enabled: bool,
    message: Option<String>,
) -> Result<(), String> {
    let mut next = load_settings(data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.maintenance_enabled = enabled;
    next.maintenance_message = message;
    save_settings(data_dir, &next)
}

/// 站点控制台路由（保护路由内合并）。
pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/overview", get(overview))
        .route(
            "/api/console/settings",
            get(settings_get).post(settings_set),
        )
        .route("/api/console/maintenance", post(maintenance_set))
        .route("/api/console/audit", get(audit_list))
        .route("/api/console/health", get(health_view))
        .route("/api/console/tasks", get(tasks_get))
        .route("/api/console/smtp", get(smtp_get).post(smtp_set))
        .route("/api/console/smtp/test", post(smtp_test))
        .route(
            "/api/console/backup-schedule",
            get(backup_schedule_get).post(backup_schedule_set),
        )
        .route(
            "/api/console/backups",
            get(backups_list).post(backup_create),
        )
        .route("/api/console/backups/{name}/download", get(backup_download))
        .route(
            "/api/console/backups/upload",
            post(backup_upload).layer(axum::extract::DefaultBodyLimit::max(
                site_backup::MAX_BACKUP_UPLOAD_BYTES as usize,
            )),
        )
        .route("/api/console/backups/{name}/verify", post(backup_verify))
        .route("/api/console/backups/{name}", delete(backup_delete))
        .route(
            "/api/console/backup-retention",
            get(backup_retention_get).post(backup_retention_set),
        )
        .route(
            "/api/console/backup-retention/preview",
            post(backup_retention_preview),
        )
        .route(
            "/api/console/backup-retention/cleanup",
            post(backup_retention_cleanup),
        )
        .route(
            "/api/console/restore/plan",
            get(restore_plan_get)
                .post(restore_plan_create)
                .delete(restore_plan_cancel),
        )
        .route("/api/console/users/manage", post(users_manage))
        .route("/api/themes", get(themes_get))
        .route("/api/themes/active", post(theme_activate))
        .route("/api/themes/settings", post(theme_settings))
        .route("/api/themes/{theme_id}/preview", get(theme_preview))
        .route("/api/themes/{theme_id}/screenshot", get(theme_screenshot))
        .route("/api/apps", get(apps_get))
        .route("/api/console/sections", get(sections_get))
        .route("/console/plugin/{plugin_id}", get(plugin_panel_page))
}

/// 站点控制台页面（`/console`，需登录；严格 CSP 外置资产）。
pub async fn console_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let workspace = session.workspace_name.as_deref().unwrap_or("");
    let site_name = effective_site_name(&state.data_dir);
    let html = state
        .web_app
        .render_console_page(&session.username, workspace, &site_name);
    let mut response = Html(html).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SiteSettingsRequest {
    site_name: String,
}

async fn settings_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    Json(settings_view(&state.data_dir)).into_response()
}

async fn settings_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<SiteSettingsRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let site_name = match validate_site_name(&request.site_name) {
        Ok(value) => value,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, "console.settings", message),
    };
    let mut next = load_settings(&state.data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.site_name = site_name.clone();
    if let Err(message) = save_settings(&state.data_dir, &next) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message);
    }
    audit_workspace(
        &state,
        &session,
        &workspace_id,
        &request_ctx,
        "console.settings.update",
        "site",
        "settings",
        json!({ "siteName": site_name }),
    )
    .await;
    Json(settings_view(&state.data_dir)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MaintenanceRequest {
    enabled: bool,
    #[serde(default)]
    message: Option<String>,
}

async fn maintenance_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<MaintenanceRequest>,
) -> Response {
    if !session.instance_admin {
        return json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可修改维护模式",
        );
    }
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let message = match validate_maintenance_message(request.message.as_deref().unwrap_or("")) {
        Ok(value) => value,
        Err(text) => return json_error(StatusCode::BAD_REQUEST, "console.settings", text),
    };
    let mut next = load_settings(&state.data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.maintenance_enabled = request.enabled;
    next.maintenance_message = message.clone();
    if let Err(text) = save_settings(&state.data_dir, &next) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", text);
    }
    audit_workspace(
        &state,
        &session,
        &workspace_id,
        &request_ctx,
        "console.maintenance.update",
        "site",
        "maintenance",
        json!({ "enabled": request.enabled, "customMessage": message.is_some() }),
    )
    .await;
    Json(settings_view(&state.data_dir)).into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AuditQuery {
    action: Option<String>,
    limit: Option<u32>,
    before_id: Option<i64>,
}

/// 计划任务视图（仅实例管理员）：内置任务注册表、到期状态、最近运行与统一外部定时器命令。
async fn tasks_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可查看计划任务")
    {
        return response;
    }
    Json(super::tasks::tasks_view(
        &state.data_dir,
        site_backup::now_unix_ms(),
    ))
    .into_response()
}

pub(crate) fn health_check(
    id: &str,
    label: &str,
    status: &str,
    summary: String,
    detail: &str,
) -> Value {
    json!({
        "id": id,
        "label": label,
        "status": status,
        "summary": summary,
        "detail": detail,
    })
}

/// 站点健康检查（仅实例管理员）：数据库、数据目录、SMTP/通知、定时备份、维护模式、路由与租户域。
/// 只做只读探针与写后即删的磁盘探针，不返回连接串、口令或路径。
async fn health_view(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可查看站点健康")
    {
        return response;
    }
    Json(collect_site_health(&state).await).into_response()
}

/// 站点健康检查（宿主内置工具与控制台共用；调用方负责鉴权）：数据库、数据目录、
/// SMTP/通知、定时备份、维护模式、路由与租户域。只做只读探针与写后即删的磁盘探针，
/// 不返回连接串、口令或路径。
pub(crate) async fn collect_site_health(state: &PlatformWebState) -> Value {
    let now_ms = site_backup::now_unix_ms();
    let settings = load_settings(&state.data_dir);

    let db_ok = state.db.check_ready().await;
    let disk_dir = state.data_dir.clone();
    let disk_ok = tokio::task::spawn_blocking(move || crate::health::probe_disk(&disk_dir))
        .await
        .unwrap_or(false);

    let mut checks = Vec::new();
    checks.push(if db_ok {
        health_check("database", "数据库", "ok", "PostgreSQL 连接正常".into(), "")
    } else {
        health_check(
            "database",
            "数据库",
            "error",
            "PostgreSQL 暂不可用".into(),
            "请检查数据库服务与连接配置；/readyz 会返回 503。",
        )
    });
    checks.push(if disk_ok {
        health_check("disk", "数据目录", "ok", "数据目录可写".into(), "")
    } else {
        health_check(
            "disk",
            "数据目录",
            "error",
            "数据目录不可写或磁盘已满".into(),
            "请检查站点 data/ 目录权限与磁盘剩余空间。",
        )
    });

    let smtp_check = match settings.smtp.as_ref() {
        None => health_check(
            "smtp",
            "邮件通知",
            "warning",
            "未配置 SMTP：测试发送与系统通知不可用".into(),
            "在「设置 → 邮件」填写 SMTP 服务器、发件人与通知接收邮箱。",
        ),
        Some(config) => {
            let configured = smtp::settings_view(Some(config))["configured"]
                .as_bool()
                .unwrap_or(false);
            if !configured {
                health_check(
                    "smtp",
                    "邮件通知",
                    "warning",
                    "SMTP 配置不完整".into(),
                    "在「设置 → 邮件」补全服务器地址、端口与发件人地址。",
                )
            } else if config.notify_address.is_none() {
                health_check(
                    "smtp",
                    "邮件通知",
                    "warning",
                    "已配置 SMTP，但未设置通知接收邮箱".into(),
                    "在「设置 → 邮件」填写通知接收邮箱后，定时备份失败等通知才会发信。",
                )
            } else {
                health_check(
                    "smtp",
                    "邮件通知",
                    "ok",
                    "SMTP 与通知接收邮箱已配置".into(),
                    "",
                )
            }
        }
    };
    checks.push(smtp_check);

    let backup_status = load_backup_status(&state.data_dir);
    let backup_schedule = settings.backup_schedule.clone().unwrap_or_default();
    let backup_check = if backup_schedule.enabled {
        let plan = backup_schedule::schedule_plan_view(now_ms, &backup_schedule, &backup_status);
        if let Some(first_warning) = plan.warnings.first() {
            health_check(
                "backup",
                "定时备份",
                "warning",
                first_warning.clone(),
                "在「设置 → 备份」查看备份状态与部署配置。",
            )
        } else {
            health_check(
                "backup",
                "定时备份",
                "ok",
                "定时备份计划已启用，最近一次备份成功".into(),
                "",
            )
        }
    } else if backup_status.configured && backup_status.last_attempt_ok == Some(false) {
        let suffix = backup_status
            .last_failure_code
            .as_deref()
            .map(|code| format!("（{code}）"))
            .unwrap_or_default();
        health_check(
            "backup",
            "定时备份",
            "warning",
            format!("最近一次定时备份失败{suffix}"),
            "在「设置 → 备份」查看备份状态；如已配置通知接收邮箱，失败邮件也已记录在最近通知中。",
        )
    } else {
        health_check(
            "backup",
            "定时备份",
            "ok",
            "未启用定时备份".into(),
            "可在「设置 → 备份」保存备份计划并安装系统定时任务。",
        )
    };
    checks.push(backup_check);

    checks.push(if settings.maintenance_enabled {
        health_check(
            "maintenance",
            "对外服务",
            "warning",
            "维护模式开启中：非实例管理员访问将看到维护提示".into(),
            "完成维护后可在「设置 → 维护模式」关闭。",
        )
    } else {
        health_check(
            "maintenance",
            "对外服务",
            "ok",
            "未开启维护模式，站点对外正常服务".into(),
            "",
        )
    });

    // 路由与租户域：具体判定与 DB 校验口径见 `routing_console::routing_health_check`。
    checks.push(super::routing_console::routing_health_check(state).await);

    let has_error = checks.iter().any(|check| check["status"] == "error");
    let has_warning = checks.iter().any(|check| check["status"] == "warning");
    let overall = if has_error {
        "error"
    } else if has_warning {
        "warning"
    } else {
        "ok"
    };
    json!({
        "status": overall,
        "version": env!("CARGO_PKG_VERSION"),
        "checkedAtMs": now_ms,
        "checks": checks,
    })
}

/// 实例级审计日志（仅实例管理员）：支持动作前缀筛选与按 id 倒序分页。
async fn audit_list(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Query(query): Query<AuditQuery>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可查看审计日志")
    {
        return response;
    }
    match state
        .auth
        .list_instance_audit(
            &session,
            query.action.as_deref(),
            query.limit.unwrap_or(50),
            query.before_id,
        )
        .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SmtpSettingsRequest {
    host: String,
    port: u16,
    security: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    clear_password: bool,
    from_address: String,
    #[serde(default)]
    from_name: Option<String>,
    #[serde(default)]
    notify_address: Option<String>,
}

fn smtp_settings_view(state: &PlatformWebState, config: Option<&smtp::SmtpConfig>) -> Value {
    let mut view = smtp::settings_view(config);
    view["notifications"] = Value::Array(notify::recent_notifications(&state.data_dir, 10));
    view
}

async fn smtp_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可查看邮件设置")
    {
        return response;
    }
    let config = load_settings(&state.data_dir).smtp;
    Json(smtp_settings_view(&state, config.as_ref())).into_response()
}

/// 保存 SMTP 设置（仅实例管理员 + CSRF）：口令只写不回显；清空用户名会同时清除口令。
async fn smtp_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<SmtpSettingsRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可修改邮件设置")
    {
        return response;
    }
    let mut next = load_settings(&state.data_dir);
    let config = match smtp::apply_settings(
        next.smtp.as_ref(),
        smtp::SmtpSettingsInput {
            host: request.host,
            port: request.port,
            security: request.security,
            username: request.username,
            password: request.password,
            clear_password: request.clear_password,
            from_address: request.from_address,
            from_name: request.from_name,
            notify_address: request.notify_address,
        },
    ) {
        Ok(config) => config,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, "console.smtp", message),
    };
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.smtp = Some(config.clone());
    if let Err(message) = save_settings(&state.data_dir, &next) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message);
    }
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "console.smtp.update",
            "success",
            Some(&request_ctx.request_id),
            Some("smtp"),
            Some(&config.host),
            json!({
                "host": config.host,
                "port": config.port,
                "security": config.security.as_str(),
                "usernameSet": config.username.is_some(),
                "passwordSet": config.password.is_some(),
                "fromAddress": config.from_address,
                "notifyAddressSet": config.notify_address.is_some(),
            }),
        )
        .await;
    Json(smtp_settings_view(&state, Some(&config))).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SmtpTestRequest {
    to: String,
}

/// 使用已保存的 SMTP 配置发送测试邮件（仅实例管理员 + CSRF）；不接收临时口令。
async fn smtp_test(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<SmtpTestRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可发送测试邮件")
    {
        return response;
    }
    let to = request.to.trim().to_string();
    if !smtp::is_valid_email(&to) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "console.smtp",
            "收件人邮箱格式不合法",
        );
    }
    let Some(config) = load_settings(&state.data_dir).smtp else {
        return json_error(
            StatusCode::CONFLICT,
            "console.smtp-unconfigured",
            "请先保存 SMTP 设置后再发送测试邮件",
        );
    };
    let site_name = effective_site_name(&state.data_dir);
    let mail = smtp::build_test_mail(&site_name, &to, smtp::now_unix_secs());
    let subject = mail.subject.clone();
    let outcome = tokio::task::spawn_blocking(move || smtp::send_mail(&config, &mail)).await;
    match outcome {
        Ok(Ok(message_id)) => {
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "console.smtp.test",
                    "success",
                    Some(&request_ctx.request_id),
                    Some("smtp"),
                    Some(&to),
                    json!({ "to": &to, "messageId": &message_id }),
                )
                .await;
            Json(json!({
                "ok": true,
                "to": &to,
                "messageId": &message_id,
                "subject": &subject,
            }))
            .into_response()
        }
        Ok(Err(error)) => {
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "console.smtp.test",
                    "fail",
                    Some(&request_ctx.request_id),
                    Some("smtp"),
                    Some(&to),
                    json!({ "to": &to, "reason": error.code }),
                )
                .await;
            let status = if error.code == "smtp.config" {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::BAD_GATEWAY
            };
            json_error(
                status,
                "console.smtp-send",
                format!("测试邮件发送失败（{}）：{}", error.code, error.message),
            )
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "console.smtp-send",
            "测试邮件发送任务失败",
        ),
    }
}

/// 定时备份调度视图：配置 + 限制 + 最近状态 + 计划判断 + 可复制的部署片段（不含口令）。
fn backup_schedule_view(data_dir: &Path) -> Value {
    let config = load_settings(data_dir).backup_schedule.unwrap_or_default();
    let status = load_backup_status(data_dir);
    let plan = backup_schedule::schedule_plan_view(site_backup::now_unix_ms(), &config, &status);
    let site_dir = site_backup::site_root_from_data_dir(data_dir);
    let deploy = backup_schedule::deploy_snippets(
        &config,
        site_dir.as_deref(),
        &backup_schedule::ops_binary_path(),
    );
    json!({
        "schedule": config,
        "limits": backup_schedule::schedule_limits(),
        "status": status,
        "plan": plan,
        "deploy": deploy,
    })
}

async fn backup_schedule_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可管理定时备份")
    {
        return response;
    }
    Json(backup_schedule_view(&state.data_dir)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupScheduleRequest {
    enabled: bool,
    interval_hours: u32,
    retention: u32,
}

/// 保存定时备份计划（仅实例管理员 + CSRF + 审计）：只持久化计划声明，不安装系统服务；
/// 控制台据配置生成可复制的 systemd timer / cron / schtasks 部署片段。
async fn backup_schedule_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<BackupScheduleRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可修改定时备份")
    {
        return response;
    }
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let config = BackupScheduleConfig {
        enabled: request.enabled,
        interval_hours: request.interval_hours,
        retention: request.retention,
    };
    if let Err(message) = backup_schedule::validate_schedule(&config) {
        return json_error(StatusCode::BAD_REQUEST, "console.backup-schedule", message);
    }
    let mut next = load_settings(&state.data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.backup_schedule = Some(config.clone());
    if let Err(message) = save_settings(&state.data_dir, &next) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message);
    }
    audit_workspace(
        &state,
        &session,
        &workspace_id,
        &request_ctx,
        "console.backup.schedule",
        "backup",
        "schedule",
        json!({
            "enabled": config.enabled,
            "intervalHours": config.interval_hours,
            "retention": config.retention,
        }),
    )
    .await;
    let mut view = backup_schedule_view(&state.data_dir);
    if let Some(object) = view.as_object_mut() {
        object.insert("ok".to_string(), Value::Bool(true));
    }
    Json(view).into_response()
}

async fn audit_backup_event(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    outcome: &str,
    target_id: Option<&str>,
    detail: Value,
) {
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            action,
            outcome,
            Some(&request_ctx.request_id),
            Some("backup"),
            target_id,
            detail,
        )
        .await;
}

fn backup_retention_view_for(data_dir: &Path, policy: &BackupRetentionConfig) -> Value {
    let plan = backup_retention::plan_retention(data_dir, policy, site_backup::now_unix_ms());
    json!({
        "policy": policy,
        "limits": backup_retention::retention_limits(),
        "plan": plan,
    })
}

fn backup_retention_view(data_dir: &Path) -> Value {
    backup_retention_view_for(data_dir, &saved_backup_retention(data_dir))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupRetentionRequest {
    enabled: bool,
    mode: String,
    keep_count: u32,
    keep_days: u32,
}

impl BackupRetentionRequest {
    fn into_config(self) -> Result<BackupRetentionConfig, &'static str> {
        let mode = match self.mode.as_str() {
            "count" => backup_retention::RetentionMode::Count,
            "days" => backup_retention::RetentionMode::Days,
            _ => return Err("保留模式需为 count 或 days"),
        };
        Ok(BackupRetentionConfig {
            enabled: self.enabled,
            mode,
            keep_count: self.keep_count,
            keep_days: self.keep_days,
        })
    }
}

async fn backup_retention_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可查看备份保留策略")
    {
        return response;
    }
    Json(backup_retention_view(&state.data_dir)).into_response()
}

/// 保存手动/上传备份保留策略（仅实例管理员 + CSRF + 审计）；不删除任何备份。
async fn backup_retention_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<BackupRetentionRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可修改备份保留策略")
    {
        return response;
    }
    let config = match request.into_config() {
        Ok(config) => config,
        Err(message) => {
            return json_error(StatusCode::BAD_REQUEST, "console.backup-retention", message)
        }
    };
    if let Err(message) = backup_retention::validate_retention(&config) {
        return json_error(StatusCode::BAD_REQUEST, "console.backup-retention", message);
    }
    let mut next = load_settings(&state.data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.backup_retention = Some(config.clone());
    if let Err(message) = save_settings(&state.data_dir, &next) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message);
    }
    audit_backup_event(
        &state,
        &session,
        &request_ctx,
        "console.backup.retention",
        "success",
        Some("retention"),
        json!({
            "enabled": config.enabled,
            "mode": config.mode,
            "keepCount": config.keep_count,
            "keepDays": config.keep_days,
            "active": config.is_active(),
        }),
    )
    .await;
    let mut view = backup_retention_view(&state.data_dir);
    if let Some(object) = view.as_object_mut() {
        object.insert("ok".to_string(), Value::Bool(true));
    }
    Json(view).into_response()
}

/// 只读预览（仅实例管理员 + CSRF）：按请求中的策略计算将清理的备份，不落盘、不删除。
async fn backup_retention_preview(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Json(request): Json<BackupRetentionRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可预览备份保留策略")
    {
        return response;
    }
    let config = match request.into_config() {
        Ok(config) => config,
        Err(message) => {
            return json_error(StatusCode::BAD_REQUEST, "console.backup-retention", message)
        }
    };
    if let Err(message) = backup_retention::validate_retention(&config) {
        return json_error(StatusCode::BAD_REQUEST, "console.backup-retention", message);
    }
    Json(backup_retention_view_for(&state.data_dir, &config)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupCleanupRequest {
    #[serde(default)]
    confirm: bool,
}

/// 按已保存的保留策略执行清理（仅实例管理员 + CSRF + 显式 confirm + 审计）。
async fn backup_retention_cleanup(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<BackupCleanupRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可执行备份保留清理")
    {
        return response;
    }
    if !request.confirm {
        return json_error(
            StatusCode::BAD_REQUEST,
            "console.backup-cleanup",
            "执行清理需要明确确认（confirm=true）",
        );
    }
    let config = saved_backup_retention(&state.data_dir);
    if !config.is_active() {
        audit_backup_event(
            &state,
            &session,
            &request_ctx,
            "console.backup.cleanup",
            "failure",
            Some("retention"),
            json!({ "reason": "inactive", "mode": config.mode, "keepCount": config.keep_count, "keepDays": config.keep_days }),
        )
        .await;
        return json_error(
            StatusCode::CONFLICT,
            "console.backup-retention",
            "保留策略未启用或保留数量为 0，不执行清理",
        );
    }
    let Ok(_guard) = BACKUP_CREATE_LOCK.try_lock() else {
        audit_backup_event(
            &state,
            &session,
            &request_ctx,
            "console.backup.cleanup",
            "failure",
            Some("retention"),
            json!({ "reason": "busy" }),
        )
        .await;
        return json_error(
            StatusCode::CONFLICT,
            "console.backup-busy",
            "已有备份任务正在执行，请稍候",
        );
    };
    let outcome = backup_retention::execute_retention(&state.data_dir, &config);
    match outcome {
        Ok(report) => {
            audit_backup_event(
                &state,
                &session,
                &request_ctx,
                "console.backup.cleanup",
                "success",
                Some("retention"),
                json!({
                    "mode": config.mode,
                    "keepCount": config.keep_count,
                    "keepDays": config.keep_days,
                    "removed": report.removed,
                    "removedCount": report.removed.len(),
                    "removedBytes": report.removed_bytes,
                    "protectedCount": report.protected_count,
                    "failedCount": report.failed.len(),
                }),
            )
            .await;
            let mut view = backup_retention_view(&state.data_dir);
            if let Some(object) = view.as_object_mut() {
                object.insert("ok".to_string(), Value::Bool(true));
                object.insert(
                    "cleanup".to_string(),
                    serde_json::to_value(&report).unwrap_or(Value::Null),
                );
            }
            Json(view).into_response()
        }
        Err(code) => {
            audit_backup_event(
                &state,
                &session,
                &request_ctx,
                "console.backup.cleanup",
                "failure",
                Some("retention"),
                json!({ "reason": code }),
            )
            .await;
            let (status, error_code, message) = match code {
                "backup.retention-inactive" | "backup.retention-config" => (
                    StatusCode::CONFLICT,
                    "console.backup-retention",
                    "保留策略未启用或配置无效，不执行清理",
                ),
                "backup.scheduled-busy" => (
                    StatusCode::CONFLICT,
                    "console.backup-busy",
                    "定时备份任务正在运行，请稍后再执行清理",
                ),
                _ => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "console.backup-cleanup",
                    "执行备份保留清理失败",
                ),
            };
            json_error(status, error_code, message)
        }
    }
}

const BACKUP_LIST_LIMIT: usize = 50;
static BACKUP_CREATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn require_instance_admin(
    session: &PlatformSession,
    message: &'static str,
) -> Result<(), Response> {
    if session.instance_admin {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            message,
        ))
    }
}

/// 站点目录模式下的数据库连接串（来自 `config/hivepost.json`）；环境变量模式回退读环境变量。
pub(crate) fn backup_database_url(data_dir: &Path) -> Option<String> {
    if let Some(root) = site_backup::site_root_from_data_dir(data_dir) {
        let layout = hivepost_host::site::SiteLayout::new(root);
        return hivepost_host::site::SiteConfig::load(&layout)
            .ok()
            .flatten()
            .filter(|config| !config.database_url.trim().is_empty())
            .map(|config| config.database_url);
    }
    std::env::var("HIVEPOST_DATABASE_URL")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupCreateRequest {
    password: String,
}

async fn backups_list(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可管理备份") {
        return response;
    }
    Json(json!({
        "backups": site_backup::list_backups(&state.data_dir, BACKUP_LIST_LIMIT),
    }))
    .into_response()
}

async fn backup_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<BackupCreateRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可创建备份") {
        return response;
    }
    let password_len = request.password.chars().count();
    if !(8..=256).contains(&password_len) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "console.backup",
            "备份口令需为 8–256 个字符（仅本次使用，不保存）",
        );
    }
    let Ok(_guard) = BACKUP_CREATE_LOCK.try_lock() else {
        return json_error(
            StatusCode::CONFLICT,
            "console.backup-busy",
            "已有备份任务正在执行，请稍候",
        );
    };
    let Some(database_url) = backup_database_url(&state.data_dir) else {
        return json_error(
            StatusCode::CONFLICT,
            "console.backup-unavailable",
            "缺少站点配置或数据库连接串，无法一键备份；请使用 hivepost-server-ops 执行备份",
        );
    };
    let plugins_dir = site_backup::site_root_from_data_dir(&state.data_dir)
        .map(|root| root.join("plugins"))
        .filter(|dir| dir.is_dir())
        .unwrap_or_else(crate::ext::default_plugin_sources);
    let publisher_registry = std::env::var("HIVEPOST_PUBLISHER_REGISTRY")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_file());
    let backups = site_backup::backups_dir(&state.data_dir);
    let mut name = site_backup::new_backup_name();
    let mut attempt = 0;
    while backups.join(&name).exists() {
        attempt += 1;
        if attempt > 100 {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "console.backup",
                "无法分配备份目录名，请稍后重试",
            );
        }
        name = format!("{}-{attempt}", site_backup::new_backup_name());
    }
    let out_dir = backups.join(&name);
    let report = match create_backup(CreateBackupOptions {
        data_dir: &state.data_dir,
        plugins_dir: &plugins_dir,
        publisher_registry: publisher_registry.as_deref(),
        database_url: &database_url,
        password: &request.password,
        out_dir: &out_dir,
        host_platform_key: None,
    })
    .await
    {
        Ok(report) => report,
        Err(error) => {
            let status = if error.code.ends_with(".config") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return json_error(
                status,
                "console.backup",
                format!("创建备份失败（{}）：{}", error.code, error.message),
            );
        }
    };
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "console.backup.create",
            "success",
            Some(&request_ctx.request_id),
            Some("backup"),
            Some(&name),
            json!({ "createdAtMs": report.manifest.created_at_ms }),
        )
        .await;
    let backup = site_backup::list_backups(&state.data_dir, BACKUP_LIST_LIMIT)
        .into_iter()
        .find(|entry| entry.name == name);
    Json(json!({ "ok": true, "backup": backup })).into_response()
}

fn backup_not_found() -> Response {
    json_error(
        StatusCode::NOT_FOUND,
        "console.backup-not-found",
        "备份不存在",
    )
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupDeleteRequest {
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    confirm_protected: bool,
}

/// 删除手动/上传备份（仅实例管理员 + CSRF + 显式确认 + 审计）。
/// 拒绝路径穿越/根外路径；不存在 404；被 `.restore-plan.json` 引用 409；
/// `pre-restore-*` 恢复前安全备份需额外 `confirmProtected=true`。
async fn backup_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(name): AxumPath<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可删除备份") {
        return response;
    }
    let request: BackupDeleteRequest = if body.is_empty() {
        BackupDeleteRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => {
                audit_backup_event(
                    &state,
                    &session,
                    &request_ctx,
                    "console.backup.delete",
                    "failure",
                    None,
                    json!({ "reason": "invalid-body" }),
                )
                .await;
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "console.backup-delete",
                    "请求体不合法",
                );
            }
        }
    };
    if !site_backup::is_valid_backup_name(&name) {
        audit_backup_event(
            &state,
            &session,
            &request_ctx,
            "console.backup.delete",
            "failure",
            None,
            json!({ "reason": "invalid-name" }),
        )
        .await;
        return json_error(StatusCode::BAD_REQUEST, "console.backup", "备份名称不合法");
    }
    if !request.confirm {
        audit_backup_event(
            &state,
            &session,
            &request_ctx,
            "console.backup.delete",
            "failure",
            Some(&name),
            json!({ "reason": "confirm-required" }),
        )
        .await;
        return json_error(
            StatusCode::BAD_REQUEST,
            "console.backup-confirm",
            "删除备份需要明确确认（confirm=true）",
        );
    }
    let backups_root = site_backup::backups_dir(&state.data_dir);
    let Some(dir) = resolve_backup_dir(&state.data_dir, &name) else {
        audit_backup_event(
            &state,
            &session,
            &request_ctx,
            "console.backup.delete",
            "failure",
            Some(&name),
            json!({ "reason": "not-found" }),
        )
        .await;
        return backup_not_found();
    };
    let Ok(canonical_root) = fs::canonicalize(&backups_root) else {
        return backup_not_found();
    };
    if dir.parent() != Some(canonical_root.as_path()) {
        audit_backup_event(
            &state,
            &session,
            &request_ctx,
            "console.backup.delete",
            "failure",
            Some(&name),
            json!({ "reason": "outside-root" }),
        )
        .await;
        return backup_not_found();
    }
    let Some(entry) = site_backup::backup_entry_for_dir(&dir, &name) else {
        audit_backup_event(
            &state,
            &session,
            &request_ctx,
            "console.backup.delete",
            "failure",
            Some(&name),
            json!({ "reason": "not-a-backup" }),
        )
        .await;
        return backup_not_found();
    };
    if let Some(plan) = site_backup::read_restore_plan(&state.data_dir) {
        if plan.backup_name == name {
            audit_backup_event(
                &state,
                &session,
                &request_ctx,
                "console.backup.delete",
                "failure",
                Some(&name),
                json!({ "reason": "restore-plan" }),
            )
            .await;
            return json_error(
                StatusCode::CONFLICT,
                "console.backup-in-use",
                "该备份正被恢复计划引用，请先取消恢复计划或完成恢复后再删除",
            );
        }
    }
    let pre_restore = site_backup::is_pre_restore_backup(&name);
    if pre_restore && !request.confirm_protected {
        audit_backup_event(
            &state,
            &session,
            &request_ctx,
            "console.backup.delete",
            "failure",
            Some(&name),
            json!({ "reason": "protected", "preRestore": true }),
        )
        .await;
        return json_error(
            StatusCode::BAD_REQUEST,
            "console.backup-protected",
            "恢复前安全备份默认受保护：确认删除需显式传入 confirmProtected=true",
        );
    }
    let _schedule_guard = if site_backup::is_scheduled_backup(&name) {
        match backup_schedule::acquire_schedule_lock(&state.data_dir) {
            Ok(guard) => Some(guard),
            Err(_) => {
                audit_backup_event(
                    &state,
                    &session,
                    &request_ctx,
                    "console.backup.delete",
                    "failure",
                    Some(&name),
                    json!({ "reason": "scheduled-busy" }),
                )
                .await;
                return json_error(
                    StatusCode::CONFLICT,
                    "console.backup-busy",
                    "定时备份任务正在运行，请稍后再删除该备份",
                );
            }
        }
    } else {
        None
    };
    match site_backup::remove_backup_dir(&backups_root, &name) {
        Ok(()) => {
            audit_backup_event(
                &state,
                &session,
                &request_ctx,
                "console.backup.delete",
                "success",
                Some(&name),
                json!({
                    "sizeBytes": entry.size_bytes,
                    "files": entry.files,
                    "createdAtMs": entry.created_at_ms,
                    "preRestore": pre_restore,
                    "confirmedProtected": request.confirm_protected,
                }),
            )
            .await;
            Json(json!({
                "ok": true,
                "deleted": name,
                "sizeBytes": entry.size_bytes,
                "files": entry.files,
            }))
            .into_response()
        }
        Err(code) => {
            audit_backup_event(
                &state,
                &session,
                &request_ctx,
                "console.backup.delete",
                "failure",
                Some(&name),
                json!({ "reason": code }),
            )
            .await;
            match code {
                "not-found" | "outside-root" => backup_not_found(),
                _ => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "console.backup",
                    "删除备份失败",
                ),
            }
        }
    }
}

async fn backup_download(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可下载备份") {
        return response;
    }
    if !site_backup::is_valid_backup_name(&name) {
        return json_error(StatusCode::BAD_REQUEST, "console.backup", "备份名称不合法");
    }
    let backups = site_backup::backups_dir(&state.data_dir);
    let Ok(canonical_base) = fs::canonicalize(&backups) else {
        return backup_not_found();
    };
    let dir = backups.join(&name);
    let Ok(canonical_dir) = fs::canonicalize(&dir) else {
        return backup_not_found();
    };
    if !canonical_dir.starts_with(&canonical_base)
        || !canonical_dir
            .join(site_backup::BACKUP_MANIFEST_FILE)
            .is_file()
    {
        return backup_not_found();
    }
    let zip = match tokio::task::spawn_blocking(move || site_backup::zip_backup_dir(&canonical_dir))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(code)) => {
            let status = match code {
                "console.backup-too-large" => StatusCode::PAYLOAD_TOO_LARGE,
                "console.backup-empty" => StatusCode::NOT_FOUND,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            return json_error(status, code, "备份打包失败或超出下载上限");
        }
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "console.backup",
                "备份打包失败",
            )
        }
    };
    let bytes = zip.len();
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "console.backup.download",
            "success",
            Some(&request_ctx.request_id),
            Some("backup"),
            Some(&name),
            json!({ "bytes": bytes }),
        )
        .await;
    let disposition = format!("attachment; filename=\"{name}.zip\"");
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/zip"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        zip,
    )
        .into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&disposition) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UsersManageRequest {
    action: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    disabled: Option<bool>,
}

const CONSOLE_USER_ROLES: [&str; 2] = ["instance_admin", "user"];

fn users_bridge_view(accounts: Value, actor: &PlatformSession) -> Value {
    json!({
        "users": accounts.get("accounts").cloned().unwrap_or_else(|| json!([])),
        "roles": [
            { "id": "instance_admin", "label": "实例管理员" },
            { "id": "user", "label": "普通用户" },
        ],
        "canManage": true,
        "me": actor.username,
    })
}

/// 控制台插件 `users.manage` 写桥：仅实例管理员 + CSRF（protected_guard 强制），复用平台账号管理
/// 服务（含其自我操作/末位管理员护栏与 `account.*` 审计），不在此重复记录口令或敏感参数。
async fn users_manage(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Json(request): Json<UsersManageRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可管理账号") {
        return response;
    }
    let username = request.username.as_deref().map(str::trim).unwrap_or("");
    let action = request.action.trim();
    let create_email = request
        .email
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let outcome = match action {
        "create" => {
            let role = request.role.as_deref().unwrap_or("");
            let password = request.password.as_deref().unwrap_or("");
            if username.is_empty() || password.is_empty() || !CONSOLE_USER_ROLES.contains(&role) {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "console.users",
                    "创建账号需要用户名、初始密码与角色（instance_admin 或 user）",
                );
            }
            let (instance_admin, workspace_role) = if role == "instance_admin" {
                (true, "workspace_admin")
            } else {
                (false, "workspace_viewer")
            };
            state
                .auth
                .create_account(
                    &session,
                    username,
                    password,
                    create_email.as_deref(),
                    instance_admin,
                    Some(workspace_role),
                    &request_ctx.request_id,
                )
                .await
        }
        "set-role" => {
            let role = request.role.as_deref().unwrap_or("");
            if username.is_empty() || !CONSOLE_USER_ROLES.contains(&role) {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "console.users",
                    "修改角色需要用户名与合法角色（instance_admin 或 user）",
                );
            }
            state
                .auth
                .set_instance_admin(
                    &session,
                    username,
                    role == "instance_admin",
                    &request_ctx.request_id,
                )
                .await
        }
        "set-password" => {
            let Some(password) = request
                .password
                .as_deref()
                .filter(|value| !value.is_empty())
            else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "console.users",
                    "重置密码需要新密码",
                );
            };
            if username.is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "console.users", "缺少用户名");
            }
            state
                .auth
                .set_account_password(&session, username, password, &request_ctx.request_id)
                .await
        }
        "set-disabled" => {
            let Some(disabled) = request.disabled else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "console.users",
                    "缺少 disabled 参数",
                );
            };
            if username.is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "console.users", "缺少用户名");
            }
            state
                .auth
                .set_account_disabled(&session, username, disabled, &request_ctx.request_id)
                .await
        }
        "delete" => {
            if username.is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "console.users", "缺少用户名");
            }
            state
                .auth
                .delete_account(&session, username, &request_ctx.request_id)
                .await
        }
        _ => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "console.users",
                "未知操作（支持 create / set-role / set-password / set-disabled / delete）",
            )
        }
    };
    match outcome {
        Ok(value) => {
            if action == "create" {
                if let Some(email) = create_email.as_deref() {
                    if let Some(record) = super::web::issue_and_send_account_invite(
                        &state,
                        username,
                        email,
                        &super::web::request_base_url(&headers),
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
                                Some(username),
                                json!({ "status": record.status, "reason": record.reason }),
                            )
                            .await;
                    }
                }
            }
            Json(users_bridge_view(value, &session)).into_response()
        }
        Err(error) => error.into_response(),
    }
}

const BACKUP_PASSWORD_RANGE: std::ops::RangeInclusive<usize> = 8..=256;

fn backup_password_error(password: &str) -> Option<&'static str> {
    if BACKUP_PASSWORD_RANGE.contains(&password.chars().count()) {
        None
    } else {
        Some("备份口令需为 8–256 个字符")
    }
}

/// 解析 `backups/<name>` 为规范化目录并确认其在备份根内且含合法 `manifest.json`。
fn resolve_backup_dir(data_dir: &Path, name: &str) -> Option<PathBuf> {
    if !site_backup::is_valid_backup_name(name) {
        return None;
    }
    let backups = site_backup::backups_dir(data_dir);
    let canonical_base = fs::canonicalize(&backups).ok()?;
    let canonical_dir = fs::canonicalize(backups.join(name)).ok()?;
    if !canonical_dir.starts_with(&canonical_base)
        || !canonical_dir
            .join(site_backup::BACKUP_MANIFEST_FILE)
            .is_file()
    {
        return None;
    }
    Some(canonical_dir)
}

/// 备份校验/解密类失败统一映射：口令错误或备份损坏是调用方可修正的 400，其余 500。
fn backup_verify_error(error: super::PlatformError) -> Response {
    let status = match error.code {
        "server-backup.password"
        | "server-backup.corrupt"
        | "server-backup.checksum"
        | "server-backup.unsupported"
        | "server-backup.version-ahead"
        | "platform.schema-ahead"
        | "server-backup.invalid"
        | "server-backup.config"
        | "server-backup.kdf"
        | "server-backup.too-large"
        | "server-backup.missing-registry"
        | "server-backup.workspace-not-found"
        | "server-backup.migration-history"
        | "server-backup.kernel" => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(json!({
            "error": format!("备份校验失败（{}）：{}", error.code, error.message),
            "code": "console.backup-verify",
            "reason": error.code,
        })),
    )
        .into_response()
}

/// 导入备份 zip（仅实例管理员 + CSRF；请求体为原始 zip 字节，上限见 `MAX_BACKUP_UPLOAD_BYTES`）。
/// 安全解包到 `backups/uploaded-<ms>/`；拒绝危险路径、链接/加密条目与超大/损坏压缩包。
async fn backup_upload(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可导入备份") {
        return response;
    }
    if body.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "console.backup",
            "上传的备份 zip 为空",
        );
    }
    if body.len() as u64 > site_backup::MAX_BACKUP_UPLOAD_BYTES {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "console.backup-too-large",
            "备份 zip 超出上传大小上限（解包后上限 256 MiB）",
        );
    }
    let backups = site_backup::backups_dir(&state.data_dir);
    if let Err(error) = fs::create_dir_all(&backups) {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "console.io",
            format!("创建备份目录失败：{error}"),
        );
    }
    let base_name = site_backup::new_upload_name();
    let mut name = base_name.clone();
    let mut attempt = 0u32;
    while backups.join(&name).exists() {
        attempt += 1;
        if attempt > 100 {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "console.backup",
                "无法分配导入备份目录名，请稍后重试",
            );
        }
        name = format!("{base_name}-{attempt}");
    }
    let out_dir = backups.join(&name);
    let bytes = body.to_vec();
    let dir_for_task = out_dir.clone();
    let outcome =
        tokio::task::spawn_blocking(move || site_backup::extract_backup_zip(&bytes, &dir_for_task))
            .await;
    match outcome {
        Ok(Ok(())) => {
            let Some(entry) = site_backup::backup_entry_for_dir(&out_dir, &name) else {
                let _ = fs::remove_dir_all(&out_dir);
                return json_error(StatusCode::BAD_REQUEST, "console.backup", "备份清单不可读");
            };
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "console.backup.upload",
                    "success",
                    Some(&request_ctx.request_id),
                    Some("backup"),
                    Some(&name),
                    json!({ "sizeBytes": entry.size_bytes, "files": entry.files }),
                )
                .await;
            Json(json!({ "ok": true, "backup": entry })).into_response()
        }
        Ok(Err(code)) => {
            let (status, message) = match code {
                "console.backup-too-large" => (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "备份 zip 解包后超出上限（256 MiB 或 5000 个文件）",
                ),
                "console.backup-unsupported" => (
                    StatusCode::BAD_REQUEST,
                    "备份 zip 使用了不支持的压缩方式，或包含加密条目/符号链接",
                ),
                "console.backup-not-a-backup" => (
                    StatusCode::BAD_REQUEST,
                    "zip 不是 HivePost 服务器备份（缺少合法的 manifest.json）",
                ),
                "console.backup-target-exists" => (StatusCode::CONFLICT, "目标备份目录已存在"),
                "console.backup-io" => (StatusCode::INTERNAL_SERVER_ERROR, "写入备份目录失败"),
                _ => (StatusCode::BAD_REQUEST, "备份 zip 已损坏或包含不安全的路径"),
            };
            json_error(status, "console.backup", message)
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "console.backup",
            "备份解包任务失败",
        ),
    }
}

/// 校验备份（仅实例管理员 + CSRF）：完整离线校验（清单/摘要/口令/内核恢复/对象闭包），只读不落盘。
async fn backup_verify(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(name): AxumPath<String>,
    Json(request): Json<BackupCreateRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可校验备份") {
        return response;
    }
    if !site_backup::is_valid_backup_name(&name) {
        return json_error(StatusCode::BAD_REQUEST, "console.backup", "备份名称不合法");
    }
    if let Some(message) = backup_password_error(&request.password) {
        return json_error(StatusCode::BAD_REQUEST, "console.backup", message);
    }
    let Some(dir) = resolve_backup_dir(&state.data_dir, &name) else {
        return backup_not_found();
    };
    let password = request.password.clone();
    let dir_for_task = dir.clone();
    let outcome =
        tokio::task::spawn_blocking(move || verify_backup(&dir_for_task, &password)).await;
    match outcome {
        Ok(Ok(report)) => {
            let entry = site_backup::backup_entry_for_dir(&dir, &name);
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "console.backup.verify",
                    "success",
                    Some(&request_ctx.request_id),
                    Some("backup"),
                    Some(&name),
                    json!({
                        "schemaVersion": report.platform.schema_version,
                        "factCount": report.kernel.fact_count,
                    }),
                )
                .await;
            Json(json!({ "ok": true, "report": report, "backup": entry })).into_response()
        }
        Ok(Err(error)) => backup_verify_error(error),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "console.backup-verify",
            "备份校验任务失败",
        ),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestorePlanRequest {
    backup_name: String,
    password: String,
    #[serde(default)]
    confirm: bool,
}

/// 恢复计划对外视图（含离线命令需要的备份目录与站点目录绝对路径；仅实例管理员可见）。
fn restore_plan_payload(data_dir: &Path) -> Value {
    let Some(plan) = site_backup::read_restore_plan(data_dir) else {
        return Value::Null;
    };
    let backup_dir = site_backup::backups_dir(data_dir).join(&plan.backup_name);
    let expires_at_ms = plan
        .requested_at_ms
        .saturating_add(site_backup::RESTORE_PLAN_TTL_MS);
    let expired = site_backup::now_unix_ms() > expires_at_ms;
    json!({
        "backupName": plan.backup_name,
        "backupCreatedAtMs": plan.backup_created_at_ms,
        "requestedBy": plan.requested_by,
        "requestedAtMs": plan.requested_at_ms,
        "expiresAtMs": expires_at_ms,
        "expired": expired,
        "programVersion": plan.program_version,
        "backupExists": site_backup::backup_entry_for_dir(&backup_dir, &plan.backup_name).is_some(),
        "backupDir": backup_dir.display().to_string(),
        "siteDir": site_backup::site_root_from_data_dir(data_dir).map(|root| root.display().to_string()),
    })
}

async fn restore_plan_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可查看恢复计划")
    {
        return response;
    }
    Json(json!({ "plan": restore_plan_payload(&state.data_dir) })).into_response()
}

/// 安排恢复（仅实例管理员 + CSRF）：重新校验备份（口令必须正确）→ 写入恢复计划 →
/// 开启维护模式。只做安排，不改动站点数据；真正覆盖由停服后的 `hivepost-server-ops restore-site` 执行。
async fn restore_plan_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<RestorePlanRequest>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可安排恢复") {
        return response;
    }
    if !request.confirm {
        return json_error(
            StatusCode::BAD_REQUEST,
            "console.restore-plan",
            "安排恢复需要明确确认（confirm=true）",
        );
    }
    let backup_name = request.backup_name.trim().to_string();
    if !site_backup::is_valid_backup_name(&backup_name) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "console.restore-plan",
            "备份名称不合法",
        );
    }
    if let Some(message) = backup_password_error(&request.password) {
        return json_error(StatusCode::BAD_REQUEST, "console.restore-plan", message);
    }
    let Some(dir) = resolve_backup_dir(&state.data_dir, &backup_name) else {
        return backup_not_found();
    };
    if let Some(existing) = site_backup::read_restore_plan(&state.data_dir) {
        if existing.backup_name != backup_name {
            return json_error(
                StatusCode::CONFLICT,
                "console.restore-plan-exists",
                format!(
                    "已有待执行的恢复任务（备份 {}），请先取消再安排新的恢复",
                    existing.backup_name
                ),
            );
        }
    }
    let password = request.password.clone();
    let dir_for_task = dir.clone();
    let outcome =
        tokio::task::spawn_blocking(move || verify_backup(&dir_for_task, &password)).await;
    let report = match outcome {
        Ok(Ok(report)) => report,
        Ok(Err(error)) => return backup_verify_error(error),
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "console.backup-verify",
                "备份校验任务失败",
            )
        }
    };
    let Some(entry) = site_backup::backup_entry_for_dir(&dir, &backup_name) else {
        return backup_not_found();
    };
    let plan = site_backup::RestorePlan {
        schema: site_backup::RESTORE_PLAN_SCHEMA,
        backup_name: backup_name.clone(),
        backup_created_at_ms: entry.created_at_ms,
        requested_by: session.username.clone(),
        requested_at_ms: site_backup::now_unix_ms(),
        program_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    if let Err(code) = site_backup::write_restore_plan(&state.data_dir, &plan) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, code, "写入恢复计划失败");
    }
    let mut settings = load_settings(&state.data_dir);
    settings.schema = CONSOLE_SETTINGS_SCHEMA;
    settings.maintenance_enabled = true;
    if let Err(message) = save_settings(&state.data_dir, &settings) {
        let _ = site_backup::clear_restore_plan(&state.data_dir);
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message);
    }
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "console.restore.plan",
            "success",
            Some(&request_ctx.request_id),
            Some("backup"),
            Some(&backup_name),
            json!({
                "backupCreatedAtMs": entry.created_at_ms,
                "schemaVersion": report.platform.schema_version,
            }),
        )
        .await;
    let view = settings_view(&state.data_dir);
    Json(json!({
        "ok": true,
        "plan": restore_plan_payload(&state.data_dir),
        "maintenance": view.get("maintenance").cloned().unwrap_or(Value::Null),
    }))
    .into_response()
}

async fn restore_plan_cancel(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    if let Err(response) = require_instance_admin(&session, "仅实例管理员可取消恢复计划")
    {
        return response;
    }
    let removed = site_backup::clear_restore_plan(&state.data_dir);
    if removed {
        state
            .auth
            .record_instance_audit(
                Some(&session.account_id),
                "account",
                "console.restore.plan.cancel",
                "success",
                Some(&request_ctx.request_id),
                Some("backup"),
                None,
                json!({}),
            )
            .await;
    }
    Json(json!({ "ok": true, "plan": Value::Null, "removed": removed })).into_response()
}

async fn overview(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let workspace_id = match workspace_access(&session, false) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let kernel_state = match super::workspace::with_kernel(&state, |kernel| {
        super::workspace::state_value(kernel, &workspace_id)
    }) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let installed = kernel_state["installed"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let plugins_enabled = installed
        .iter()
        .filter(|item| item["enabled"] == Value::Bool(true))
        .count();
    let themes = hivepost_host::theme::theme_view(&state.data_dir).unwrap_or_else(|_| json!({}));
    let theme_count = themes["themes"]
        .as_array()
        .map(Vec::len)
        .unwrap_or_default();
    let apps_count = hivepost_host::app_manifest::apps_view()
        .map(|view| view["apps"].as_array().map(Vec::len).unwrap_or_default())
        .unwrap_or_default();
    let brand = crate::ext::product().brand();
    let workspace_view = kernel_state.get("host").cloned().unwrap_or(Value::Null);
    let _ = workspace_view;
    Json(json!({
        "brand": brand,
        "siteName": effective_site_name(&state.data_dir),
        "version": env!("CARGO_PKG_VERSION"),
        "workspace": {
            "id": workspace_id,
            "name": session.workspace_name,
            "role": session.workspace_role,
        },
        "account": {
            "username": session.username,
            "displayName": session.display_name,
            "instanceAdmin": session.instance_admin,
            "totpEnabled": session.totp_enabled,
        },
        "stats": {
            "pluginsInstalled": installed.len(),
            "pluginsEnabled": plugins_enabled,
            "themes": theme_count,
            "apps": apps_count,
            "activeThemeId": themes["activeThemeId"],
        },
        "updateBadge": if session.instance_admin { super::updates::badge_view(&state.data_dir) } else { Value::Null },
        "links": {
            "workspace": "/",
            "console": "/console",
        }
    }))
    .into_response()
}

async fn themes_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    match hivepost_host::theme::theme_view(&state.data_dir) {
        Ok(view) => Json(view).into_response(),
        Err(error) => kernel_error_response(error),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThemeActiveRequest {
    theme_id: String,
}

async fn theme_activate(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<ThemeActiveRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match hivepost_host::theme::set_active_theme(&state.data_dir, &request.theme_id) {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "theme.activate",
                "theme",
                &request.theme_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(error) => kernel_error_response(error),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThemeSettingsRequest {
    theme_id: String,
    values: Map<String, Value>,
}

async fn theme_settings(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<ThemeSettingsRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match hivepost_host::theme::set_theme_settings(
        &state.data_dir,
        &request.theme_id,
        &request.values,
    ) {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "theme.settings.update",
                "theme",
                &request.theme_id,
                json!({ "keys": request.values.keys().collect::<Vec<_>>() }),
            )
            .await;
            Json(view).into_response()
        }
        Err(error) => kernel_error_response(error),
    }
}

fn theme_preview_truncate(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_string();
    }
    let mut out: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn theme_preview_error(error: hivepost_core::error::KernelError, theme_id: &str) -> Response {
    if error.code() == Some("theme.not-found") {
        json_error(
            StatusCode::NOT_FOUND,
            "theme.not-found",
            format!("找不到主题：{theme_id}"),
        )
    } else {
        kernel_error_response(error)
    }
}

fn theme_preview_document(theme_name: &str) -> Value {
    let name = theme_preview_truncate(theme_name, 80);
    json!({
        "title": format!("{name} · 主题预览"),
        "description": "主题外壳与示例内容预览；不改变当前启用主题，不缓存且不执行脚本。",
        "blocks": [
            { "type": "heading", "level": 2, "text": "示例标题" },
            { "type": "paragraph", "text": "这是主题预览中的示例正文，用来查看主题外壳、排版与间距。" },
            {
                "type": "cards",
                "items": [
                    { "title": "示例卡片一", "text": "展示主题在卡片列表上的排版效果。", "meta": "示例" },
                    { "title": "示例卡片二", "text": "预览使用该主题已保存的设置值，不会切换当前主题。", "meta": "预览" }
                ]
            },
            { "type": "note", "text": "这是主题预览的示例提示块。" }
        ]
    })
}

async fn theme_preview(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(theme_id): AxumPath<String>,
) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    let data = match hivepost_host::theme::theme_preview_data(&state.data_dir, &theme_id) {
        Ok(data) => data,
        Err(error) => return theme_preview_error(error, &theme_id),
    };
    let layout = data
        .public_layout
        .as_ref()
        .and_then(|raw| hivepost_host::public_page::PublicLayout::parse(raw).ok());
    let page = match hivepost_host::public_page::PublicPageDocument::parse(&theme_preview_document(
        &data.name,
    )) {
        Ok(page) => page,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "theme.preview",
                "主题预览文档无效",
            )
        }
    };
    let site_name = effective_site_name(&state.data_dir);
    let html = hivepost_host::public_page::render_public_page(
        &hivepost_host::public_page::PublicRenderContext {
            site_name: &site_name,
            theme_id: &data.id,
            theme_name: &data.name,
            settings: &data.values,
            layout: layout.as_ref(),
            page: &page,
            stylesheet: &state.web_app.public_css_url(),
            canonical: None,
            robots: Some("noindex,nofollow"),
            og_type: Some("website"),
            og_image: None,
            feed_links: &[],
            block_registry: None,
        },
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            header::CONTENT_SECURITY_POLICY,
            hivepost_host::public_page::PUBLIC_PAGE_CSP,
        )
        .body(Body::from(html))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn theme_screenshot(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(theme_id): AxumPath<String>,
) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    match hivepost_host::theme::theme_screenshot_svg(&state.data_dir, &theme_id) {
        Ok(svg) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header(
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'",
            )
            .body(Body::from(svg))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(error) => theme_preview_error(error, &theme_id),
    }
}

async fn apps_get(Extension(session): Extension<PlatformSession>) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    match hivepost_host::app_manifest::apps_view() {
        Ok(view) => Json(view).into_response(),
        Err(error) => kernel_error_response(error),
    }
}

/// 从内核状态视图提取已启用的 console-section 插件（按槽位、插件 id 稳定排序）。
pub fn console_sections_from_state(state: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(items) = state["installed"].as_array() else {
        return out;
    };
    for item in items {
        if item["enabled"] != Value::Bool(true) {
            continue;
        }
        let manifest = &item["manifest"];
        let provides = manifest["provides"]
            .as_array()
            .map(|roles| roles.iter().any(|role| role == "console-section"))
            .unwrap_or(false);
        if !provides {
            continue;
        }
        let Some(section) = manifest["console"].as_object() else {
            continue;
        };
        let slot = section.get("slot").and_then(Value::as_str).unwrap_or("");
        let title = section.get("title").and_then(Value::as_str).unwrap_or("");
        if slot.is_empty() || title.is_empty() {
            continue;
        }
        let apis: Vec<Value> = manifest["consoleApis"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        out.push(json!({
            "pluginId": manifest["id"],
            "pluginName": manifest["name"],
            "version": manifest["version"],
            "slot": slot,
            "title": title,
            "apis": apis,
        }));
    }
    out.sort_by_key(|item| {
        (
            item["slot"].as_str().unwrap_or("").to_string(),
            item["pluginId"].as_str().unwrap_or("").to_string(),
        )
    });
    out
}

/// 把面板 SDK 与运行时引导注入插件面板 HTML（在 </head> 前；没有 head 时前置）。
pub fn inject_panel_sdk(html: &str) -> String {
    let payload =
        format!("<script data-tl-sdk=\"v1\">{PANEL_SDK_JS}</script>\n{PANEL_SDK_BOOTSTRAP}");
    let lower = html.to_ascii_lowercase();
    if let Some(pos) = lower.find("</head>") {
        let mut out = String::with_capacity(html.len() + payload.len());
        out.push_str(&html[..pos]);
        out.push_str(&payload);
        out.push_str(&html[pos..]);
        out
    } else {
        format!("{payload}{html}")
    }
}

async fn sections_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let workspace_id = match workspace_access(&session, false) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let kernel_state = match super::workspace::with_kernel(&state, |kernel| {
        super::workspace::state_value(kernel, &workspace_id)
    }) {
        Ok(value) => value,
        Err(response) => return response,
    };
    Json(json!({ "sections": console_sections_from_state(&kernel_state) })).into_response()
}

/// 控制台插件面板页（供同源 iframe 加载）：仅允许已启用的 console-section 插件，
/// 内核只读读取面板 HTML（不写事实、不建数据目录、不触发权限），宿主注入面板 SDK。
async fn plugin_panel_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    let workspace_id = match workspace_access(&session, false) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let allowed = match super::workspace::with_kernel(&state, |kernel| {
        super::workspace::state_value(kernel, &workspace_id)
    }) {
        Ok(view) => console_sections_from_state(&view)
            .iter()
            .any(|item| item["pluginId"] == plugin_id),
        Err(response) => return response,
    };
    if !allowed {
        return panel_not_found();
    }
    match super::workspace::with_kernel(&state, |kernel| kernel.open_panel_for_host(&plugin_id)) {
        Ok(panel) => {
            let html = Html(inject_panel_sdk(&panel.html)).into_response();
            let mut response = html;
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(response) => response,
    }
}

fn panel_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Html("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>面板不可用</title></head><body><p>插件未安装、未启用或不提供控制台视图。</p></body></html>"),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn site_name_defaults_to_brand_and_persists_custom_value() {
        let tmp = tempdir().unwrap();
        let brand = crate::ext::product().brand();
        let initial = settings_view(tmp.path());
        assert_eq!(initial["siteName"], brand);
        assert_eq!(initial["custom"], false);

        let custom = validate_site_name("  我的站点  ").unwrap();
        assert_eq!(custom.as_deref(), Some("我的站点"));
        let mut file = load_settings(tmp.path());
        file.schema = CONSOLE_SETTINGS_SCHEMA;
        file.site_name = custom;
        save_settings(tmp.path(), &file).unwrap();

        let saved = settings_view(tmp.path());
        assert_eq!(saved["siteName"], "我的站点");
        assert_eq!(saved["custom"], true);
        assert_eq!(saved["defaultSiteName"], brand);

        // 空串表示恢复默认（删除覆盖）。
        assert_eq!(validate_site_name("   ").unwrap(), None);
    }

    #[test]
    fn site_name_rejects_too_long_and_control_characters() {
        assert!(validate_site_name(&"x".repeat(81)).is_err());
        assert!(validate_site_name("bad\nname").is_err());
        assert_eq!(
            validate_site_name(&"x".repeat(80)).unwrap().unwrap().len(),
            80
        );
    }

    #[test]
    fn maintenance_defaults_off_and_roundtrips_with_validation() {
        let tmp = tempdir().unwrap();
        let initial = settings_view(tmp.path());
        assert_eq!(initial["maintenance"]["enabled"], false);
        assert_eq!(initial["maintenance"]["message"], "");
        assert_eq!(
            initial["maintenance"]["defaultMessage"],
            DEFAULT_MAINTENANCE_MESSAGE
        );
        assert_eq!(maintenance_status(tmp.path()), (false, None));

        assert_eq!(validate_maintenance_message("   ").unwrap(), None);
        assert_eq!(
            validate_maintenance_message("  系统升级中，稍后回来  ").unwrap(),
            Some("系统升级中，稍后回来".to_string())
        );
        assert!(validate_maintenance_message(&"x".repeat(201)).is_err());
        assert!(validate_maintenance_message("bad\nmessage").is_err());

        let mut file = load_settings(tmp.path());
        file.schema = CONSOLE_SETTINGS_SCHEMA;
        file.maintenance_enabled = true;
        file.maintenance_message =
            validate_maintenance_message("  系统升级中，稍后回来  ").unwrap();
        save_settings(tmp.path(), &file).unwrap();
        let saved = settings_view(tmp.path());
        assert_eq!(saved["maintenance"]["enabled"], true);
        assert_eq!(saved["maintenance"]["message"], "系统升级中，稍后回来");
        assert_eq!(
            maintenance_status(tmp.path()),
            (true, Some("系统升级中，稍后回来".to_string()))
        );

        // 旧设置文件没有维护字段：默认关闭，不影响既有站点名设置。
        fs::write(
            settings_path(tmp.path()),
            r#"{"schema":1,"siteName":"旧站点"}"#,
        )
        .unwrap();
        let legacy = load_settings(tmp.path());
        assert_eq!(legacy.site_name.as_deref(), Some("旧站点"));
        assert!(!legacy.maintenance_enabled);
        assert!(legacy.maintenance_message.is_none());
    }

    #[test]
    fn site_name_falls_back_to_site_config_then_console_override() {
        let tmp = tempdir().unwrap();
        let site_root = tmp.path().join("site");
        let data_dir = site_root.join("data");
        fs::create_dir_all(site_root.join("config")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        // 非 data/ 目录（环境变量模式）：只认控制台覆盖或品牌名。
        let brand = crate::ext::product().brand();
        assert_eq!(default_site_name(tmp.path()), brand);
        assert_eq!(effective_site_name(tmp.path()), brand);

        // 站点配置写入了安装时的站点名：作为默认名称（无需控制台覆盖）。
        fs::write(
            site_root.join("config/hivepost.json"),
            r#"{"schema":1,"listen":"127.0.0.1:4318","databaseUrl":"postgres://a:b@127.0.0.1:5432/db?sslmode=disable","siteName":"安装时站点名"}"#,
        )
        .unwrap();
        assert_eq!(default_site_name(&data_dir), "安装时站点名");
        assert_eq!(effective_site_name(&data_dir), "安装时站点名");
        let view = settings_view(&data_dir);
        assert_eq!(view["siteName"], "安装时站点名");
        assert_eq!(view["defaultSiteName"], "安装时站点名");
        assert_eq!(view["custom"], false);

        // 控制台设置覆盖优先；清空覆盖后回到站点配置的名称。
        let mut file = load_settings(&data_dir);
        file.schema = CONSOLE_SETTINGS_SCHEMA;
        file.site_name = Some("控制台改名".into());
        save_settings(&data_dir, &file).unwrap();
        assert_eq!(effective_site_name(&data_dir), "控制台改名");
        assert_eq!(default_site_name(&data_dir), "安装时站点名");
        file.site_name = None;
        save_settings(&data_dir, &file).unwrap();
        assert_eq!(effective_site_name(&data_dir), "安装时站点名");

        // 配置无 siteName → 回到品牌名；配置损坏同样安全回退。
        fs::write(
            site_root.join("config/hivepost.json"),
            r#"{"schema":1,"listen":"127.0.0.1:4318","databaseUrl":"postgres://a:b@127.0.0.1:5432/db?sslmode=disable"}"#,
        )
        .unwrap();
        assert_eq!(default_site_name(&data_dir), brand);
        fs::write(site_root.join("config/hivepost.json"), "{broken").unwrap();
        assert_eq!(default_site_name(&data_dir), brand);
    }

    #[test]
    fn corrupt_settings_file_falls_back_to_defaults() {
        let tmp = tempdir().unwrap();
        let path = settings_path(tmp.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{not json").unwrap();
        let view = settings_view(tmp.path());
        assert_eq!(view["custom"], false);
        // 覆盖写后恢复正常。
        let mut file = load_settings(tmp.path());
        file.schema = CONSOLE_SETTINGS_SCHEMA;
        file.site_name = Some("恢复后".into());
        save_settings(tmp.path(), &file).unwrap();
        assert_eq!(settings_view(tmp.path())["siteName"], "恢复后");
    }

    #[test]
    fn sections_only_include_enabled_console_section_plugins() {
        let state = json!({
            "installed": [
                {
                    "enabled": true,
                    "manifest": {
                        "id": "fact-log", "name": "官方事实日志", "version": "0.4.0",
                        "provides": ["console-section"],
                        "console": {"slot": "facts", "title": "事实日志"},
                        "consoleApis": ["facts.read"]
                    }
                },
                {
                    "enabled": true,
                    "manifest": {
                        "id": "user-admin", "name": "官方用户管理", "version": "0.4.0",
                        "provides": ["console-section"],
                        "console": {"slot": "users", "title": "用户管理"},
                        "consoleApis": ["users.read", "users.manage"]
                    }
                },
                {
                    "enabled": false,
                    "manifest": {
                        "id": "disabled-section", "name": "停用的视图", "version": "0.1.0",
                        "provides": ["console-section"],
                        "console": {"slot": "facts", "title": "停用的视图"}
                    }
                },
                {
                    "enabled": true,
                    "manifest": {
                        "id": "layout-editor", "name": "布局编辑器", "version": "0.2.0",
                        "provides": ["layout-editor"]
                    }
                }
            ]
        });
        let sections = console_sections_from_state(&state);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0]["pluginId"], "fact-log");
        assert_eq!(sections[0]["slot"], "facts");
        assert_eq!(sections[0]["title"], "事实日志");
        assert_eq!(sections[0]["apis"][0], "facts.read");
        assert_eq!(sections[1]["pluginId"], "user-admin");
        assert_eq!(sections[1]["slot"], "users");
        assert_eq!(console_sections_from_state(&json!({})).len(), 0);
    }

    #[test]
    fn panel_sdk_is_injected_before_head_end_idempotently_marked() {
        let html = inject_panel_sdk(
            "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>panel</body></html>",
        );
        assert!(html.contains("data-tl-sdk=\"v1\""));
        assert!(html.contains("window.TimeloamPanelSdk"));
        assert!(html.contains("s.runtime"));
        let head_end = html.find("</head>").unwrap();
        let sdk_at = html.find("data-tl-sdk=\"v1\"").unwrap();
        assert!(sdk_at < head_end);
        // 无 head 的片段式 HTML 前置注入。
        let fragment = inject_panel_sdk("<div>panel</div>");
        assert!(fragment.starts_with("<script data-tl-sdk=\"v1\">"));
        assert!(fragment.ends_with("<div>panel</div>"));
    }
}
