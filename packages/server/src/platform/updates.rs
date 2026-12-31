//! 升级系统 · 更新检查与兼容门控（§4.4 更新契约 / 发现更新 / 前置兼容判定）：
//!
//! - 更新源只认官方签名源或手动离线清单：更新清单必须用受信任的官方更新公钥
//!   （`HIVEPOST_UPDATE_PUBLIC_KEY`，可逗号分隔多把）验签，验签失败一律拒绝（`update.signature`）；
//! - 控制台接口（仅实例管理员 + CSRF，由保护路由守卫强制）：
//!   - `GET /api/console/updates`：当前版本、站点 schema、平台、通道、信任根与官方源配置状态、
//!     最近检查结果/错误（`data/ops/update-state.json`，0600、原子写）；
//!   - `POST /api/console/updates/check`：`{ channel?, manifest? }`，离线清单优先，否则从
//!     `HIVEPOST_UPDATE_FEED_URL` 拉取；依次做验签 → 通道/平台 → 降级/最低来源版本 →
//!     站点 schema（超前 fail-closed、schemaRange 门控）→ 已安装扩展兼容（插件 `hostVersion`、
//!     平台应用 `platformVersion`）；通过且无阻断时状态 `available`，有扩展阻断时 `blocked`；
//! - 审计 `system.update.check`（成功/拒绝均记元信息，不含清单正文与任何密钥）；
//! - 新版本首次可用时发布宿主事件 `system.upgrade.available`（复用事件总线与升级通知订阅），
//!   同一版本只公告一次；
//! - 本切片只做发现与校验：下载/暂存/应用/回滚/重启与自动安装留在后续切片。

use super::apps::manifest::platform_version_allows;
use super::auth::{PlatformAuth, PlatformSession};
use super::deployment::{self, DeploymentForm};
use super::events;
use super::logging::RequestContext;
use super::site_backup;
use super::web::PlatformWebState;
use super::workspace::{json_error, with_kernel};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::manifest::VersionReq;
use hivepost_host::site::SiteLayout;
use hivepost_host::site_upgrade::{load_site_state, SITE_STATE_SCHEMA};
use hivepost_host::update_manifest::{
    compare_versions, current_platform, verify_update_manifest, UpdateManifest,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const STATE_REL: &str = "ops/update-state.json";
const STATE_SCHEMA: u32 = 1;
const MAX_STATE_BYTES: u64 = 256 * 1024;
const MAX_FEED_BYTES: usize = 128 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_TRUST_KEYS: usize = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const UPDATE_TRUST_KEY_ENV: &str = "HIVEPOST_UPDATE_PUBLIC_KEY";
pub const UPDATE_FEED_URL_ENV: &str = "HIVEPOST_UPDATE_FEED_URL";
const AUDIT_ACTION: &str = "system.update.check";
const AUDIT_UPGRADE_START: &str = "system.upgrade.start";
const AUDIT_UPGRADE_FAIL: &str = "system.upgrade.fail";
const AUDIT_SWITCH_REQUEST: &str = "system.upgrade.switch-request";
const UPGRADE_TX_REL: &str = "ops/upgrade-transaction.json";
const UPGRADE_TX_SCHEMA: u32 = 1;
const UPGRADE_TX_MAX_BYTES: u64 = 64 * 1024;
const SWITCH_REQUEST_REL: &str = "ops/upgrade-switch-request.json";
const SWITCH_REQUEST_SCHEMA: u32 = 1;
const SWITCH_REQUEST_MAX_BYTES: u64 = 16 * 1024;
const SWITCH_REQUEST_TTL_MS: u64 = 24 * 3_600_000;
const SWITCH_REQUEST_FUTURE_SKEW_MS: u64 = 60_000;
const AUTO_SWITCH_REQUEST_ID: &str = "auto-switch-request";
const SWITCH_REQUEST_WATCHER_DEFAULT_MS: u64 = 2_000;
const SWITCH_REQUEST_WATCHER_MIN_MS: u64 = 50;
pub const SWITCH_REQUEST_POLL_ENV: &str = "HIVEPOST_SWITCH_REQUEST_POLL_MS";
const UPGRADE_MAINTENANCE_NOTICE: &str = "站点正在升级，请稍候。";
const MAX_PACKAGE_UPLOAD_BYTES: usize = 512 * 1024 * 1024;
const PACKAGE_FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_ZIP_ENTRIES: usize = 4096;
const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_ZIP_ENTRY_BYTES: u64 = 1024 * 1024 * 1024;

static UPGRADE_OP_BUSY: AtomicBool = AtomicBool::new(false);

struct UpgradeOpGuard;

impl UpgradeOpGuard {
    fn acquire() -> Result<Self, CheckFailure> {
        if UPGRADE_OP_BUSY
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            Ok(Self)
        } else {
            Err(fail_code(
                "upgrade.busy",
                StatusCode::CONFLICT,
                "另一项升级操作正在进行，请稍后重试",
            ))
        }
    }
}

impl Drop for UpgradeOpGuard {
    fn drop(&mut self) {
        UPGRADE_OP_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

pub fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/updates", get(updates_get))
        .route("/api/console/updates/badge", get(updates_badge))
        .route("/api/console/updates/check", post(updates_check))
        .route("/api/console/updates/settings", post(updates_settings_set))
        .route(
            "/api/console/updates/upgrade/prepare",
            post(upgrade_prepare),
        )
        .route("/api/console/updates/upgrade/abort", post(upgrade_abort))
        .route("/api/console/updates/upgrade/unpack", post(upgrade_unpack))
        .route("/api/console/updates/upgrade/apply", post(upgrade_apply))
        .route("/api/console/updates/upgrade/switch", post(upgrade_switch))
        .route("/api/console/updates/upgrade/stage", post(upgrade_stage))
        .route(
            "/api/console/updates/upgrade/stage/upload",
            post(upgrade_stage_upload).layer(axum::extract::DefaultBodyLimit::max(
                MAX_PACKAGE_UPLOAD_BYTES,
            )),
        )
}

const MINUTE_MS: u64 = 60_000;
const DAY_MS: u64 = 86_400_000;
const WEEK_MS: u64 = 7 * DAY_MS;
const AUDIT_SETTINGS: &str = "system.update.settings";

fn default_update_channel() -> String {
    "stable".to_string()
}

fn default_window_weekdays() -> Vec<u8> {
    vec![6, 7]
}

fn default_window_start_minute() -> u16 {
    18 * 60
}

fn default_window_duration_minutes() -> u16 {
    120
}

/// 维护窗口（UTC 周计划）：仅在窗口内允许自动安全更新执行；手动升级不受限制。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MaintenanceWindow {
    #[serde(default)]
    pub enabled: bool,
    /// ISO 星期：1 = 周一 … 7 = 周日（UTC）。
    #[serde(default = "default_window_weekdays")]
    pub weekdays: Vec<u8>,
    /// 窗口开始时间（UTC 当日分钟数，0..=1439）。
    #[serde(default = "default_window_start_minute")]
    pub start_minute: u16,
    /// 窗口持续分钟数（15..=720，可跨午夜/跨周）。
    #[serde(default = "default_window_duration_minutes")]
    pub duration_minutes: u16,
}

impl Default for MaintenanceWindow {
    fn default() -> Self {
        Self {
            enabled: false,
            weekdays: default_window_weekdays(),
            start_minute: default_window_start_minute(),
            duration_minutes: default_window_duration_minutes(),
        }
    }
}

impl MaintenanceWindow {
    pub fn validate(&self) -> Result<(), String> {
        if self.weekdays.is_empty() || self.weekdays.len() > 7 {
            return Err("维护窗口需选择 1–7 个星期（1=周一…7=周日）".to_string());
        }
        let mut seen = [false; 8];
        for day in &self.weekdays {
            if !(1..=7).contains(day) {
                return Err("维护窗口星期取值需在 1–7 之间（1=周一…7=周日）".to_string());
            }
            if seen[*day as usize] {
                return Err("维护窗口星期不得重复".to_string());
            }
            seen[*day as usize] = true;
        }
        if self.start_minute >= 1440 {
            return Err("维护窗口开始时间需在 UTC 00:00–23:59 之间".to_string());
        }
        if !(15..=720).contains(&self.duration_minutes) {
            return Err("维护窗口持续时长为 15–720 分钟".to_string());
        }
        Ok(())
    }

    fn start_offset_ms(&self, weekday: u8) -> u64 {
        u64::from(weekday - 1) * DAY_MS + u64::from(self.start_minute) * MINUTE_MS
    }

    fn duration_ms(&self) -> u64 {
        u64::from(self.duration_minutes) * MINUTE_MS
    }
}

/// 控制台设置里的更新偏好（`console/settings.json` 的 `updates` 字段）：
/// 更新通道、自动安全更新显式开关（默认关闭）、维护窗口（默认未启用）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSettings {
    #[serde(default = "default_update_channel")]
    pub channel: String,
    #[serde(default)]
    pub auto_security_enabled: bool,
    #[serde(default)]
    pub maintenance_window: MaintenanceWindow,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            channel: default_update_channel(),
            auto_security_enabled: false,
            maintenance_window: MaintenanceWindow::default(),
        }
    }
}

impl UpdateSettings {
    /// 加载旧设置或损坏值时的安全归一化：非法通道回退 `stable`；非法窗口回退默认并关闭自动安全更新。
    pub fn normalized(mut self) -> Self {
        if !hivepost_host::update_manifest::UPDATE_CHANNELS.contains(&self.channel.as_str()) {
            self.channel = default_update_channel();
        }
        if self.maintenance_window.validate().is_err() {
            self.maintenance_window = MaintenanceWindow::default();
            self.auto_security_enabled = false;
        }
        self
    }
}

/// 当前时间（周一 00:00 UTC 起算的毫秒偏移）。
fn monday_offset_ms(now_ms: u64) -> u64 {
    (now_ms + 3 * DAY_MS) % WEEK_MS
}

/// 当前是否落在维护窗口内（`window.enabled = false` 时不受限，返回 `true`）。
pub(crate) fn maintenance_window_allows(window: &MaintenanceWindow, now_ms: u64) -> bool {
    if !window.enabled {
        return true;
    }
    if window.validate().is_err() {
        return false;
    }
    let offset = monday_offset_ms(now_ms);
    let duration = window.duration_ms();
    window.weekdays.iter().any(|weekday| {
        let start = window.start_offset_ms(*weekday);
        let delta = (offset + WEEK_MS - start) % WEEK_MS;
        delta < duration
    })
}

/// 维护窗口运行态视图（UTC）：是否开放、当前窗口结束时间、下一次窗口开始时间。
pub(crate) fn maintenance_window_state(window: &MaintenanceWindow, now_ms: u64) -> Value {
    if !window.enabled {
        return json!({
            "enabled": false,
            "allowedNow": true,
            "inWindow": false,
            "timezone": "UTC",
            "nextStartAtMs": Value::Null,
            "windowEndsAtMs": Value::Null,
        });
    }
    if window.validate().is_err() {
        return json!({
            "enabled": true,
            "allowedNow": false,
            "inWindow": false,
            "timezone": "UTC",
            "nextStartAtMs": Value::Null,
            "windowEndsAtMs": Value::Null,
        });
    }
    let offset = monday_offset_ms(now_ms);
    let duration = window.duration_ms();
    let mut in_window = false;
    let mut ends_at: Option<u64> = None;
    let mut next_start_diff = u64::MAX;
    for weekday in &window.weekdays {
        let start = window.start_offset_ms(*weekday);
        let delta = (offset + WEEK_MS - start) % WEEK_MS;
        if delta < duration {
            in_window = true;
            ends_at = Some(now_ms + (duration - delta));
        }
        let diff = (start + WEEK_MS - offset) % WEEK_MS;
        let candidate = if diff == 0 { WEEK_MS } else { diff };
        if candidate < next_start_diff {
            next_start_diff = candidate;
        }
    }
    let next_start_at_ms = if next_start_diff == u64::MAX {
        Value::Null
    } else {
        json!(now_ms.saturating_add(next_start_diff))
    };
    json!({
        "enabled": true,
        "allowedNow": maintenance_window_allows(window, now_ms),
        "inWindow": in_window,
        "timezone": "UTC",
        "nextStartAtMs": next_start_at_ms,
        "windowEndsAtMs": ends_at.map(|value| json!(value)).unwrap_or(Value::Null),
    })
}

/* -------------------- 配置来源（环境变量） -------------------- */

/// 受信任的官方更新签名公钥（SPKI base64url；逗号分隔，最多 4 把）。
pub(crate) fn update_trust_keys() -> Vec<String> {
    env::var(UPDATE_TRUST_KEY_ENV)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .take(MAX_TRUST_KEYS)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn update_feed_url() -> Option<String> {
    env::var(UPDATE_FEED_URL_ENV)
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|raw| parse_http_url(raw).is_some())
}

fn key_fingerprints(keys: &[String]) -> Vec<String> {
    keys.iter()
        .map(|key| {
            hivepost_core::publisher::key_fingerprint(key.trim())
                .unwrap_or_else(|| hivepost_core::digest::content_sha256_hex(key.trim().as_bytes()))
        })
        .collect()
}

/* -------------------- 持久化状态（data/ops/update-state.json） -------------------- */

#[derive(Debug, Clone, Default)]
struct UpdateStateFile {
    last_check: Option<Value>,
    last_error: Option<Value>,
    announced_version: Option<String>,
    auto_last_attempt: Option<Value>,
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_REL)
}

fn load_state(data_dir: &Path) -> UpdateStateFile {
    let path = state_path(data_dir);
    let Ok(meta) = fs::metadata(&path) else {
        return UpdateStateFile::default();
    };
    if meta.len() > MAX_STATE_BYTES {
        return UpdateStateFile::default();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return UpdateStateFile::default();
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return UpdateStateFile::default();
    };
    if value.get("schema").and_then(Value::as_u64) != Some(u64::from(STATE_SCHEMA)) {
        return UpdateStateFile::default();
    }
    UpdateStateFile {
        last_check: value.get("lastCheck").cloned().filter(Value::is_object),
        last_error: value.get("lastError").cloned().filter(Value::is_object),
        announced_version: value
            .get("announcedVersion")
            .and_then(Value::as_str)
            .map(str::to_string),
        auto_last_attempt: value
            .get("autoLastAttempt")
            .cloned()
            .filter(Value::is_object),
    }
}

fn save_state(data_dir: &Path, state: &UpdateStateFile) -> Result<(), String> {
    let path = state_path(data_dir);
    let Some(parent) = path.parent() else {
        return Err("更新状态路径非法".to_string());
    };
    fs::create_dir_all(parent).map_err(|e| format!("创建更新状态目录失败：{e}"))?;
    let mut object = serde_json::Map::new();
    object.insert("schema".to_string(), json!(STATE_SCHEMA));
    if let Some(check) = &state.last_check {
        object.insert("lastCheck".to_string(), check.clone());
    }
    if let Some(error) = &state.last_error {
        object.insert("lastError".to_string(), error.clone());
    }
    if let Some(version) = &state.announced_version {
        object.insert("announcedVersion".to_string(), json!(version));
    }
    if let Some(attempt) = &state.auto_last_attempt {
        object.insert("autoLastAttempt".to_string(), attempt.clone());
    }
    let body = serde_json::to_vec(&Value::Object(object))
        .map_err(|e| format!("序列化更新状态失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &body).map_err(|e| format!("写入更新状态失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("替换更新状态失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/* -------------------- 站点现状（schema / 超前判定） -------------------- */

struct SiteFacts {
    schema: u32,
    supported_schema: u32,
    ahead: bool,
    state_error: bool,
}

fn site_facts(data_dir: &Path) -> SiteFacts {
    let supported_schema = SITE_STATE_SCHEMA;
    let Some(root) = site_backup::site_root_from_data_dir(data_dir) else {
        return SiteFacts {
            schema: supported_schema,
            supported_schema,
            ahead: false,
            state_error: false,
        };
    };
    let layout = SiteLayout::new(root);
    match load_site_state(&layout) {
        Ok(Some(state)) => SiteFacts {
            schema: state.schema,
            supported_schema,
            ahead: state.schema > supported_schema,
            state_error: false,
        },
        Ok(None) => SiteFacts {
            schema: supported_schema,
            supported_schema,
            ahead: false,
            state_error: false,
        },
        Err(_) => SiteFacts {
            schema: supported_schema,
            supported_schema,
            ahead: false,
            state_error: true,
        },
    }
}

/* -------------------- 视图 -------------------- */

fn require_admin(session: &PlatformSession) -> Result<(), Response> {
    if session.instance_admin {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可管理站点更新",
        ))
    }
}

fn build_view(
    data_dir: &Path,
    channel: &str,
    keys: &[String],
    feed_configured: bool,
    state: &UpdateStateFile,
) -> Value {
    let facts = site_facts(data_dir);
    let fingerprints = key_fingerprints(keys);
    let settings = super::console::saved_update_settings(data_dir);
    let now_ms = site_backup::now_unix_ms();
    let window_state = maintenance_window_state(&settings.maintenance_window, now_ms);
    let notifications: Vec<Value> = super::notify::recent_notifications(data_dir, 50)
        .into_iter()
        .filter(|record| {
            record
                .get("kind")
                .and_then(Value::as_str)
                .map(super::notify::is_update_event_kind)
                .unwrap_or(false)
        })
        .take(10)
        .collect();
    json!({
        "currentVersion": env!("CARGO_PKG_VERSION"),
        "siteSchema": facts.schema,
        "supportedSiteSchema": facts.supported_schema,
        "siteStateError": facts.state_error,
        "platform": current_platform(),
        "channel": channel,
        "channels": hivepost_host::update_manifest::UPDATE_CHANNELS,
        "settings": {
            "channel": settings.channel,
            "autoSecurityEnabled": settings.auto_security_enabled,
            "maintenanceWindow": settings.maintenance_window,
        },
        "window": window_state,
        "trustRoot": {
            "configured": !keys.is_empty(),
            "keyCount": keys.len(),
            "fingerprints": fingerprints,
            "env": UPDATE_TRUST_KEY_ENV,
        },
        "feed": {
            "configured": feed_configured,
            "env": UPDATE_FEED_URL_ENV,
        },
        "installSupported": false,
        "autoUpdate": {
            "supported": true,
            "enabled": settings.auto_security_enabled,
            "channel": "security",
            "onlySecurity": true,
            "windowEnabled": settings.maintenance_window.enabled,
            "windowAllowsNow": window_state["allowedNow"].clone(),
            "lastAttempt": state.auto_last_attempt.clone(),
        },
        "rollback": super::rollback_points::summary(data_dir),
        "deployment": deployment::deployment_view(data_dir),
        "upgrade": upgrade_view(data_dir),
        "extensionUpdates": super::extension_updates::summary(data_dir),
        "notifications": notifications,
        "notices": super::notices::summary(data_dir, 10),
        "lastCheck": state.last_check,
        "lastError": state.last_error,
    })
}

fn full_view(
    state: &PlatformWebState,
    channel: &str,
    keys: &[String],
    stored: &UpdateStateFile,
) -> Value {
    build_view(
        &state.data_dir,
        channel,
        keys,
        update_feed_url().is_some(),
        stored,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateSettingsRequest {
    channel: String,
    auto_security_enabled: bool,
    maintenance_window: MaintenanceWindow,
}

async fn updates_settings_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<UpdateSettingsRequest>,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    if !hivepost_host::update_manifest::UPDATE_CHANNELS.contains(&request.channel.as_str()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "update.channel",
            "更新通道只支持 stable / security",
        );
    }
    if let Err(message) = request.maintenance_window.validate() {
        return json_error(StatusCode::BAD_REQUEST, "update.window", message);
    }
    let next = UpdateSettings {
        channel: request.channel,
        auto_security_enabled: request.auto_security_enabled,
        maintenance_window: request.maintenance_window,
    };
    if let Err(message) = super::console::save_update_settings(&state.data_dir, &next) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message);
    }
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            AUDIT_SETTINGS,
            "success",
            Some(request_ctx.request_id.as_str()),
            Some("site"),
            Some("update"),
            json!({
                "channel": next.channel,
                "autoSecurityEnabled": next.auto_security_enabled,
                "windowEnabled": next.maintenance_window.enabled,
                "windowWeekdays": next.maintenance_window.weekdays,
                "windowStartMinute": next.maintenance_window.start_minute,
                "windowDurationMinutes": next.maintenance_window.duration_minutes,
            }),
        )
        .await;
    let keys = update_trust_keys();
    let stored = load_state(&state.data_dir);
    Json(full_view(&state, &next.channel, &keys, &stored)).into_response()
}

/// 轻量更新徽标（仅实例管理员：控制台侧栏红点与待切换提示；不含令牌/公钥/路径等敏感信息）。
pub(crate) fn badge_view(data_dir: &Path) -> Value {
    let stored = load_state(data_dir);
    let last = stored.last_check.as_ref();
    let status = last
        .and_then(|check| check.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let available = status == "available";
    let blocked = status == "blocked";
    let available_version = if available {
        last.and_then(|check| check.pointer("/manifest/version"))
            .and_then(Value::as_str)
            .map(str::to_string)
    } else {
        None
    };
    let blocked_count = if blocked {
        last.and_then(|check| check.get("blockers"))
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0)
    } else {
        0
    };
    let (in_progress, stage, to_version, trigger, tx_ref) = match read_upgrade_tx(data_dir) {
        Ok(Some(tx)) => (
            true,
            Some(tx.stage.clone()),
            Some(tx.to_version.clone()),
            tx.trigger.clone(),
            Some(tx),
        ),
        Ok(None) => (false, None, None, None, None),
        Err(_) => (true, None, None, None, None),
    };
    let pending_switch = stage.as_deref() == Some("applied");
    let pending_restart = stage.as_deref() == Some("switched");
    let switch_requested = upgrade_switch_request_view(data_dir, tx_ref.as_ref())
        .get("pending")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let unread_notices = super::notices::summary(data_dir, 1)
        .get("unread")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut count = 0u64;
    for flag in [available, blocked, pending_switch, pending_restart] {
        if flag {
            count += 1;
        }
    }
    let tone = if pending_switch || pending_restart || available {
        "danger"
    } else if blocked {
        "warn"
    } else {
        "muted"
    };
    json!({
        "available": available,
        "availableVersion": available_version,
        "blocked": blocked,
        "blockedCount": blocked_count,
        "pendingSwitch": pending_switch,
        "pendingRestart": pending_restart,
        "switchRequested": switch_requested,
        "upgradeInProgress": in_progress,
        "transactionStage": stage,
        "transactionToVersion": to_version,
        "transactionTrigger": trigger,
        "unreadNotices": unread_notices,
        "count": count,
        "tone": tone,
    })
}

async fn updates_badge(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    Json(badge_view(&state.data_dir)).into_response()
}

async fn updates_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let keys = update_trust_keys();
    let channel = super::console::saved_update_channel(&state.data_dir);
    let stored = load_state(&state.data_dir);
    Json(full_view(&state, &channel, &keys, &stored)).into_response()
}

/* -------------------- 更新检查 -------------------- */

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckRequest {
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    manifest: Option<Value>,
}

struct CheckFailure {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl CheckFailure {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

async fn audit_check(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    outcome: &str,
    detail: Value,
) {
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            AUDIT_ACTION,
            outcome,
            Some(request_ctx.request_id.as_str()),
            Some("site"),
            Some("update"),
            detail,
        )
        .await;
}

async fn updates_check(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let request: CheckRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        CheckRequest {
            channel: None,
            manifest: None,
        }
    } else {
        match serde_json::from_slice::<CheckRequest>(&body) {
            Ok(value) => value,
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "update.request",
                    "请求体不是合法 JSON、缺少必填字段或含未知字段",
                )
            }
        }
    };
    let now_ms = site_backup::now_unix_ms();
    let requested_channel = request
        .channel
        .as_deref()
        .map(str::trim)
        .map(str::to_string);
    if let Some(channel) = &requested_channel {
        if !hivepost_host::update_manifest::UPDATE_CHANNELS.contains(&channel.as_str()) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "update.channel",
                "更新通道只支持 stable / security",
            );
        }
        if let Err(error) = super::console::save_update_channel(&state.data_dir, channel) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", error);
        }
    }
    let channel =
        requested_channel.unwrap_or_else(|| super::console::saved_update_channel(&state.data_dir));
    let source = if request.manifest.is_some() {
        "offline"
    } else {
        "feed"
    };
    let keys = update_trust_keys();

    let result = run_check(&state, &channel, source, request.manifest, &keys, now_ms).await;

    match result {
        Ok(executed) => {
            let mut stored = load_state(&state.data_dir);
            stored.last_check = Some(executed.check.clone());
            stored.last_error = None;
            let mut announce = false;
            if executed.status == "available"
                && stored.announced_version.as_deref() != Some(executed.version.as_str())
            {
                stored.announced_version = Some(executed.version.clone());
                announce = true;
            }
            if let Err(error) = save_state(&state.data_dir, &stored) {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", error);
            }
            if announce {
                let _ = events::publish_event(
                    &state.data_dir,
                    "system.upgrade.available",
                    json!({
                        "version": executed.version,
                        "fromVersion": env!("CARGO_PKG_VERSION"),
                        "channel": channel,
                        "sha256": executed.package_sha256,
                    }),
                    now_ms,
                );
            }
            audit_check(
                &state,
                &session,
                &request_ctx,
                "success",
                json!({
                    "channel": channel,
                    "source": source,
                    "status": executed.status,
                    "version": executed.version,
                    "fromVersion": env!("CARGO_PKG_VERSION"),
                    "sha256": executed.package_sha256,
                    "keyFingerprint": executed.key_fingerprint,
                    "blockerCount": executed.blocker_count,
                }),
            )
            .await;
            Json(full_view(&state, &channel, &keys, &stored)).into_response()
        }
        Err(failure) => {
            let mut stored = load_state(&state.data_dir);
            stored.last_error = Some(json!({
                "atMs": now_ms,
                "code": failure.code,
                "message": failure.message,
                "channel": channel,
                "source": source,
            }));
            let _ = save_state(&state.data_dir, &stored);
            audit_check(
                &state,
                &session,
                &request_ctx,
                "failure",
                json!({
                    "channel": channel,
                    "source": source,
                    "code": failure.code,
                    "fromVersion": env!("CARGO_PKG_VERSION"),
                }),
            )
            .await;
            json_error(failure.status, failure.code, failure.message)
        }
    }
}

struct ExecutedCheck {
    check: Value,
    status: &'static str,
    version: String,
    package_sha256: String,
    key_fingerprint: String,
    blocker_count: usize,
    manifest: UpdateManifest,
    blockers: Vec<Value>,
}

fn fail_code(code: &'static str, status: StatusCode, message: impl Into<String>) -> CheckFailure {
    CheckFailure::new(status, code, message)
}

/// 取清单：离线清单优先，否则从官方源拉取并解析为 JSON。
async fn resolve_manifest_value(inline_manifest: Option<Value>) -> Result<Value, CheckFailure> {
    match inline_manifest {
        Some(value) if value.is_object() => Ok(value),
        Some(_) => Err(fail_code(
            "update.manifest",
            StatusCode::BAD_REQUEST,
            "离线更新清单必须是 JSON 对象",
        )),
        None => {
            let Some(url) = update_feed_url() else {
                return Err(fail_code(
                    "update.source",
                    StatusCode::CONFLICT,
                    format!("未配置更新源（{UPDATE_FEED_URL_ENV}），且未导入离线更新清单"),
                ));
            };
            let bytes = fetch_feed(&url)
                .map_err(|message| fail_code("update.fetch", StatusCode::BAD_GATEWAY, message))?;
            serde_json::from_slice::<Value>(&bytes).map_err(|_| {
                fail_code(
                    "update.manifest",
                    StatusCode::BAD_REQUEST,
                    "更新源返回的清单不是合法 JSON",
                )
            })
        }
    }
}

async fn run_check(
    state: &PlatformWebState,
    channel: &str,
    source: &'static str,
    inline_manifest: Option<Value>,
    keys: &[String],
    now_ms: u64,
) -> Result<ExecutedCheck, CheckFailure> {
    let raw_value = resolve_manifest_value(inline_manifest).await?;
    evaluate_update(state, channel, source, raw_value, keys, now_ms).await
}

/// 校验已取到的更新清单：验签 → 通道/平台 → 降级/最低来源版本 → 站点 schema → 扩展兼容。
async fn evaluate_update(
    state: &PlatformWebState,
    channel: &str,
    source: &'static str,
    raw_value: Value,
    keys: &[String],
    now_ms: u64,
) -> Result<ExecutedCheck, CheckFailure> {
    // 1) 信任根与验签。
    if keys.is_empty() {
        return Err(fail_code(
            "update.trust-root",
            StatusCode::SERVICE_UNAVAILABLE,
            format!("未配置更新验签公钥（{UPDATE_TRUST_KEY_ENV}），无法校验更新清单"),
        ));
    }
    let verified = verify_update_manifest(&raw_value, keys).map_err(|error| {
        let status = if error.code == "update.trust-root" {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_REQUEST
        };
        CheckFailure::new(status, error.code, error.message)
    })?;
    let manifest: UpdateManifest = verified.manifest;
    let current = env!("CARGO_PKG_VERSION");
    let current_triple =
        hivepost_host::update_manifest::parse_version_triple(current).ok_or_else(|| {
            fail_code(
                "update.manifest",
                StatusCode::INTERNAL_SERVER_ERROR,
                "当前程序版本号无法解析",
            )
        })?;
    // 2) 通道与平台门控。
    if manifest.channel != channel {
        return Err(fail_code(
            "update.channel",
            StatusCode::CONFLICT,
            format!(
                "更新清单渠道（{}）与当前选择渠道（{channel}）不一致",
                manifest.channel
            ),
        ));
    }
    let platform = current_platform();
    if !manifest.platforms.iter().any(|item| item == platform) {
        return Err(fail_code(
            "update.platform",
            StatusCode::CONFLICT,
            format!("该更新包不支持当前平台（{platform}）"),
        ));
    }

    // 3) 版本门控：降级拒绝、最低来源版本。
    let ordering = compare_versions(&manifest.version, current).unwrap_or(Ordering::Equal);
    if ordering == Ordering::Less {
        return Err(fail_code(
            "update.downgrade",
            StatusCode::CONFLICT,
            format!(
                "拒绝降级：更新版本 {} 低于当前版本 {current}",
                manifest.version
            ),
        ));
    }
    if let Some(min_from) = &manifest.min_from_version {
        let min_triple = hivepost_host::update_manifest::parse_version_triple(min_from)
            .ok_or_else(|| {
                fail_code(
                    "update.manifest",
                    StatusCode::BAD_REQUEST,
                    "更新清单 minFromVersion 非法",
                )
            })?;
        if current_triple < min_triple {
            return Err(fail_code(
                "update.source-too-old",
                StatusCode::CONFLICT,
                format!("当前版本 {current} 低于该更新要求的最低来源版本 {min_from}，请先完成中间版本升级"),
            ));
        }
    }

    // 4) 站点 schema 门控：站点状态超前 fail-closed，来源 schema 必须落在清单区间内。
    let facts = site_facts(&state.data_dir);
    if facts.state_error {
        return Err(fail_code(
            "update.state",
            StatusCode::CONFLICT,
            "站点状态文件损坏，无法判定数据兼容性",
        ));
    }
    if facts.ahead {
        return Err(fail_code(
            "update.state-ahead",
            StatusCode::CONFLICT,
            format!(
                "站点数据 schema v{} 高于当前程序支持的 v{}，拒绝继续升级检查",
                facts.schema, facts.supported_schema
            ),
        ));
    }
    if facts.schema < manifest.schema_range.min || facts.schema > manifest.schema_range.max {
        return Err(fail_code(
            "update.schema-range",
            StatusCode::CONFLICT,
            format!(
                "站点数据 schema v{} 不在该更新支持的来源区间 v{}–v{} 内",
                facts.schema, manifest.schema_range.min, manifest.schema_range.max
            ),
        ));
    }

    // 5) 已安装扩展兼容门控（仅对更高版本执行）。
    let up_to_date = ordering == Ordering::Equal;
    let blockers = if up_to_date {
        Vec::new()
    } else {
        scan_extensions(state, &manifest.version).await?
    };
    let compatible = blockers.is_empty();
    let status = if up_to_date {
        "up-to-date"
    } else if compatible {
        "available"
    } else {
        "blocked"
    };

    let checks = build_checks(
        channel,
        platform,
        &manifest,
        current,
        facts.schema,
        up_to_date,
        &blockers,
    );

    let check = json!({
        "checkedAtMs": now_ms,
        "source": source,
        "channel": channel,
        "currentVersion": current,
        "siteSchema": facts.schema,
        "status": status,
        "compatible": compatible,
        "keyFingerprint": verified.key_fingerprint,
        "manifest": &manifest,
        "checks": checks,
        "blockers": &blockers,
    });
    let version = manifest.version.clone();
    let package_sha256 = manifest.package.sha256.clone();
    let blocker_count = blockers.len();
    Ok(ExecutedCheck {
        check,
        status,
        version,
        package_sha256,
        key_fingerprint: verified.key_fingerprint,
        blocker_count,
        manifest,
        blockers,
    })
}

fn build_checks(
    channel: &str,
    platform: &str,
    manifest: &UpdateManifest,
    current: &str,
    site_schema: u32,
    up_to_date: bool,
    blockers: &[Value],
) -> Vec<Value> {
    let version_detail = if up_to_date {
        format!("当前版本 {current} 已是最新")
    } else {
        format!("目标版本 {}（当前 {current}）", manifest.version)
    };
    vec![
        json!({
            "id": "channel",
            "label": "更新通道",
            "ok": true,
            "detail": format!("通道 {channel} 与当前选择一致"),
        }),
        json!({
            "id": "platform",
            "label": "目标平台",
            "ok": true,
            "detail": format!("支持当前平台 {platform}"),
        }),
        json!({
            "id": "version",
            "label": "版本",
            "ok": true,
            "detail": version_detail,
        }),
        json!({
            "id": "sourceVersion",
            "label": "最低来源版本",
            "ok": true,
            "detail": match &manifest.min_from_version {
                Some(min) => format!("当前 {current} 不低于 {min}"),
                None => "清单未限制最低来源版本".to_string(),
            },
        }),
        json!({
            "id": "siteSchema",
            "label": "站点数据 schema",
            "ok": true,
            "detail": format!(
                "站点 schema v{site_schema} 在支持区间 v{}–v{} 内",
                manifest.schema_range.min, manifest.schema_range.max
            ),
        }),
        json!({
            "id": "extensions",
            "label": "扩展兼容性",
            "ok": blockers.is_empty(),
            "detail": if up_to_date {
                "当前版本已是最新，未执行扩展兼容性校验".to_string()
            } else if blockers.is_empty() {
                "已安装插件与应用均兼容目标版本".to_string()
            } else {
                format!("有 {} 个已安装扩展与目标版本不兼容，升级将被阻断", blockers.len())
            },
        }),
    ]
}

/* -------------------- 升级准备（4C · 升级前自动创建回滚点） -------------------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpgradeTransaction {
    schema: u32,
    token: String,
    stage: String,
    from_version: String,
    to_version: String,
    channel: String,
    sha256: String,
    key_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trigger: Option<String>,
    rollback_point_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_url: Option<String>,
    #[serde(default)]
    package_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staged: Option<StagedPackage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unpacked: Option<UnpackedPackage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applied_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release: Option<ReleaseInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    switched_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restart: Option<RestartInfo>,
    maintenance_prev_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maintenance_prev_message: Option<String>,
    started_at_ms: u64,
    updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StagedPackage {
    source: String,
    file: String,
    bytes: u64,
    sha256: String,
    entries: u64,
    uncompressed_bytes: u64,
    staged_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UnpackedPackage {
    dir: String,
    entries: u64,
    bytes: u64,
    unpacked_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReleaseInfo {
    dir: String,
    files: u64,
    bytes: u64,
    installed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestartInfo {
    mode: String,
    scheduled_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    launched_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    helper_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    plan_file: Option<String>,
}

/// 自动安全更新应用成功后由 ops 进程写入的切换重启请求（`data/ops/upgrade-switch-request.json`）：
/// 服务端 watcher 校验当前事务（applied、trigger=auto、security、令牌/目标版本一致、站点形态、未过期）
/// 后消费并复用 `POST /api/console/updates/upgrade/switch` 的切换重启实现，由新进程启动收尾。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SwitchRequest {
    schema: u32,
    token: String,
    to_version: String,
    requested_at_ms: u64,
    source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwitchRequestReject {
    Invalid,
    Expired,
    Deployment,
    Stale,
    Mismatch,
}

impl SwitchRequestReject {
    fn reason(self) -> &'static str {
        match self {
            SwitchRequestReject::Invalid => "switch-request-invalid",
            SwitchRequestReject::Expired => "switch-request-expired",
            SwitchRequestReject::Deployment => "switch-request-deployment",
            SwitchRequestReject::Stale => "switch-request-stale",
            SwitchRequestReject::Mismatch => "switch-request-mismatch",
        }
    }

    fn code(self) -> &'static str {
        match self {
            SwitchRequestReject::Invalid => "upgrade.switch-request-invalid",
            SwitchRequestReject::Expired => "upgrade.switch-request-expired",
            SwitchRequestReject::Deployment => "upgrade.switch-request-deployment",
            SwitchRequestReject::Stale => "upgrade.switch-request-stale",
            SwitchRequestReject::Mismatch => "upgrade.switch-request-mismatch",
        }
    }
}

enum SwitchRequestOutcome {
    None,
    Dropped,
    Consumed,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EmptyRequest {}

struct PrepareFailure {
    failure: CheckFailure,
    blockers: Option<Vec<Value>>,
}

impl PrepareFailure {
    fn plain(failure: CheckFailure) -> Self {
        Self {
            failure,
            blockers: None,
        }
    }
}

fn upgrade_tx_path(data_dir: &Path) -> PathBuf {
    data_dir.join(UPGRADE_TX_REL)
}

fn read_upgrade_tx(data_dir: &Path) -> Result<Option<UpgradeTransaction>, String> {
    let path = upgrade_tx_path(data_dir);
    let meta = match fs::metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("读取升级事务文件失败".to_string()),
    };
    if meta.len() > UPGRADE_TX_MAX_BYTES {
        return Err("升级事务文件超过大小上限".to_string());
    }
    let raw = fs::read_to_string(&path).map_err(|_| "读取升级事务文件失败".to_string())?;
    let tx: UpgradeTransaction =
        serde_json::from_str(&raw).map_err(|_| "升级事务文件损坏".to_string())?;
    if tx.schema != UPGRADE_TX_SCHEMA {
        return Err("升级事务文件版本不受支持".to_string());
    }
    Ok(Some(tx))
}

fn write_private_upgrade_tx(data_dir: &Path, tx: &UpgradeTransaction) -> Result<(), String> {
    let path = upgrade_tx_path(data_dir);
    let Some(parent) = path.parent() else {
        return Err("升级事务路径非法".to_string());
    };
    fs::create_dir_all(parent).map_err(|e| format!("创建升级事务目录失败：{e}"))?;
    let body = serde_json::to_vec_pretty(tx).map_err(|e| format!("序列化升级事务失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &body).map_err(|e| format!("写入升级事务失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("替换升级事务失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 原子占位创建升级事务文件（同时充当升级锁：同一时间只允许一项升级准备）。
fn create_upgrade_tx_exclusive(data_dir: &Path, tx: &UpgradeTransaction) -> Result<(), bool> {
    let path = upgrade_tx_path(data_dir);
    let Some(parent) = path.parent() else {
        return Err(false);
    };
    if fs::create_dir_all(parent).is_err() {
        return Err(false);
    }
    let Ok(body) = serde_json::to_vec_pretty(tx) else {
        return Err(false);
    };
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            if file.write_all(&body).is_err() {
                let _ = fs::remove_file(&path);
                Err(false)
            } else {
                Ok(())
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(true),
        Err(_) => Err(false),
    }
}

fn remove_upgrade_tx(data_dir: &Path) {
    let _ = fs::remove_file(upgrade_tx_path(data_dir));
}

fn switch_request_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SWITCH_REQUEST_REL)
}

fn read_switch_request(data_dir: &Path) -> Result<Option<SwitchRequest>, String> {
    let path = switch_request_path(data_dir);
    let meta = match fs::metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("读取切换请求文件失败".to_string()),
    };
    if meta.len() > SWITCH_REQUEST_MAX_BYTES {
        return Err("切换请求文件超过大小上限".to_string());
    }
    let raw = fs::read_to_string(&path).map_err(|_| "读取切换请求文件失败".to_string())?;
    let request: SwitchRequest =
        serde_json::from_str(&raw).map_err(|_| "切换请求文件损坏".to_string())?;
    if request.schema != SWITCH_REQUEST_SCHEMA {
        return Err("切换请求文件版本不受支持".to_string());
    }
    if request.source.trim().is_empty() || request.source.len() > 32 {
        return Err("切换请求来源非法".to_string());
    }
    Ok(Some(request))
}

/// 原子写入切换重启请求（0600）：仅由 `update.auto` 在应用成功并处于 `applied` 后调用。
fn write_switch_request(
    data_dir: &Path,
    tx: &UpgradeTransaction,
    source: &str,
    requested_at_ms: u64,
) -> Result<(), String> {
    let request = SwitchRequest {
        schema: SWITCH_REQUEST_SCHEMA,
        token: tx.token.clone(),
        to_version: tx.to_version.clone(),
        requested_at_ms,
        source: source.to_string(),
    };
    let path = switch_request_path(data_dir);
    let Some(parent) = path.parent() else {
        return Err("切换请求路径非法".to_string());
    };
    fs::create_dir_all(parent).map_err(|e| format!("创建切换请求目录失败：{e}"))?;
    let body =
        serde_json::to_vec_pretty(&request).map_err(|e| format!("序列化切换请求失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &body).map_err(|e| format!("写入切换请求失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("替换切换请求失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 删除待处理的切换重启请求；返回是否确实删除了旧文件（清理路径与回滚点恢复共用）。
pub(crate) fn remove_switch_request(data_dir: &Path) -> bool {
    fs::remove_file(switch_request_path(data_dir)).is_ok()
}

/// 回滚点恢复成功后清理升级事务与待切换请求；返回 (事务是否移除, 请求是否移除)。
pub(crate) fn clear_upgrade_state_after_restore(data_dir: &Path) -> (bool, bool) {
    let tx_existed = upgrade_tx_path(data_dir).is_file();
    remove_upgrade_tx(data_dir);
    let tx_removed = tx_existed && !upgrade_tx_path(data_dir).exists();
    let request_removed = remove_switch_request(data_dir);
    (tx_removed, request_removed)
}

fn validate_switch_request(
    request: &SwitchRequest,
    tx: Option<&UpgradeTransaction>,
    now_ms: u64,
    form: DeploymentForm,
) -> Result<(), SwitchRequestReject> {
    if request.schema != SWITCH_REQUEST_SCHEMA || request.source != "auto" {
        return Err(SwitchRequestReject::Invalid);
    }
    if request.requested_at_ms == 0
        || request.requested_at_ms > now_ms.saturating_add(SWITCH_REQUEST_FUTURE_SKEW_MS)
        || now_ms.saturating_sub(request.requested_at_ms) > SWITCH_REQUEST_TTL_MS
    {
        return Err(SwitchRequestReject::Expired);
    }
    if form != DeploymentForm::Site {
        return Err(SwitchRequestReject::Deployment);
    }
    let Some(tx) = tx else {
        return Err(SwitchRequestReject::Stale);
    };
    if tx.stage != "applied" {
        return Err(SwitchRequestReject::Stale);
    }
    if tx.trigger.as_deref() != Some("auto")
        || tx.channel != "security"
        || tx.token != request.token
        || tx.to_version != request.to_version
    {
        return Err(SwitchRequestReject::Mismatch);
    }
    Ok(())
}

/// 更新视图里的待处理切换请求摘要（不回显令牌）：只有与当前 applied 自动事务匹配且未过期才算 `pending`。
fn upgrade_switch_request_view(data_dir: &Path, tx: Option<&UpgradeTransaction>) -> Value {
    match read_switch_request(data_dir) {
        Ok(None) => Value::Null,
        Ok(Some(request)) => {
            let now_ms = site_backup::now_unix_ms();
            let form = deployment::detect_deployment_form();
            let valid = validate_switch_request(&request, tx, now_ms, form).is_ok();
            json!({
                "toVersion": request.to_version,
                "requestedAtMs": request.requested_at_ms,
                "source": request.source,
                "pending": valid,
            })
        }
        Err(_) => json!({ "pending": false, "invalid": true }),
    }
}

fn upgrade_transaction_view(tx: &UpgradeTransaction) -> Value {
    json!({
        "stage": tx.stage,
        "fromVersion": tx.from_version,
        "toVersion": tx.to_version,
        "channel": tx.channel,
        "trigger": tx.trigger,
        "sha256": tx.sha256,
        "keyFingerprint": tx.key_fingerprint,
        "rollbackPointId": tx.rollback_point_id,
        "packageSizeBytes": tx.package_size_bytes,
        "staged": tx.staged,
        "unpacked": tx.unpacked,
        "appliedAtMs": tx.applied_at_ms,
        "release": tx.release,
        "switchedAtMs": tx.switched_at_ms,
        "restart": tx.restart,
        "startedAtMs": tx.started_at_ms,
        "updatedAtMs": tx.updated_at_ms,
    })
}

/// 切换响应专用视图：新进程可能在旧进程写响应前就完成 `finalize_restart_on_boot` 并清除事务，
/// 因此这里直接以刚写入的 `switched` 事务为准返回，避免自重启竞态把 `transaction` 读成 null。
fn full_view_after_switch(
    state: &PlatformWebState,
    channel: &str,
    keys: &[String],
    stored: &UpdateStateFile,
    tx: &UpgradeTransaction,
) -> Value {
    let mut view = full_view(state, channel, keys, stored);
    if let Some(object) = view.as_object_mut() {
        object.insert(
            "upgrade".to_string(),
            json!({
                "inProgress": true,
                "transaction": upgrade_transaction_view(tx),
                "lastRestart": deployment::read_restart_result(&state.data_dir),
                "switchRequest": Value::Null,
            }),
        );
    }
    view
}

fn upgrade_view(data_dir: &Path) -> Value {
    let last_restart = deployment::read_restart_result(data_dir);
    match read_upgrade_tx(data_dir) {
        Ok(None) => json!({
            "inProgress": false,
            "transaction": null,
            "lastRestart": last_restart,
            "switchRequest": upgrade_switch_request_view(data_dir, None),
        }),
        Ok(Some(tx)) => json!({
            "inProgress": true,
            "transaction": upgrade_transaction_view(&tx),
            "lastRestart": last_restart,
            "switchRequest": upgrade_switch_request_view(data_dir, Some(&tx)),
        }),
        Err(message) => json!({
            "inProgress": true,
            "transaction": null,
            "error": message,
            "lastRestart": last_restart,
            "switchRequest": upgrade_switch_request_view(data_dir, None),
        }),
    }
}

async fn record_upgrade_audit(
    state: &PlatformWebState,
    session: Option<&PlatformSession>,
    request_ctx: Option<&RequestContext>,
    action: &str,
    outcome: &str,
    mut detail: Value,
) {
    let is_system = session
        .map(|value| value.account_id.is_empty())
        .unwrap_or(true);
    if is_system {
        if let Some(object) = detail.as_object_mut() {
            object.insert("auto".to_string(), json!(true));
        }
    }
    state
        .auth
        .record_instance_audit(
            if is_system {
                None
            } else {
                session.map(|value| value.account_id.as_str())
            },
            if is_system { "system" } else { "account" },
            action,
            outcome,
            request_ctx.map(|value| value.request_id.as_str()),
            Some("site"),
            Some("upgrade"),
            detail,
        )
        .await;
}

async fn audit_upgrade(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    outcome: &str,
    detail: Value,
) {
    record_upgrade_audit(
        state,
        Some(session),
        Some(request_ctx),
        action,
        outcome,
        detail,
    )
    .await;
}

async fn audit_upgrade_system(
    state: &PlatformWebState,
    action: &str,
    outcome: &str,
    detail: Value,
) {
    record_upgrade_audit(state, None, None, action, outcome, detail).await;
}

fn parse_prepare_request(body: &Bytes) -> Result<CheckRequest, Response> {
    if body.iter().all(|value| value.is_ascii_whitespace()) {
        return Ok(CheckRequest {
            channel: None,
            manifest: None,
        });
    }
    serde_json::from_slice::<CheckRequest>(body).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "update.request",
            "请求体不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

fn resolve_request_channel(
    state: &PlatformWebState,
    requested: Option<&str>,
) -> Result<String, Response> {
    let Some(channel) = requested.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(super::console::saved_update_channel(&state.data_dir));
    };
    if !hivepost_host::update_manifest::UPDATE_CHANNELS.contains(&channel) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "update.channel",
            "更新通道只支持 stable / security",
        ));
    }
    super::console::save_update_channel(&state.data_dir, channel)
        .map_err(|error| json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", error))?;
    Ok(channel.to_string())
}

async fn upgrade_prepare(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let _guard = match UpgradeOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return json_error(failure.status, failure.code, failure.message),
    };
    let request = match parse_prepare_request(&body) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let channel = match resolve_request_channel(&state, request.channel.as_deref()) {
        Ok(channel) => channel,
        Err(response) => return response,
    };
    let now_ms = site_backup::now_unix_ms();
    let source = if request.manifest.is_some() {
        "offline"
    } else {
        "feed"
    };
    let keys = update_trust_keys();
    match prepare_upgrade_inner(&state, &channel, source, request.manifest, &keys, now_ms).await {
        Ok((evaluated, tx)) => {
            let mut stored = load_state(&state.data_dir);
            stored.last_check = Some(evaluated.check);
            stored.last_error = None;
            let _ = save_state(&state.data_dir, &stored);
            super::rollback_points::audit_rollback(
                &state,
                &session,
                &request_ctx,
                "success",
                json!({
                    "op": "create",
                    "trigger": "upgrade",
                    "pointId": tx.rollback_point_id,
                    "toVersion": tx.to_version,
                    "sha256": tx.sha256,
                }),
            )
            .await;
            audit_upgrade(
                &state,
                &session,
                &request_ctx,
                AUDIT_UPGRADE_START,
                "success",
                json!({
                    "stage": tx.stage,
                    "fromVersion": tx.from_version,
                    "toVersion": tx.to_version,
                    "channel": tx.channel,
                    "sha256": tx.sha256,
                    "keyFingerprint": tx.key_fingerprint,
                    "rollbackPointId": tx.rollback_point_id,
                    "maintenanceEnabled": true,
                }),
            )
            .await;
            Json(full_view(&state, &channel, &keys, &stored)).into_response()
        }
        Err(prepare_failure) => {
            let failure = prepare_failure.failure;
            audit_upgrade(
                &state,
                &session,
                &request_ctx,
                AUDIT_UPGRADE_START,
                "failure",
                json!({
                    "stage": "preflight",
                    "code": failure.code,
                    "channel": channel,
                    "source": source,
                    "fromVersion": env!("CARGO_PKG_VERSION"),
                    "blockerCount": prepare_failure
                        .blockers
                        .as_ref()
                        .map(Vec::len)
                        .unwrap_or(0),
                }),
            )
            .await;
            if let Some(blockers) = prepare_failure.blockers {
                (
                    failure.status,
                    Json(json!({
                        "error": failure.message,
                        "code": failure.code,
                        "blockers": blockers,
                    })),
                )
                    .into_response()
            } else {
                json_error(failure.status, failure.code, failure.message)
            }
        }
    }
}

async fn prepare_upgrade_inner(
    state: &PlatformWebState,
    channel: &str,
    source: &'static str,
    inline_manifest: Option<Value>,
    keys: &[String],
    now_ms: u64,
) -> Result<(ExecutedCheck, UpgradeTransaction), PrepareFailure> {
    // 升级锁：已有升级事务（准备中/已暂存/已应用待重启）时拒绝并发准备；
    // 上一轮已 applied（应用并健康检查通过）的事务在此收尾清理，允许开始新的升级准备。
    if upgrade_tx_path(&state.data_dir).exists() {
        match read_upgrade_tx(&state.data_dir) {
            Ok(Some(existing))
                if existing.stage == "applied"
                    || switched_to_current(&state.data_dir, &existing) =>
            {
                remove_upgrade_tx(&state.data_dir);
                remove_switch_request(&state.data_dir);
            }
            _ => {
                return Err(PrepareFailure::plain(fail_code(
                    "upgrade.in-progress",
                    StatusCode::CONFLICT,
                    "已有进行中的升级准备；请先取消或完成当前升级事务",
                )));
            }
        }
    }
    // 重新取清单并完成 4A 全量门控（验签、通道/平台、降级/来源版本、站点 schema、扩展兼容）。
    let raw_value = resolve_manifest_value(inline_manifest)
        .await
        .map_err(PrepareFailure::plain)?;
    let evaluated = evaluate_update(state, channel, source, raw_value, keys, now_ms)
        .await
        .map_err(PrepareFailure::plain)?;
    let tx = prepare_upgrade_from_evaluated(state, channel, &evaluated, now_ms, None).await?;
    Ok((evaluated, tx))
}

/// 已通过全量门控的升级准备：占位升级事务 → 自动开启维护模式 → 创建升级回滚点 → 事务推进
/// `rollback-point-ready`。供控制台准备接口与自动安全更新任务共用（`trigger` 标记 `auto`）。
async fn prepare_upgrade_from_evaluated(
    state: &PlatformWebState,
    channel: &str,
    evaluated: &ExecutedCheck,
    now_ms: u64,
    trigger: Option<&str>,
) -> Result<UpgradeTransaction, PrepareFailure> {
    match evaluated.status {
        "available" => {}
        "up-to-date" => {
            return Err(PrepareFailure::plain(fail_code(
                "upgrade.not-available",
                StatusCode::CONFLICT,
                "当前已是最新版本，无需升级",
            )))
        }
        _ => {
            return Err(PrepareFailure {
                failure: CheckFailure::new(
                    StatusCode::CONFLICT,
                    "update.incompatible",
                    "存在与目标版本不兼容的已安装扩展，升级已被阻断",
                ),
                blockers: Some(evaluated.blockers.clone()),
            })
        }
    }
    // 记录恢复前维护状态；升级准备期间自动开启维护模式。
    let (prev_enabled, prev_message) = super::console::maintenance_status(&state.data_dir);
    let mut token_raw = [0u8; 16];
    OsRng.fill_bytes(&mut token_raw);
    let mut tx = UpgradeTransaction {
        schema: UPGRADE_TX_SCHEMA,
        token: hex::encode(token_raw),
        stage: "preparing".to_string(),
        from_version: env!("CARGO_PKG_VERSION").to_string(),
        to_version: evaluated.manifest.version.clone(),
        channel: channel.to_string(),
        trigger: trigger.map(str::to_string),
        sha256: evaluated.manifest.package.sha256.clone(),
        key_fingerprint: evaluated.key_fingerprint.clone(),
        rollback_point_id: None,
        package_url: evaluated.manifest.package.url.clone(),
        package_size_bytes: evaluated.manifest.package.size_bytes,
        staged: None,
        unpacked: None,
        applied_at_ms: None,
        release: None,
        switched_at_ms: None,
        restart: None,
        maintenance_prev_enabled: prev_enabled,
        maintenance_prev_message: prev_message.clone(),
        started_at_ms: now_ms,
        updated_at_ms: now_ms,
    };
    match create_upgrade_tx_exclusive(&state.data_dir, &tx) {
        Ok(()) => {
            // 新事务使用新令牌：旧切换请求立即失效并清理，避免 watcher 误消费。
            remove_switch_request(&state.data_dir);
        }
        Err(true) => {
            return Err(PrepareFailure::plain(fail_code(
                "upgrade.in-progress",
                StatusCode::CONFLICT,
                "已有进行中的升级准备；请先取消或完成当前升级事务",
            )))
        }
        Err(false) => {
            return Err(PrepareFailure::plain(fail_code(
                "upgrade.io",
                StatusCode::INTERNAL_SERVER_ERROR,
                "创建升级事务文件失败",
            )))
        }
    }
    if super::console::set_maintenance_status(
        &state.data_dir,
        true,
        Some(UPGRADE_MAINTENANCE_NOTICE.to_string()),
    )
    .is_err()
    {
        remove_upgrade_tx(&state.data_dir);
        return Err(PrepareFailure::plain(fail_code(
            "upgrade.io",
            StatusCode::INTERNAL_SERVER_ERROR,
            "开启维护模式失败，已中止升级准备",
        )));
    }
    // 升级前自动创建回滚点（trigger = upgrade）；失败则完整撤销准备（恢复维护状态与事务文件）。
    let point = match super::rollback_points::create_point_with_trigger(state, "upgrade").await {
        Ok(point) => point,
        Err(error) => {
            let _ =
                super::console::set_maintenance_status(&state.data_dir, prev_enabled, prev_message);
            remove_upgrade_tx(&state.data_dir);
            return Err(PrepareFailure::plain(CheckFailure::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "upgrade.rollback-point",
                format!("创建升级回滚点失败：{}", error.message),
            )));
        }
    };
    tx.rollback_point_id = Some(point.point_id.clone());
    tx.stage = "rollback-point-ready".to_string();
    tx.updated_at_ms = now_ms;
    if write_private_upgrade_tx(&state.data_dir, &tx).is_err() {
        let _ = super::console::set_maintenance_status(&state.data_dir, prev_enabled, prev_message);
        remove_upgrade_tx(&state.data_dir);
        return Err(PrepareFailure::plain(fail_code(
            "upgrade.io",
            StatusCode::INTERNAL_SERVER_ERROR,
            "写入升级事务文件失败，已中止升级准备",
        )));
    }
    Ok(tx)
}

async fn upgrade_abort(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let _guard = match UpgradeOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return json_error(failure.status, failure.code, failure.message),
    };
    if !body.iter().all(|value| value.is_ascii_whitespace())
        && serde_json::from_slice::<EmptyRequest>(&body).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "update.request",
            "取消升级准备不接受未知字段（请求体为 {} 或空）",
        );
    }
    let tx = match read_upgrade_tx(&state.data_dir) {
        Ok(Some(tx)) => tx,
        Ok(None) => {
            audit_upgrade(
                &state,
                &session,
                &request_ctx,
                AUDIT_UPGRADE_FAIL,
                "failure",
                json!({ "reason": "no-active-upgrade", "code": "upgrade.none" }),
            )
            .await;
            return json_error(
                StatusCode::CONFLICT,
                "upgrade.none",
                "当前没有进行中的升级准备",
            );
        }
        Err(message) => {
            return json_error(StatusCode::CONFLICT, "upgrade.transaction", message);
        }
    };
    if super::console::set_maintenance_status(
        &state.data_dir,
        tx.maintenance_prev_enabled,
        tx.maintenance_prev_message.clone(),
    )
    .is_err()
    {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "upgrade.io",
            "恢复维护状态失败",
        );
    }
    if tx.stage == "applied" || tx.stage == "switched" {
        return json_error(
            StatusCode::CONFLICT,
            "upgrade.state",
            "升级包已应用到站点或已切换发布，如需回退请使用升级回滚点恢复",
        );
    }
    let removed_staged = remove_staged_package(&state.data_dir, &tx.to_version);
    let removed_unpacked = remove_unpacked_package(&state.data_dir, &tx.to_version);
    remove_upgrade_tx(&state.data_dir);
    let removed_switch_request = remove_switch_request(&state.data_dir);
    audit_upgrade(
        &state,
        &session,
        &request_ctx,
        AUDIT_UPGRADE_FAIL,
        "success",
        json!({
            "reason": "aborted",
            "stage": tx.stage,
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "rollbackPointId": tx.rollback_point_id,
            "stagedRemoved": removed_staged,
            "unpackedRemoved": removed_unpacked,
            "switchRequestRemoved": removed_switch_request,
            "maintenanceRestored": true,
        }),
    )
    .await;
    let stored = load_state(&state.data_dir);
    let keys = update_trust_keys();
    let channel = super::console::saved_update_channel(&state.data_dir);
    Json(full_view(&state, &channel, &keys, &stored)).into_response()
}

/* -------------------- 已安装扩展扫描 -------------------- */

async fn scan_extensions(
    state: &PlatformWebState,
    target_version: &str,
) -> Result<Vec<Value>, CheckFailure> {
    let mut blockers: Vec<Value> = Vec::new();

    // 已安装插件：内核状态里的 hostVersion 约束必须允许目标版本。
    let installed =
        with_kernel(state, |kernel| Ok(kernel.state()?.installed.clone())).map_err(|_| {
            fail_code(
                "update.extensions",
                StatusCode::INTERNAL_SERVER_ERROR,
                "读取已安装插件状态失败，无法判定扩展兼容性",
            )
        })?;
    for plugin in &installed {
        let requirement = plugin.manifest.host_version.trim().to_string();
        let compatible = VersionReq::parse(&requirement)
            .map(|req| req.allows(target_version))
            .unwrap_or(false);
        if !compatible {
            blockers.push(json!({
                "kind": "plugin",
                "id": plugin.manifest.id,
                "version": plugin.manifest.version,
                "requirement": requirement,
                "reason": "host-version",
                "enabled": plugin.enabled,
            }));
        }
    }

    // 已安装平台应用：manifest_json 里的 platformVersion 区间必须允许目标版本。
    let rows = state
        .db
        .run(|client| {
            Box::pin(async move {
                client
                    .query(
                        "SELECT app_id, version, status, manifest_json \
                         FROM hivepost_platform.server_apps \
                         WHERE status IN ('installed', 'disabled')",
                        &[],
                    )
                    .await
            })
        })
        .await
        .map_err(|_| {
            fail_code(
                "update.extensions",
                StatusCode::INTERNAL_SERVER_ERROR,
                "读取已安装应用清单失败，无法判定扩展兼容性",
            )
        })?;
    for row in rows {
        let app_id: String = row.try_get(0).unwrap_or_default();
        let version: String = row.try_get(1).unwrap_or_default();
        let status: String = row.try_get(2).unwrap_or_default();
        let manifest_json: String = row.try_get(3).unwrap_or_default();
        let platform_range = serde_json::from_str::<Value>(&manifest_json)
            .ok()
            .and_then(|value| {
                value
                    .get("platformVersion")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
        let requirement = platform_range
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        let compatible = platform_range
            .as_deref()
            .map(|range| platform_version_allows(range, target_version))
            .unwrap_or(false);
        if !compatible {
            blockers.push(json!({
                "kind": "app",
                "id": app_id,
                "version": version,
                "requirement": requirement,
                "reason": "platform-version",
                "status": status,
            }));
        }
    }

    blockers.sort_by(|left, right| {
        let key = |value: &Value| {
            (
                value
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                value
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            )
        };
        key(left).cmp(&key(right))
    });
    Ok(blockers)
}

/* -------------------- 官方更新源 HTTP(S) 拉取 -------------------- */

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpTarget {
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_http_url(url: &str) -> Option<HttpTarget> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains('#')
    {
        return None;
    }
    let (tls, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (false, rest)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('?') {
        return None;
    }
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, raw_port)) => {
            if raw_port.is_empty() || !raw_port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port = raw_port.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            (host.to_string(), port)
        }
        None => (authority.to_string(), default_port),
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return None;
    }
    Some(HttpTarget {
        tls,
        host,
        port,
        path,
    })
}

enum FetchStream {
    Plain(TcpStream),
    Tls(Box<native_tls::TlsStream<TcpStream>>),
}

impl Read for FetchStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            FetchStream::Plain(stream) => stream.read(buf),
            FetchStream::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for FetchStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            FetchStream::Plain(stream) => stream.write(buf),
            FetchStream::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            FetchStream::Plain(stream) => stream.flush(),
            FetchStream::Tls(stream) => stream.flush(),
        }
    }
}

fn connect_target(target: &HttpTarget) -> Result<FetchStream, String> {
    let addrs: Vec<_> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|_| "解析更新源主机失败".to_string())?
        .collect();
    if addrs.is_empty() {
        return Err("无法解析更新源主机".to_string());
    }
    let mut last_error = None;
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(ok) => {
                stream = Some(ok);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let Some(stream) = stream else {
        return Err(format!(
            "连接更新源失败：{}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "未知错误".to_string())
        ));
    };
    let _ = stream.set_read_timeout(Some(FETCH_TIMEOUT));
    let _ = stream.set_write_timeout(Some(FETCH_TIMEOUT));
    let _ = stream.set_nodelay(true);
    if !target.tls {
        return Ok(FetchStream::Plain(stream));
    }
    let connector = native_tls::TlsConnector::new().map_err(|_| "初始化 TLS 失败".to_string())?;
    match connector.connect(&target.host, stream) {
        Ok(tls) => Ok(FetchStream::Tls(Box::new(tls))),
        Err(native_tls::HandshakeError::Failure(_)) => Err("更新源 TLS 握手失败".to_string()),
        Err(native_tls::HandshakeError::WouldBlock(_)) => Err("更新源 TLS 握手超时".to_string()),
    }
}

fn http_get_bytes(
    url: &str,
    max_body: usize,
    accept: &str,
    timeout: Duration,
    label: &str,
) -> Result<Vec<u8>, String> {
    let target = parse_http_url(url)
        .ok_or_else(|| format!("{label}地址非法（仅支持 http:// 或 https://，且不含空白/片段）"))?;
    let mut stream = connect_target(&target)?;
    let host_header = if target.port == if target.tls { 443 } else { 80 } {
        target.host.clone()
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: hivepost-updater/1\r\nAccept: {accept}\r\nConnection: close\r\n\r\n",
        target.path
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| format!("发送{label}请求失败"))?;
    let _ = stream.flush();

    let deadline = Instant::now() + timeout;
    let cap = max_body
        .saturating_add(MAX_HTTP_HEADER_BYTES)
        .saturating_add(1024 * 1024);
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        if Instant::now() >= deadline {
            return Err(format!("读取{label}响应超时"));
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > cap {
                    return Err(format!("{label}响应超过大小上限"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(format!("读取{label}响应超时"))
            }
            Err(_) => return Err(format!("读取{label}响应失败")),
        }
    }
    parse_http_response(&raw, max_body, label)
}

pub(crate) fn fetch_feed(url: &str) -> Result<Vec<u8>, String> {
    http_get_bytes(
        url,
        MAX_FEED_BYTES,
        "application/json",
        FETCH_TIMEOUT,
        "更新源",
    )
}

pub(crate) fn fetch_package(url: &str, max_body: usize) -> Result<Vec<u8>, String> {
    http_get_bytes(
        url,
        max_body,
        "application/octet-stream",
        PACKAGE_FETCH_TIMEOUT,
        "更新包",
    )
}

fn parse_http_response(raw: &[u8], max_body: usize, label: &str) -> Result<Vec<u8>, String> {
    let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Err(format!("{label}响应格式非法"));
    };
    if split > MAX_HTTP_HEADER_BYTES {
        return Err(format!("{label}响应头过大"));
    }
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| format!("{label}响应头非法"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("{label}响应状态行非法"))?;
    if status_code != 200 {
        return Err(format!("{label}返回 HTTP {status_code}"));
    }
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        } else if name == "content-length" {
            content_length = value.parse::<usize>().ok();
        }
    }
    let body = &raw[split + 4..];
    let payload = if chunked {
        decode_chunked(body, max_body, label)?
    } else if let Some(length) = content_length {
        if length > max_body {
            return Err(format!("{label}响应超过大小上限"));
        }
        if body.len() < length {
            return Err(format!("{label}响应不完整"));
        }
        body[..length].to_vec()
    } else {
        body.to_vec()
    };
    if payload.len() > max_body {
        return Err(format!("{label}响应超过大小上限"));
    }
    Ok(payload)
}

fn decode_chunked(mut data: &[u8], max_body: usize, label: &str) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") else {
            return Err(format!("{label}分块响应不完整"));
        };
        let size_line = std::str::from_utf8(&data[..line_end])
            .map_err(|_| format!("{label}分块响应格式非法"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_hex, 16).map_err(|_| format!("{label}分块响应长度非法"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(format!("{label}分块响应不完整"));
        }
        if out.len() + size > max_body {
            return Err(format!("{label}响应超过大小上限"));
        }
        out.extend_from_slice(&data[..size]);
        if &data[size..size + 2] != b"\r\n" {
            return Err(format!("{label}分块响应格式非法"));
        }
        data = &data[size + 2..];
    }
    Ok(out)
}

/* -------------------- 更新包暂存（4C-2 · updates/ staging） -------------------- */

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn random_hex_suffix(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

struct PackageZipSummary {
    entries: u64,
    uncompressed_bytes: u64,
}

fn read_u16_le(bytes: &[u8], pos: usize) -> Option<u16> {
    bytes
        .get(pos..pos + 2)
        .map(|slice| u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], pos: usize) -> Option<u32> {
    bytes
        .get(pos..pos + 4)
        .map(|slice| u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn validate_zip_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 512
        || name.contains('\0')
        || name.contains('\\')
        || name.contains(':')
        || name.starts_with('/')
    {
        return Err("ZIP 条目路径非法".to_string());
    }
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.is_empty() {
        return Err("ZIP 条目路径非法".to_string());
    }
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("ZIP 条目路径含非法组件".to_string());
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ZipEntryMeta {
    name: String,
    method: u16,
    comp_size: usize,
    uncomp_size: u64,
    crc32: u32,
    data_offset: usize,
}

struct PackageZip {
    entries: Vec<ZipEntryMeta>,
    summary: PackageZipSummary,
}

/// 解析发行包 ZIP（防路径穿越、防压缩炸弹、拒绝用户数据/配置与 ZIP64）。
fn parse_package_zip(bytes: &[u8]) -> Result<PackageZip, String> {
    const EOCD_SIG: u32 = 0x0605_4b50;
    const CENTRAL_SIG: u32 = 0x0201_4b50;
    const LOCAL_SIG: u32 = 0x0403_4b50;
    let len = bytes.len();
    if len < 22 {
        return Err("不是合法 ZIP（缺少中央目录结束记录）".to_string());
    }
    let min_pos = len.saturating_sub(22 + 65_535);
    let mut pos = len - 22;
    let mut eocd: Option<usize> = None;
    loop {
        if read_u32_le(bytes, pos) == Some(EOCD_SIG) {
            let comment_len = read_u16_le(bytes, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == len {
                eocd = Some(pos);
                break;
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    let Some(eocd) = eocd else {
        return Err("不是合法 ZIP（缺少中央目录结束记录）".to_string());
    };
    let disk = read_u16_le(bytes, eocd + 4).unwrap_or(1);
    let cd_disk = read_u16_le(bytes, eocd + 6).unwrap_or(1);
    let entries_disk = read_u16_le(bytes, eocd + 8).unwrap_or(0);
    let entries_total = read_u16_le(bytes, eocd + 10).unwrap_or(0);
    let cd_size = read_u32_le(bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(bytes, eocd + 16).unwrap_or(0) as usize;
    if disk != 0 || cd_disk != 0 || entries_disk != entries_total {
        return Err("不支持分卷 ZIP".to_string());
    }
    if entries_total == 0 {
        return Err("ZIP 为空".to_string());
    }
    if entries_total as usize > MAX_ZIP_ENTRIES {
        return Err("ZIP 条目数超过上限".to_string());
    }
    let Some(cd_end) = cd_offset.checked_add(cd_size) else {
        return Err("ZIP 中央目录越界".to_string());
    };
    if cd_end > len {
        return Err("ZIP 中央目录越界".to_string());
    }
    let mut cursor = cd_offset;
    let mut total_uncompressed: u64 = 0;
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut has_version = false;
    let mut has_binary = false;
    let mut entries: Vec<ZipEntryMeta> = Vec::with_capacity(entries_total as usize);
    for _ in 0..entries_total {
        if cursor + 46 > cd_end {
            return Err("ZIP 中央目录条目不完整".to_string());
        }
        if read_u32_le(bytes, cursor) != Some(CENTRAL_SIG) {
            return Err("ZIP 中央目录条目标记非法".to_string());
        }
        let method = read_u16_le(bytes, cursor + 10).unwrap_or(0xffff);
        let crc32 = read_u32_le(bytes, cursor + 16).unwrap_or(0);
        let comp_size = read_u32_le(bytes, cursor + 20).unwrap_or(u32::MAX) as u64;
        let uncomp_size = read_u32_le(bytes, cursor + 24).unwrap_or(u32::MAX) as u64;
        let name_len = read_u16_le(bytes, cursor + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, cursor + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(bytes, cursor + 32).unwrap_or(0) as usize;
        let local_offset = read_u32_le(bytes, cursor + 42).unwrap_or(u32::MAX) as usize;
        if comp_size == 0xFFFF_FFFF
            || uncomp_size == 0xFFFF_FFFF
            || local_offset == 0xFFFF_FFFF_usize
        {
            return Err("不支持 ZIP64".to_string());
        }
        let name_start = cursor + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            return Err("ZIP 中央目录条目越界".to_string());
        };
        let Some(next) = name_end
            .checked_add(extra_len)
            .and_then(|value| value.checked_add(comment_len))
        else {
            return Err("ZIP 中央目录条目越界".to_string());
        };
        if name_len == 0 || next > cd_end {
            return Err("ZIP 中央目录条目越界".to_string());
        }
        if method != 0 && method != 8 {
            return Err("ZIP 使用不支持的压缩方式".to_string());
        }
        let name = std::str::from_utf8(&bytes[name_start..name_end])
            .map_err(|_| "ZIP 条目名不是合法 UTF-8".to_string())?
            .to_string();
        validate_zip_entry_name(&name)?;
        if !names.insert(name.to_ascii_lowercase()) {
            return Err("ZIP 含重复条目名".to_string());
        }
        let Some(local_end) = local_offset.checked_add(30) else {
            return Err("ZIP 本地文件头非法".to_string());
        };
        if local_end > len || read_u32_le(bytes, local_offset) != Some(LOCAL_SIG) {
            return Err("ZIP 本地文件头非法".to_string());
        }
        let local_name_len = read_u16_le(bytes, local_offset + 26).unwrap_or(0) as usize;
        let local_extra_len = read_u16_le(bytes, local_offset + 28).unwrap_or(0) as usize;
        let Some(data_offset) = local_end
            .checked_add(local_name_len)
            .and_then(|value| value.checked_add(local_extra_len))
        else {
            return Err("ZIP 本地文件头非法".to_string());
        };
        let Some(data_end) = data_offset.checked_add(comp_size as usize) else {
            return Err("ZIP 条目数据越界".to_string());
        };
        if data_end > len {
            return Err("ZIP 条目数据越界".to_string());
        }
        if name == "VERSION" {
            has_version = true;
        }
        if name == "hivepost-server" || name == "hivepost-server.exe" {
            has_binary = true;
        }
        if name == "config/hivepost.json" {
            return Err("更新包不得包含 config/hivepost.json".to_string());
        }
        for user_dir in ["data/", "backups/", "logs/"] {
            if name.starts_with(user_dir) && name != user_dir {
                return Err("更新包不得包含用户数据目录内容".to_string());
            }
        }
        if name.starts_with("updates/") {
            return Err("更新包不得包含 updates/ 目录内容".to_string());
        }
        if !name.ends_with('/') {
            if uncomp_size > MAX_ZIP_ENTRY_BYTES {
                return Err("ZIP 单个条目解压大小超过上限".to_string());
            }
            if method == 8 && comp_size == 0 && uncomp_size > 0 {
                return Err("ZIP 条目压缩数据非法".to_string());
            }
            if comp_size > 0
                && uncomp_size > comp_size.saturating_mul(200).saturating_add(1_048_576)
            {
                return Err("ZIP 条目压缩比异常（疑似压缩炸弹）".to_string());
            }
            total_uncompressed = total_uncompressed
                .checked_add(uncomp_size)
                .filter(|value| *value <= MAX_ZIP_UNCOMPRESSED_BYTES)
                .ok_or_else(|| "ZIP 解压总大小超过上限".to_string())?;
        }
        entries.push(ZipEntryMeta {
            name,
            method,
            comp_size: comp_size as usize,
            uncomp_size,
            crc32,
            data_offset,
        });
        cursor = next;
    }
    if !has_version || !has_binary {
        return Err("更新包缺少 VERSION 或 hivepost-server 程序".to_string());
    }
    let summary = PackageZipSummary {
        entries: u64::from(entries_total),
        uncompressed_bytes: total_uncompressed,
    };
    Ok(PackageZip { entries, summary })
}

fn validate_package_zip(bytes: &[u8]) -> Result<PackageZipSummary, String> {
    parse_package_zip(bytes).map(|zip| zip.summary)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// 解出 ZIP 内全部文件（不写盘）：校验压缩数据长度、解压大小与 CRC-32。
fn extract_package_entries(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let zip = parse_package_zip(bytes)?;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_bytes: u64 = 0;
    for entry in &zip.entries {
        if entry.name.ends_with('/') {
            continue;
        }
        let comp = &bytes[entry.data_offset..entry.data_offset + entry.comp_size];
        let data = if entry.method == 0 {
            if comp.len() as u64 != entry.uncomp_size {
                return Err("ZIP 条目的存储大小与声明不一致".to_string());
            }
            comp.to_vec()
        } else {
            let mut decoder = flate2::read::DeflateDecoder::new(comp);
            let mut out_bytes = Vec::new();
            let mut buf = [0u8; 16 * 1024];
            loop {
                let read = decoder
                    .read(&mut buf)
                    .map_err(|_| format!("ZIP 条目解压失败（{}）", entry.name))?;
                if read == 0 {
                    break;
                }
                out_bytes.extend_from_slice(&buf[..read]);
                if out_bytes.len() as u64 > entry.uncomp_size {
                    return Err("ZIP 条目解压结果超过声明大小".to_string());
                }
            }
            out_bytes
        };
        if data.len() as u64 != entry.uncomp_size {
            return Err("ZIP 条目解压大小与声明不一致".to_string());
        }
        if crc32_ieee(&data) != entry.crc32 {
            return Err("ZIP 条目 CRC-32 校验失败".to_string());
        }
        total_bytes = total_bytes
            .checked_add(data.len() as u64)
            .filter(|value| *value <= MAX_ZIP_UNCOMPRESSED_BYTES)
            .ok_or_else(|| "ZIP 解压总大小超过上限".to_string())?;
        out.push((entry.name.clone(), data));
    }
    Ok(out)
}

fn remove_unpacked_package(data_dir: &Path, version: &str) -> bool {
    if version.is_empty()
        || version.len() > 32
        || version.starts_with('.')
        || version.ends_with('.')
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return false;
    }
    let Some(root) = site_backup::site_root_from_data_dir(data_dir) else {
        return false;
    };
    let dir = root.join("updates/unpacked").join(version);
    dir.is_dir() && fs::remove_dir_all(&dir).is_ok()
}

fn write_staged_package(dir: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("创建更新包暂存目录失败：{e}"))?;
    let target = dir.join("package.zip");
    let tmp = dir.join("package.zip.tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("写入暂存更新包失败：{e}"))?;
    if target.exists() {
        let _ = fs::remove_file(&target);
    }
    fs::rename(&tmp, &target).map_err(|e| format!("提交暂存更新包失败：{e}"))?;
    Ok(())
}

fn remove_staged_package(data_dir: &Path, version: &str) -> bool {
    if version.is_empty()
        || version.len() > 32
        || version.starts_with('.')
        || version.ends_with('.')
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return false;
    }
    let Some(root) = site_backup::site_root_from_data_dir(data_dir) else {
        return false;
    };
    let dir = root.join("updates/staging").join(version);
    dir.is_dir() && fs::remove_dir_all(&dir).is_ok()
}

enum StageInput {
    Feed,
    Upload(Vec<u8>),
}

async fn stage_fail(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    tx: Option<&UpgradeTransaction>,
    source: &str,
    failure: CheckFailure,
) -> Response {
    audit_upgrade(
        state,
        session,
        request_ctx,
        AUDIT_UPGRADE_START,
        "failure",
        json!({
            "stage": "staging",
            "op": "stage",
            "code": failure.code,
            "source": source,
            "toVersion": tx.map(|value| value.to_version.as_str()),
            "rollbackPointId": tx.and_then(|value| value.rollback_point_id.clone()),
        }),
    )
    .await;
    json_error(failure.status, failure.code, failure.message)
}

async fn upgrade_stage(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    if !body.iter().all(|value| value.is_ascii_whitespace())
        && serde_json::from_slice::<EmptyRequest>(&body).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "update.request",
            "暂存更新包不接受未知字段（请求体为 {} 或空）",
        );
    }
    stage_upgrade_package(&state, &session, &request_ctx, StageInput::Feed).await
}

async fn upgrade_stage_upload(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    if body.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "upgrade.package-size",
            "上传的更新包为空",
        );
    }
    stage_upgrade_package(
        &state,
        &session,
        &request_ctx,
        StageInput::Upload(body.to_vec()),
    )
    .await
}

async fn stage_upgrade_package(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    input: StageInput,
) -> Response {
    let _guard = match UpgradeOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return json_error(failure.status, failure.code, failure.message),
    };
    let tx = match read_upgrade_tx(&state.data_dir) {
        Ok(Some(tx)) => tx,
        Ok(None) => {
            return json_error(
                StatusCode::CONFLICT,
                "upgrade.none",
                "当前没有进行中的升级准备",
            )
        }
        Err(message) => return json_error(StatusCode::CONFLICT, "upgrade.transaction", message),
    };
    let (source, upload_bytes) = match input {
        StageInput::Feed => ("feed", None),
        StageInput::Upload(bytes) => ("offline", Some(bytes)),
    };
    if tx.stage == "package-staged" {
        return stage_fail(
            state,
            session,
            request_ctx,
            Some(&tx),
            source,
            fail_code(
                "upgrade.state",
                StatusCode::CONFLICT,
                "更新包已暂存，等待后续升级阶段",
            ),
        )
        .await;
    }
    if tx.stage != "rollback-point-ready" {
        return stage_fail(
            state,
            session,
            request_ctx,
            Some(&tx),
            source,
            fail_code(
                "upgrade.state",
                StatusCode::CONFLICT,
                format!("当前升级事务处于 {}，尚不能暂存更新包", tx.stage),
            ),
        )
        .await;
    }
    if tx.package_size_bytes == 0 || tx.package_size_bytes > MAX_PACKAGE_UPLOAD_BYTES as u64 {
        return stage_fail(
            state,
            session,
            request_ctx,
            Some(&tx),
            source,
            fail_code(
                "upgrade.package-size",
                StatusCode::CONFLICT,
                "更新包大小超出本机暂存允许范围",
            ),
        )
        .await;
    }
    if !deployment::valid_version_label(&tx.to_version) {
        return stage_fail(
            state,
            session,
            request_ctx,
            Some(&tx),
            source,
            fail_code(
                "upgrade.transaction",
                StatusCode::CONFLICT,
                "升级事务目标版本非法",
            ),
        )
        .await;
    }
    let bytes = match upload_bytes {
        Some(bytes) => bytes,
        None => {
            let Some(url) = tx.package_url.clone() else {
                return stage_fail(
                    state,
                    session,
                    request_ctx,
                    Some(&tx),
                    source,
                    fail_code(
                        "upgrade.source",
                        StatusCode::CONFLICT,
                        "更新清单未提供更新包地址，请使用离线包上传暂存",
                    ),
                )
                .await;
            };
            match fetch_package(&url, tx.package_size_bytes as usize) {
                Ok(bytes) => bytes,
                Err(message) => {
                    return stage_fail(
                        state,
                        session,
                        request_ctx,
                        Some(&tx),
                        source,
                        fail_code("upgrade.fetch", StatusCode::BAD_GATEWAY, message),
                    )
                    .await
                }
            }
        }
    };
    if bytes.len() as u64 != tx.package_size_bytes {
        return stage_fail(
            state,
            session,
            request_ctx,
            Some(&tx),
            source,
            fail_code(
                "upgrade.package-size",
                StatusCode::CONFLICT,
                format!(
                    "更新包大小与清单不一致（期望 {} 字节，实际 {} 字节）",
                    tx.package_size_bytes,
                    bytes.len()
                ),
            ),
        )
        .await;
    }
    if sha256_hex(&bytes) != tx.sha256 {
        return stage_fail(
            state,
            session,
            request_ctx,
            Some(&tx),
            source,
            fail_code(
                "upgrade.package-hash",
                StatusCode::CONFLICT,
                "更新包 SHA-256 与更新清单不一致",
            ),
        )
        .await;
    }
    let zip_summary = match validate_package_zip(&bytes) {
        Ok(summary) => summary,
        Err(message) => {
            return stage_fail(
                state,
                session,
                request_ctx,
                Some(&tx),
                source,
                fail_code(
                    "upgrade.package",
                    StatusCode::CONFLICT,
                    format!("更新包不是可接受的发行包：{message}"),
                ),
            )
            .await
        }
    };
    let Some(root) = site_backup::site_root_from_data_dir(&state.data_dir) else {
        return stage_fail(
            state,
            session,
            request_ctx,
            Some(&tx),
            source,
            fail_code(
                "upgrade.config",
                StatusCode::CONFLICT,
                "升级暂存仅支持站点目录模式",
            ),
        )
        .await;
    };
    let staging_dir = root.join("updates/staging").join(&tx.to_version);
    if let Err(message) = write_staged_package(&staging_dir, &bytes) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "upgrade.io", message);
    }
    let staged_at_ms = site_backup::now_unix_ms();
    let mut next = tx.clone();
    next.stage = "package-staged".to_string();
    next.updated_at_ms = staged_at_ms;
    next.staged = Some(StagedPackage {
        source: source.to_string(),
        file: "package.zip".to_string(),
        bytes: bytes.len() as u64,
        sha256: tx.sha256.clone(),
        entries: zip_summary.entries,
        uncompressed_bytes: zip_summary.uncompressed_bytes,
        staged_at_ms,
    });
    if write_private_upgrade_tx(&state.data_dir, &next).is_err() {
        let _ = fs::remove_dir_all(&staging_dir);
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "upgrade.io",
            "写入升级事务文件失败，已清理暂存更新包",
        );
    }
    let stored = load_state(&state.data_dir);
    let keys = update_trust_keys();
    let channel = super::console::saved_update_channel(&state.data_dir);
    audit_upgrade(
        state,
        session,
        request_ctx,
        AUDIT_UPGRADE_START,
        "success",
        json!({
            "stage": "package-staged",
            "op": "stage",
            "source": source,
            "fromVersion": next.from_version,
            "toVersion": next.to_version,
            "sha256": next.sha256,
            "rollbackPointId": next.rollback_point_id,
            "bytes": bytes.len() as u64,
            "entries": zip_summary.entries,
            "uncompressedBytes": zip_summary.uncompressed_bytes,
        }),
    )
    .await;
    Json(full_view(state, &channel, &keys, &stored)).into_response()
}

/* -------------------- 更新包解包校验与应用（4C-3） -------------------- */

fn package_rel_path(rel: &str) -> Result<PathBuf, String> {
    validate_zip_entry_name(rel)?;
    let mut out = PathBuf::new();
    for part in rel.split('/') {
        out.push(part);
    }
    Ok(out)
}

fn is_protected_site_path(rel: &str) -> bool {
    rel == "config/hivepost.json"
        || rel.starts_with("data/")
        || rel == "data"
        || rel.starts_with("backups/")
        || rel == "backups"
        || rel.starts_with("logs/")
        || rel == "logs"
        || rel.starts_with("updates/")
        || rel == "updates"
}

async fn unpack_fail(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    tx: Option<&UpgradeTransaction>,
    failure: CheckFailure,
) -> Response {
    audit_upgrade(
        state,
        session,
        request_ctx,
        AUDIT_UPGRADE_START,
        "failure",
        json!({
            "stage": "unpacking",
            "op": "unpack",
            "code": failure.code,
            "toVersion": tx.map(|value| value.to_version.as_str()),
            "rollbackPointId": tx.and_then(|value| value.rollback_point_id.clone()),
        }),
    )
    .await;
    json_error(failure.status, failure.code, failure.message)
}

async fn upgrade_unpack(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    if !body.iter().all(|value| value.is_ascii_whitespace())
        && serde_json::from_slice::<EmptyRequest>(&body).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "update.request",
            "解包更新包不接受未知字段（请求体为 {} 或空）",
        );
    }
    let _guard = match UpgradeOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return json_error(failure.status, failure.code, failure.message),
    };
    let tx = match read_upgrade_tx(&state.data_dir) {
        Ok(Some(tx)) => tx,
        Ok(None) => {
            return json_error(
                StatusCode::CONFLICT,
                "upgrade.none",
                "当前没有进行中的升级准备",
            )
        }
        Err(message) => return json_error(StatusCode::CONFLICT, "upgrade.transaction", message),
    };
    if tx.stage != "package-staged" {
        return unpack_fail(
            &state,
            &session,
            &request_ctx,
            Some(&tx),
            fail_code(
                "upgrade.state",
                StatusCode::CONFLICT,
                format!("当前升级事务处于 {}，尚不能解包校验", tx.stage),
            ),
        )
        .await;
    }
    if !deployment::valid_version_label(&tx.to_version) {
        return unpack_fail(
            &state,
            &session,
            &request_ctx,
            Some(&tx),
            fail_code(
                "upgrade.transaction",
                StatusCode::CONFLICT,
                "升级事务目标版本非法",
            ),
        )
        .await;
    }
    let Some(root) = site_backup::site_root_from_data_dir(&state.data_dir) else {
        return unpack_fail(
            &state,
            &session,
            &request_ctx,
            Some(&tx),
            fail_code(
                "upgrade.config",
                StatusCode::CONFLICT,
                "升级解包仅支持站点目录模式",
            ),
        )
        .await;
    };
    let staged_file = root
        .join("updates/staging")
        .join(&tx.to_version)
        .join("package.zip");
    let bytes = match fs::read(&staged_file) {
        Ok(bytes) => bytes,
        Err(_) => {
            return unpack_fail(
                &state,
                &session,
                &request_ctx,
                Some(&tx),
                fail_code(
                    "upgrade.state",
                    StatusCode::CONFLICT,
                    "暂存更新包文件缺失，请重新暂存",
                ),
            )
            .await
        }
    };
    if sha256_hex(&bytes) != tx.sha256 {
        return unpack_fail(
            &state,
            &session,
            &request_ctx,
            Some(&tx),
            fail_code(
                "upgrade.package-hash",
                StatusCode::CONFLICT,
                "暂存更新包摘要与升级事务不一致（文件可能被替换）",
            ),
        )
        .await;
    }
    let entries = match extract_package_entries(&bytes) {
        Ok(entries) => entries,
        Err(message) => {
            return unpack_fail(
                &state,
                &session,
                &request_ctx,
                Some(&tx),
                fail_code(
                    "upgrade.package",
                    StatusCode::CONFLICT,
                    format!("解包更新包失败：{message}"),
                ),
            )
            .await
        }
    };
    // 资产/清单校验：VERSION 与目标版本一致、内置插件清单、示例配置与主题 JSON 合法。
    let mut version_ok = false;
    let mut plugin_manifests: Vec<(String, String)> = Vec::new();
    let mut json_checks: Vec<(String, String)> = Vec::new();
    for (rel, data) in &entries {
        if rel == "VERSION" {
            let text = String::from_utf8_lossy(data);
            if text.trim().is_empty() || !text.contains(&tx.to_version) {
                return unpack_fail(
                    &state,
                    &session,
                    &request_ctx,
                    Some(&tx),
                    fail_code(
                        "upgrade.package",
                        StatusCode::CONFLICT,
                        "更新包 VERSION 与目标版本不一致",
                    ),
                )
                .await;
            }
            version_ok = true;
        } else if let Some(rest) = rel.strip_prefix("plugins/") {
            if let Some((_, tail)) = rest.split_once('/') {
                if tail == "plugin.json" {
                    plugin_manifests.push((rel.clone(), String::from_utf8_lossy(data).to_string()));
                }
            }
        } else if rel == "config/hivepost.example.json"
            || (rel.starts_with("themes/") && rel.ends_with("/theme.json"))
        {
            json_checks.push((rel.clone(), String::from_utf8_lossy(data).to_string()));
        }
    }
    if !version_ok {
        return unpack_fail(
            &state,
            &session,
            &request_ctx,
            Some(&tx),
            fail_code(
                "upgrade.package",
                StatusCode::CONFLICT,
                "更新包缺少 VERSION 文件",
            ),
        )
        .await;
    }
    for (rel, text) in &plugin_manifests {
        if hivepost_core::manifest::Manifest::from_json_str(text).is_err() {
            return unpack_fail(
                &state,
                &session,
                &request_ctx,
                Some(&tx),
                fail_code(
                    "upgrade.package",
                    StatusCode::CONFLICT,
                    format!("更新包内置插件清单非法（{rel}）"),
                ),
            )
            .await;
        }
    }
    for (rel, text) in &json_checks {
        if serde_json::from_str::<Value>(text).is_err() {
            return unpack_fail(
                &state,
                &session,
                &request_ctx,
                Some(&tx),
                fail_code(
                    "upgrade.package",
                    StatusCode::CONFLICT,
                    format!("更新包示例配置或主题 JSON 非法（{rel}）"),
                ),
            )
            .await;
        }
    }
    // 原子解包到 updates/unpacked/<version>/：先写临时目录再替换。
    let unpack_root = root.join("updates/unpacked");
    let tmp_dir = unpack_root.join(format!(".tmp-{}-{}", tx.to_version, random_hex_suffix(3)));
    let final_dir = unpack_root.join(&tx.to_version);
    let write_result = (|| -> Result<u64, String> {
        fs::create_dir_all(&tmp_dir).map_err(|e| format!("创建解包目录失败：{e}"))?;
        let mut total: u64 = 0;
        for (rel, data) in &entries {
            let target = tmp_dir.join(package_rel_path(rel)?);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("创建解包子目录失败：{e}"))?;
            }
            fs::write(&target, data).map_err(|e| format!("写入解包文件失败（{rel}）：{e}"))?;
            total = total.saturating_add(data.len() as u64);
        }
        if final_dir.exists() {
            fs::remove_dir_all(&final_dir).map_err(|e| format!("清理旧解包目录失败：{e}"))?;
        }
        fs::rename(&tmp_dir, &final_dir).map_err(|e| format!("提交解包目录失败：{e}"))?;
        Ok(total)
    })();
    let unpacked_bytes = match write_result {
        Ok(bytes) => bytes,
        Err(message) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            let _ = fs::remove_dir_all(&final_dir);
            return unpack_fail(
                &state,
                &session,
                &request_ctx,
                Some(&tx),
                fail_code("upgrade.unpack", StatusCode::INTERNAL_SERVER_ERROR, message),
            )
            .await;
        }
    };
    let unpacked_at_ms = site_backup::now_unix_ms();
    let mut next = tx.clone();
    next.stage = "package-unpacked".to_string();
    next.updated_at_ms = unpacked_at_ms;
    next.unpacked = Some(UnpackedPackage {
        dir: format!("updates/unpacked/{}", tx.to_version),
        entries: entries.len() as u64,
        bytes: unpacked_bytes,
        unpacked_at_ms,
    });
    if write_private_upgrade_tx(&state.data_dir, &next).is_err() {
        let _ = fs::remove_dir_all(&final_dir);
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "upgrade.io",
            "写入升级事务文件失败，已清理解包目录",
        );
    }
    let stored = load_state(&state.data_dir);
    let keys = update_trust_keys();
    let channel = super::console::saved_update_channel(&state.data_dir);
    audit_upgrade(
        &state,
        &session,
        &request_ctx,
        AUDIT_UPGRADE_START,
        "success",
        json!({
            "stage": "package-unpacked",
            "op": "unpack",
            "toVersion": next.to_version,
            "sha256": next.sha256,
            "rollbackPointId": next.rollback_point_id,
            "entries": entries.len() as u64,
            "bytes": unpacked_bytes,
            "plugins": plugin_manifests.len(),
        }),
    )
    .await;
    Json(full_view(&state, &channel, &keys, &stored)).into_response()
}

fn write_upgrade_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let Some(parent) = target.parent() else {
        return Err("目标文件路径非法".to_string());
    };
    fs::create_dir_all(parent).map_err(|e| format!("创建目录失败：{e}"))?;
    let name = target
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("file");
    let tmp = target.with_file_name(format!(".hp-upgrade-{}.tmp", name));
    fs::write(&tmp, bytes).map_err(|e| format!("写入升级文件失败：{e}"))?;
    deployment::set_executable_if_program(&tmp);
    if fs::rename(&tmp, target).is_ok() {
        return Ok(());
    }
    // Windows 上运行中的程序可能无法直接覆盖：先改名旧文件再落位新文件（旧文件尽力清理）。
    if target.exists() {
        let old = target.with_file_name(format!(".{}.old-{}", name, site_backup::now_unix_ms()));
        fs::rename(target, &old).map_err(|_| {
            let _ = fs::remove_file(&tmp);
            "替换目标文件失败".to_string()
        })?;
        if fs::rename(&tmp, target).is_err() {
            let _ = fs::rename(&old, target);
            let _ = fs::remove_file(&tmp);
            return Err("替换目标文件失败".to_string());
        }
        let _ = fs::remove_file(&old);
        return Ok(());
    }
    let _ = fs::remove_file(&tmp);
    Err("替换目标文件失败".to_string())
}

fn health_summary_item(id: &str, label: &str, ok: bool, summary: &str) -> Value {
    json!({
        "id": id,
        "label": label,
        "status": if ok { "ok" } else { "error" },
        "ok": ok,
        "summary": summary,
    })
}

/// 应用/恢复后的站点健康检查共享实现（`post_apply_health` 与回滚点恢复健康摘要复用）：
/// 返回 (致命错误, 健康摘要)。摘要只含固定标签/状态与站点健康的脱敏摘要，
/// 不回显连接串、口令、密钥或绝对路径。
async fn evaluate_post_upgrade_health(state: &PlatformWebState) -> (Option<String>, Value) {
    let Some(root) = site_backup::site_root_from_data_dir(&state.data_dir) else {
        return (
            Some("站点目录不可用".to_string()),
            json!({
                "status": "error",
                "checkedAtMs": site_backup::now_unix_ms(),
                "checks": [health_summary_item("site-root", "站点目录", false, "站点目录不可用")],
                "failedChecks": ["site-root"],
                "restartRecommended": true,
            }),
        );
    };
    let layout = hivepost_host::site::SiteLayout::new(root.clone());
    let mut fatal: Option<String> = None;
    let mut checks: Vec<Value> = Vec::new();
    let config_ok = matches!(hivepost_host::site::SiteConfig::load(&layout), Ok(Some(_)));
    checks.push(health_summary_item(
        "site-config",
        "站点配置",
        config_ok,
        if config_ok {
            "站点配置可读"
        } else {
            "站点配置缺失或损坏"
        },
    ));
    if !config_ok && fatal.is_none() {
        fatal = Some("站点配置缺失或损坏".to_string());
    }
    let state_ok = hivepost_host::site_upgrade::load_site_state(&layout).is_ok();
    checks.push(health_summary_item(
        "site-state",
        "站点状态",
        state_ok,
        if state_ok {
            "站点状态文件可读"
        } else {
            "站点状态文件损坏"
        },
    ));
    if !state_ok && fatal.is_none() {
        fatal = Some("站点状态文件损坏".to_string());
    }
    let mut plugins_ok = true;
    let plugins_dir = root.join("plugins");
    if plugins_dir.is_dir() {
        if let Ok(children) = fs::read_dir(&plugins_dir) {
            for child in children.filter_map(|entry| entry.ok()) {
                let manifest_path = child.path().join("plugin.json");
                if manifest_path.is_file()
                    && hivepost_core::manifest::Manifest::from_file(&manifest_path).is_err()
                {
                    plugins_ok = false;
                    break;
                }
            }
        }
    }
    checks.push(health_summary_item(
        "plugins",
        "已安装插件",
        plugins_ok,
        if plugins_ok {
            "已安装插件清单校验通过"
        } else {
            "已安装插件清单校验失败"
        },
    ));
    if !plugins_ok && fatal.is_none() {
        fatal = Some("已安装插件清单校验失败".to_string());
    }
    let mut themes_ok = true;
    let mut theme_error: Option<String> = None;
    let themes_dir = root.join("themes");
    if themes_dir.is_dir() {
        if let Ok(children) = fs::read_dir(&themes_dir) {
            for child in children.filter_map(|entry| entry.ok()) {
                let manifest_path = child.path().join("theme.json");
                if manifest_path.is_file() {
                    match fs::read_to_string(&manifest_path) {
                        Ok(text) => {
                            if serde_json::from_str::<Value>(&text).is_err() {
                                themes_ok = false;
                                theme_error = Some("主题清单 JSON 非法".to_string());
                                break;
                            }
                        }
                        Err(_) => {
                            themes_ok = false;
                            theme_error = Some("主题清单不可读".to_string());
                            break;
                        }
                    }
                }
            }
        }
    }
    let theme_summary = theme_error
        .clone()
        .unwrap_or_else(|| "主题清单校验通过".to_string());
    checks.push(health_summary_item(
        "themes",
        "主题清单",
        themes_ok,
        &theme_summary,
    ));
    if let Some(message) = theme_error {
        if fatal.is_none() {
            fatal = Some(message);
        }
    }
    let host_health = super::console::collect_site_health(state).await;
    let host_status = host_health
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("error");
    if let Some(items) = host_health.get("checks").and_then(Value::as_array) {
        for item in items {
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("error");
            checks.push(json!({
                "id": item.get("id").cloned().unwrap_or(Value::Null),
                "label": item.get("label").cloned().unwrap_or(Value::Null),
                "status": status,
                "ok": status == "ok",
                "summary": item.get("summary").cloned().unwrap_or(Value::String(String::new())),
            }));
        }
    }
    if host_status == "error" && fatal.is_none() {
        fatal = Some("站点健康检查存在异常项".to_string());
    }
    let failed_checks: Vec<String> = checks
        .iter()
        .filter(|check| check["status"] == "error")
        .filter_map(|check| check["id"].as_str().map(str::to_string))
        .collect();
    let has_warning = checks.iter().any(|check| check["status"] == "warning");
    let status = if fatal.is_some() || host_status == "error" || !failed_checks.is_empty() {
        "error"
    } else if has_warning || host_status == "warning" {
        "warning"
    } else {
        "ok"
    };
    let summary = json!({
        "status": status,
        "checkedAtMs": site_backup::now_unix_ms(),
        "checks": checks,
        "failedChecks": failed_checks,
        "restartRecommended": true,
    });
    (fatal, summary)
}

/// 应用后的健康检查：站点配置/状态可读、模板与插件清单合法、宿主健康检查无 error。
async fn post_apply_health(state: &PlatformWebState) -> Result<(), String> {
    let (fatal, _summary) = evaluate_post_upgrade_health(state).await;
    match fatal {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

/// 回滚点恢复后的健康检查摘要（复用应用后的同一套语义；不泄露敏感值）。
pub(crate) async fn restore_health_summary(state: &PlatformWebState) -> Value {
    evaluate_post_upgrade_health(state).await.1
}

/// 当前升级事务是否已切换发布且 `current` 已指向目标版本（重启后收尾/下次准备可直接清理）。
fn switched_to_current(data_dir: &Path, tx: &UpgradeTransaction) -> bool {
    if tx.stage != "switched" {
        return false;
    }
    site_backup::site_root_from_data_dir(data_dir)
        .and_then(|root| deployment::read_current_version(&root))
        .as_deref()
        == Some(tx.to_version.as_str())
}

async fn manual_deploy_fail(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    tx: Option<&UpgradeTransaction>,
    op: &str,
    form: DeploymentForm,
) -> Response {
    let version = tx.map(|value| value.to_version.as_str());
    let guidance = deployment::manual_guidance(form, version)
        .unwrap_or_else(|| "当前部署形态不支持原地升级".to_string());
    audit_upgrade(
        state,
        session,
        request_ctx,
        AUDIT_UPGRADE_FAIL,
        "failure",
        json!({
            "reason": "manual-deploy",
            "op": op,
            "deployment": form.as_str(),
            "toVersion": version,
            "rollbackPointId": tx.and_then(|value| value.rollback_point_id.clone()),
        }),
    )
    .await;
    json_error(StatusCode::CONFLICT, "upgrade.manual-deploy", guidance)
}

async fn switch_fail(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    tx: &UpgradeTransaction,
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> Response {
    let message = message.into();
    audit_upgrade(
        state,
        session,
        request_ctx,
        AUDIT_UPGRADE_FAIL,
        "failure",
        json!({
            "reason": "switch-failed",
            "stage": "switch",
            "op": "switch",
            "code": code,
            "toVersion": tx.to_version,
            "rollbackPointId": tx.rollback_point_id,
        }),
    )
    .await;
    json_error(status, code, message)
}

async fn apply_fail(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    tx: &UpgradeTransaction,
    message: &str,
) -> Response {
    // 自动回滚到升级准备时创建的升级回滚点，并清理事务与升级产物。
    let rollback_point_id = tx.rollback_point_id.clone().unwrap_or_default();
    let rollback_result = if rollback_point_id.is_empty() {
        Err("缺少升级回滚点".to_string())
    } else {
        super::rollback_points::restore_point_for_upgrade(state, &rollback_point_id)
            .await
            .map_err(|error| error.message)
    };
    // 回滚点恢复会还原其捕获的维护状态；这里以升级事务记录的准备前状态为准。
    let _ = super::console::set_maintenance_status(
        &state.data_dir,
        tx.maintenance_prev_enabled,
        tx.maintenance_prev_message.clone(),
    );
    let removed_staged = remove_staged_package(&state.data_dir, &tx.to_version);
    let removed_unpacked = remove_unpacked_package(&state.data_dir, &tx.to_version);
    let removed_release = site_backup::site_root_from_data_dir(&state.data_dir)
        .map(|root| {
            if deployment::read_current_version(&root).as_deref() == Some(tx.to_version.as_str()) {
                false
            } else {
                deployment::remove_release(&root, &tx.to_version)
            }
        })
        .unwrap_or(false);
    remove_upgrade_tx(&state.data_dir);
    let removed_switch_request = remove_switch_request(&state.data_dir);
    let rolled_back = rollback_result.is_ok();
    if rolled_back {
        super::rollback_points::audit_rollback(
            state,
            session,
            request_ctx,
            "success",
            json!({
                "op": "restore",
                "pointId": rollback_point_id,
                "auto": true,
                "reason": "upgrade.apply-failed",
            }),
        )
        .await;
    }
    audit_upgrade(
        state,
        session,
        request_ctx,
        AUDIT_UPGRADE_FAIL,
        "success",
        json!({
            "reason": "apply-failed",
            "stage": "apply",
            "toVersion": tx.to_version,
            "rollbackPointId": tx.rollback_point_id,
            "rolledBack": rolled_back,
            "stagedRemoved": removed_staged,
            "unpackedRemoved": removed_unpacked,
            "releaseRemoved": removed_release,
            "switchRequestRemoved": removed_switch_request,
        }),
    )
    .await;
    let failed_at_ms = site_backup::now_unix_ms();
    let _ = events::publish_event(
        &state.data_dir,
        "system.upgrade.failed",
        json!({
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "channel": tx.channel,
            "reason": "apply-failed",
            "code": "upgrade.apply-failed",
        }),
        failed_at_ms,
    );
    if rolled_back {
        let _ = events::publish_event(
            &state.data_dir,
            "system.upgrade.rollback",
            json!({
                "fromVersion": tx.from_version,
                "toVersion": tx.to_version,
                "rollbackPointId": rollback_point_id,
                "reason": "apply-failed",
            }),
            failed_at_ms,
        );
    }
    let detail = if rolled_back {
        format!("{message}；已自动回滚到升级回滚点 {rollback_point_id}")
    } else {
        format!("{message}；自动回滚失败，请手动使用升级回滚点恢复")
    };
    json_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "upgrade.apply-failed",
        detail,
    )
}

async fn upgrade_apply(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    if !body.iter().all(|value| value.is_ascii_whitespace())
        && serde_json::from_slice::<EmptyRequest>(&body).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "update.request",
            "应用更新包不接受未知字段（请求体为 {} 或空）",
        );
    }
    let _guard = match UpgradeOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return json_error(failure.status, failure.code, failure.message),
    };
    let tx = match read_upgrade_tx(&state.data_dir) {
        Ok(Some(tx)) => tx,
        Ok(None) => {
            return json_error(
                StatusCode::CONFLICT,
                "upgrade.none",
                "当前没有进行中的升级准备",
            )
        }
        Err(message) => return json_error(StatusCode::CONFLICT, "upgrade.transaction", message),
    };
    if tx.stage != "package-unpacked" {
        return json_error(
            StatusCode::CONFLICT,
            "upgrade.state",
            format!("当前升级事务处于 {}，尚不能应用到站点", tx.stage),
        );
    }
    let Some(root) = site_backup::site_root_from_data_dir(&state.data_dir) else {
        return json_error(
            StatusCode::CONFLICT,
            "upgrade.config",
            "升级应用仅支持站点目录模式",
        );
    };
    let form = deployment::detect_deployment_form();
    if form != DeploymentForm::Site {
        return manual_deploy_fail(&state, &session, &request_ctx, Some(&tx), "apply", form).await;
    }
    let unpacked_dir = root.join("updates/unpacked").join(&tx.to_version);
    if !unpacked_dir.is_dir() {
        return json_error(
            StatusCode::CONFLICT,
            "upgrade.state",
            "解包目录缺失，请重新解包更新包",
        );
    }
    // 收集解包文件并应用（跳过受保护的用户数据/配置路径）。
    let mut rel_files: Vec<String> = Vec::new();
    fn walk_unpacked(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<(), String> {
        let mut children: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|e| format!("读取解包目录失败：{e}"))?
            .filter_map(|entry| entry.ok().map(|value| value.path()))
            .collect();
        children.sort();
        for path in children {
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or_else(|| "解包文件名为非法 UTF-8".to_string())?
                .to_string();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta =
                fs::symlink_metadata(&path).map_err(|e| format!("读取解包文件信息失败：{e}"))?;
            if meta.is_dir() {
                walk_unpacked(&path, &rel, out)?;
            } else if meta.is_file() {
                out.push(rel);
            }
        }
        Ok(())
    }
    if let Err(message) = walk_unpacked(&unpacked_dir, "", &mut rel_files) {
        return apply_fail(&state, &session, &request_ctx, &tx, &message).await;
    }
    let mut files_applied: u64 = 0;
    let mut files_skipped: u64 = 0;
    for rel in &rel_files {
        if is_protected_site_path(rel) {
            files_skipped += 1;
            continue;
        }
        let source = unpacked_dir.join(package_rel_path(rel).unwrap_or_default());
        let data = match fs::read(&source) {
            Ok(data) => data,
            Err(_) => {
                return apply_fail(&state, &session, &request_ctx, &tx, "读取解包文件失败").await
            }
        };
        let target = root.join(package_rel_path(rel).unwrap_or_default());
        if let Err(message) = write_upgrade_file(&target, &data) {
            return apply_fail(&state, &session, &request_ctx, &tx, &message).await;
        }
        files_applied += 1;
    }
    if let Err(message) = post_apply_health(&state).await {
        return apply_fail(&state, &session, &request_ctx, &tx, &message).await;
    }
    // 安装发布目录 releases/<version>/（完整更新包载荷，跳过受保护路径）。
    let release_install = match deployment::install_release(
        &root,
        &tx.to_version,
        &unpacked_dir,
        &is_protected_site_path,
    ) {
        Ok(value) => value,
        Err(message) => {
            return apply_fail(&state, &session, &request_ctx, &tx, &message).await;
        }
    };
    // 成功：进入 applied（待重启生效），还原维护模式，清理升级产物并审计成功。
    let applied_at_ms = site_backup::now_unix_ms();
    let mut next = tx.clone();
    next.stage = "applied".to_string();
    next.updated_at_ms = applied_at_ms;
    next.applied_at_ms = Some(applied_at_ms);
    next.release = Some(ReleaseInfo {
        dir: format!("releases/{}", tx.to_version),
        files: release_install.files,
        bytes: release_install.bytes,
        installed_at_ms: applied_at_ms,
    });
    if write_private_upgrade_tx(&state.data_dir, &next).is_err() {
        return apply_fail(&state, &session, &request_ctx, &tx, "写入升级事务文件失败").await;
    }
    let _ = remove_staged_package(&state.data_dir, &tx.to_version);
    let _ = remove_unpacked_package(&state.data_dir, &tx.to_version);
    // 旧的切换请求随本次应用成功失效；自动安全更新会在响应返回后写入新的切换请求。
    remove_switch_request(&state.data_dir);
    let _ = super::console::set_maintenance_status(
        &state.data_dir,
        tx.maintenance_prev_enabled,
        tx.maintenance_prev_message.clone(),
    );
    audit_upgrade(
        &state,
        &session,
        &request_ctx,
        "system.upgrade.success",
        "success",
        json!({
            "stage": "applied",
            "trigger": tx.trigger,
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "sha256": tx.sha256,
            "keyFingerprint": tx.key_fingerprint,
            "rollbackPointId": tx.rollback_point_id,
            "filesApplied": files_applied,
            "filesSkipped": files_skipped,
            "release": format!("releases/{}", tx.to_version),
            "releaseFiles": release_install.files,
            "restartPending": true,
        }),
    )
    .await;
    let _ = events::publish_event(
        &state.data_dir,
        "system.upgrade.succeeded",
        json!({
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "version": tx.to_version,
            "channel": tx.channel,
            "stage": "applied",
        }),
        applied_at_ms,
    );
    let stored = load_state(&state.data_dir);
    let keys = update_trust_keys();
    let channel = super::console::saved_update_channel(&state.data_dir);
    Json(full_view(&state, &channel, &keys, &stored)).into_response()
}

/// 4D · 切换发布并安排重启：把 `current` 指向 `releases/<to_version>/`（要求事务处于 `applied`）。
/// - Unix：原子切换符号链接后直接拉起新发布目录中的程序（自重启），旧进程响应后优雅退出；
/// - Windows：写重启计划并启动 updater helper（持有重启锁），旧进程退出后 helper 切换目录联接并拉起；
/// - 容器 / systemd：不原地修改文件也不自重启，只返回重建/重新部署提示（409 `upgrade.manual-deploy`）。
async fn upgrade_switch(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    if !body.iter().all(|value| value.is_ascii_whitespace())
        && serde_json::from_slice::<EmptyRequest>(&body).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "update.request",
            "切换发布不接受未知字段（请求体为 {} 或空）",
        );
    }
    switch_release_inner(&state, &session, &request_ctx).await
}

/// 发布切换与重启的共享实现：控制台手动切换与自动安全更新的切换请求 watcher 共用同一路径
/// （审计身份由传入会话决定：系统会话 `account_id` 为空时记为 `system` 且 `auto: true`）。
async fn switch_release_inner(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
) -> Response {
    let state = state.clone();
    let session = session.clone();
    let request_ctx = request_ctx.clone();
    let _guard = match UpgradeOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return json_error(failure.status, failure.code, failure.message),
    };
    // 一旦进入切换流程（手动或 watcher 消费），旧的切换请求立即失效，避免重入或被二次消费。
    remove_switch_request(&state.data_dir);
    let tx = match read_upgrade_tx(&state.data_dir) {
        Ok(Some(tx)) => tx,
        Ok(None) => {
            return json_error(
                StatusCode::CONFLICT,
                "upgrade.none",
                "当前没有进行中的升级准备",
            )
        }
        Err(message) => return json_error(StatusCode::CONFLICT, "upgrade.transaction", message),
    };
    if tx.stage != "applied" {
        return json_error(
            StatusCode::CONFLICT,
            "upgrade.state",
            format!("当前升级事务处于 {}，尚不能切换发布", tx.stage),
        );
    }
    let form = deployment::detect_deployment_form();
    if form != DeploymentForm::Site {
        return manual_deploy_fail(&state, &session, &request_ctx, Some(&tx), "switch", form).await;
    }
    let Some(root) = site_backup::site_root_from_data_dir(&state.data_dir) else {
        return switch_fail(
            &state,
            &session,
            &request_ctx,
            &tx,
            StatusCode::CONFLICT,
            "upgrade.config",
            "发布切换仅支持站点目录模式",
        )
        .await;
    };
    let target_release = deployment::release_dir(&root, &tx.to_version);
    if !deployment::release_has_server(&target_release) {
        return switch_fail(
            &state,
            &session,
            &request_ctx,
            &tx,
            StatusCode::CONFLICT,
            "upgrade.state",
            "发布目录缺失或不完整，请重新应用更新包",
        )
        .await;
    }
    let original_args: Vec<String> = std::env::args().skip(1).collect();
    let switched_at_ms = site_backup::now_unix_ms();
    let restart_mode = deployment::restart_mode();
    let mut next = tx.clone();
    next.stage = "switched".to_string();
    next.updated_at_ms = switched_at_ms;
    next.switched_at_ms = Some(switched_at_ms);

    if cfg!(windows) {
        if let Err(message) = deployment::acquire_restart_lock(&state.data_dir) {
            return switch_fail(
                &state,
                &session,
                &request_ctx,
                &tx,
                StatusCode::CONFLICT,
                "upgrade.busy",
                message,
            )
            .await;
        }
        let plan_rel = match deployment::write_restart_plan(
            &state.data_dir,
            &root,
            &tx.to_version,
            &original_args,
        ) {
            Ok(value) => value,
            Err(message) => {
                deployment::release_restart_lock();
                return switch_fail(
                    &state,
                    &session,
                    &request_ctx,
                    &tx,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "upgrade.restart",
                    message,
                )
                .await;
            }
        };
        next.restart = Some(RestartInfo {
            mode: "helper".to_string(),
            scheduled_at_ms: switched_at_ms,
            launched_pid: None,
            helper_pid: None,
            plan_file: Some(plan_rel),
        });
        if let Err(message) = write_private_upgrade_tx(&state.data_dir, &next) {
            deployment::release_restart_lock();
            let _ = fs::remove_file(deployment::restart_plan_path(&state.data_dir));
            return switch_fail(
                &state,
                &session,
                &request_ctx,
                &tx,
                StatusCode::INTERNAL_SERVER_ERROR,
                "upgrade.io",
                format!("写入升级事务文件失败：{message}"),
            )
            .await;
        }
        let plan_abs = deployment::restart_plan_path(&state.data_dir);
        let helper_pid = match deployment::spawn_upgrade_helper(&plan_abs) {
            Ok(pid) => pid,
            Err(message) => {
                let _ = write_private_upgrade_tx(&state.data_dir, &tx);
                deployment::release_restart_lock();
                let _ = fs::remove_file(&plan_abs);
                return switch_fail(
                    &state,
                    &session,
                    &request_ctx,
                    &tx,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "upgrade.restart",
                    message,
                )
                .await;
            }
        };
        if let Some(info) = next.restart.as_mut() {
            info.helper_pid = Some(helper_pid);
        }
        let _ = write_private_upgrade_tx(&state.data_dir, &next);
        let pruned_releases = deployment::prune_releases(&root, deployment::MAX_RELEASES);
        let _ = deployment::cleanup_release_artifacts(&root);
        audit_upgrade(
            &state,
            &session,
            &request_ctx,
            "system.upgrade.success",
            "success",
            json!({
                "stage": "switched",
                "trigger": tx.trigger,
                "fromVersion": tx.from_version,
                "toVersion": tx.to_version,
                "sha256": tx.sha256,
                "keyFingerprint": tx.key_fingerprint,
                "rollbackPointId": tx.rollback_point_id,
                "release": format!("releases/{}", tx.to_version),
                "deployment": form.as_str(),
                "restartMode": restart_mode,
                "helperPid": helper_pid,
                "restartPending": true,
                "prunedReleases": pruned_releases,
            }),
        )
        .await;
        deployment::request_graceful_shutdown_soon();
        let stored = load_state(&state.data_dir);
        let keys = update_trust_keys();
        let channel = super::console::saved_update_channel(&state.data_dir);
        return Json(full_view_after_switch(
            &state, &channel, &keys, &stored, &next,
        ))
        .into_response();
    }

    let previous = deployment::read_current_version(&root);
    if let Err(message) = deployment::switch_current(&root, &tx.to_version) {
        return switch_fail(
            &state,
            &session,
            &request_ctx,
            &tx,
            StatusCode::INTERNAL_SERVER_ERROR,
            "upgrade.io",
            message,
        )
        .await;
    }
    let revert_current = |root: &Path, previous: &Option<String>| match previous {
        Some(version) => {
            if deployment::switch_current(root, version).is_err() {
                deployment::remove_current_link(root);
            }
        }
        None => {
            deployment::remove_current_link(root);
        }
    };
    if cfg!(unix) {
        let launched_pid =
            match deployment::spawn_self_restart(&root, &tx.to_version, &original_args) {
                Ok(pid) => pid,
                Err(message) => {
                    revert_current(&root, &previous);
                    return switch_fail(
                        &state,
                        &session,
                        &request_ctx,
                        &tx,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "upgrade.restart",
                        message,
                    )
                    .await;
                }
            };
        next.restart = Some(RestartInfo {
            mode: "self".to_string(),
            scheduled_at_ms: switched_at_ms,
            launched_pid: Some(launched_pid),
            helper_pid: None,
            plan_file: None,
        });
        if let Err(message) = write_private_upgrade_tx(&state.data_dir, &next) {
            deployment::terminate_spawned_process(launched_pid);
            revert_current(&root, &previous);
            return switch_fail(
                &state,
                &session,
                &request_ctx,
                &tx,
                StatusCode::INTERNAL_SERVER_ERROR,
                "upgrade.io",
                format!("写入升级事务文件失败：{message}"),
            )
            .await;
        }
        deployment::write_restart_result(
            &state.data_dir,
            &json!({
                "schema": 1,
                "ok": true,
                "mode": "self",
                "targetVersion": tx.to_version,
                "launchedPid": launched_pid,
                "scheduledAtMs": switched_at_ms,
            }),
        );
        let pruned_releases = deployment::prune_releases(&root, deployment::MAX_RELEASES);
        let _ = deployment::cleanup_release_artifacts(&root);
        audit_upgrade(
            &state,
            &session,
            &request_ctx,
            "system.upgrade.success",
            "success",
            json!({
                "stage": "switched",
                "trigger": tx.trigger,
                "fromVersion": tx.from_version,
                "toVersion": tx.to_version,
                "sha256": tx.sha256,
                "keyFingerprint": tx.key_fingerprint,
                "rollbackPointId": tx.rollback_point_id,
                "release": format!("releases/{}", tx.to_version),
                "deployment": form.as_str(),
                "restartMode": restart_mode,
                "launchedPid": launched_pid,
                "restartPending": true,
                "prunedReleases": pruned_releases,
            }),
        )
        .await;
        deployment::request_graceful_shutdown_soon();
    } else {
        // 其它平台：仅切换 current，等待人工重启。
        if let Err(message) = write_private_upgrade_tx(&state.data_dir, &next) {
            revert_current(&root, &previous);
            return switch_fail(
                &state,
                &session,
                &request_ctx,
                &tx,
                StatusCode::INTERNAL_SERVER_ERROR,
                "upgrade.io",
                format!("写入升级事务文件失败：{message}"),
            )
            .await;
        }
        audit_upgrade(
            &state,
            &session,
            &request_ctx,
            "system.upgrade.success",
            "success",
            json!({
                "stage": "switched",
                "trigger": tx.trigger,
                "fromVersion": tx.from_version,
                "toVersion": tx.to_version,
                "sha256": tx.sha256,
                "keyFingerprint": tx.key_fingerprint,
                "rollbackPointId": tx.rollback_point_id,
                "release": format!("releases/{}", tx.to_version),
                "deployment": form.as_str(),
                "restartMode": restart_mode,
                "restartPending": true,
            }),
        )
        .await;
    }
    let stored = load_state(&state.data_dir);
    let keys = update_trust_keys();
    let channel = super::console::saved_update_channel(&state.data_dir);
    Json(full_view_after_switch(
        &state, &channel, &keys, &stored, &next,
    ))
    .into_response()
}

/// 新进程启动收尾：若升级事务处于 `switched` 且 `current` 已指向目标发布，说明新版本已成功启动；
/// 清理事务、保留最近发布、更新重启结果并审计 `system.upgrade.success`（`stage: restarted`）。
pub(crate) async fn finalize_restart_on_boot(data_dir: &Path, auth: &PlatformAuth) {
    let Some(root) = site_backup::site_root_from_data_dir(data_dir) else {
        return;
    };
    let Ok(Some(tx)) = read_upgrade_tx(data_dir) else {
        return;
    };
    if tx.stage != "switched" {
        return;
    }
    if deployment::read_current_version(&root).as_deref() != Some(tx.to_version.as_str()) {
        return;
    }
    let pruned_releases = deployment::prune_releases(&root, deployment::MAX_RELEASES);
    let _ = deployment::cleanup_release_artifacts(&root);
    if let Some(mut result) = deployment::read_restart_result(data_dir) {
        if let Some(object) = result.as_object_mut() {
            object.insert("ok".to_string(), json!(true));
            object.insert(
                "finalizedAtMs".to_string(),
                json!(site_backup::now_unix_ms()),
            );
        }
        deployment::write_restart_result(data_dir, &result);
    }
    remove_upgrade_tx(data_dir);
    remove_switch_request(data_dir);
    auth.record_instance_audit(
        None,
        "system",
        "system.upgrade.success",
        "success",
        None,
        Some("site"),
        Some("upgrade"),
        json!({
            "stage": "restarted",
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "sha256": tx.sha256,
            "keyFingerprint": tx.key_fingerprint,
            "rollbackPointId": tx.rollback_point_id,
            "release": format!("releases/{}", tx.to_version),
            "restartMode": tx.restart.as_ref().map(|info| info.mode.clone()),
            "trigger": tx.trigger,
            "auto": tx.trigger.as_deref() == Some("auto"),
            "prunedReleases": pruned_releases,
        }),
    )
    .await;
}

/* -------------------- 自动安全更新（4F-3 · update.auto 内置任务） -------------------- */

async fn audit_switch_request_system(state: &PlatformWebState, outcome: &str, detail: Value) {
    record_upgrade_audit(state, None, None, AUDIT_SWITCH_REQUEST, outcome, detail).await;
}

/// 服务端 watcher 的单次检查：读取并校验 `upgrade-switch-request.json`。
/// - 无效/过期/部署形态不符/事务不匹配 → 删除请求并审计 `system.upgrade.switch-request`（failure），
///   不重试、不改动事务（保持 applied）；
/// - 有效 → 先删请求防重入，再以系统会话（actorType=system、auto: true、固定 request id
///   `auto-switch-request`）调用与手动切换相同的 `switch_release_inner` 实现（切换并重启）。
async fn process_switch_request_once(state: &PlatformWebState) -> SwitchRequestOutcome {
    let path = switch_request_path(&state.data_dir);
    if !path.is_file() {
        return SwitchRequestOutcome::None;
    }
    let now_ms = site_backup::now_unix_ms();
    let request = match read_switch_request(&state.data_dir) {
        Ok(Some(request)) => request,
        _ => {
            let _ = fs::remove_file(&path);
            audit_switch_request_system(
                state,
                "failure",
                json!({
                    "reason": SwitchRequestReject::Invalid.reason(),
                    "code": SwitchRequestReject::Invalid.code(),
                }),
            )
            .await;
            return SwitchRequestOutcome::Dropped;
        }
    };
    let form = deployment::detect_deployment_form();
    let current_tx = read_upgrade_tx(&state.data_dir).ok().flatten();
    if let Err(reject) = validate_switch_request(&request, current_tx.as_ref(), now_ms, form) {
        let _ = fs::remove_file(&path);
        let mut detail = json!({
            "reason": reject.reason(),
            "code": reject.code(),
            "toVersion": request.to_version,
            "source": request.source,
            "requestedAtMs": request.requested_at_ms,
        });
        if let Some(tx) = current_tx.as_ref() {
            if let Some(object) = detail.as_object_mut() {
                object.insert("stage".to_string(), json!(tx.stage));
            }
        }
        if reject == SwitchRequestReject::Deployment {
            if let Some(object) = detail.as_object_mut() {
                object.insert("deployment".to_string(), json!(form.as_str()));
            }
        }
        audit_switch_request_system(state, "failure", detail).await;
        return SwitchRequestOutcome::Dropped;
    }
    // 消费请求：先删除请求文件再执行切换，确保不会重入或重复消费。
    if fs::remove_file(&path).is_err() {
        audit_switch_request_system(
            state,
            "failure",
            json!({
                "reason": "switch-request-consume-failed",
                "code": "upgrade.switch-request-io",
                "toVersion": request.to_version,
            }),
        )
        .await;
        return SwitchRequestOutcome::Consumed;
    }
    audit_switch_request_system(
        state,
        "success",
        json!({
            "toVersion": request.to_version,
            "source": request.source,
            "requestedAtMs": request.requested_at_ms,
            "trigger": "auto",
            "requestId": AUTO_SWITCH_REQUEST_ID,
        }),
    )
    .await;
    let session = auto_system_session();
    let request_ctx = RequestContext {
        request_id: AUTO_SWITCH_REQUEST_ID.to_string(),
    };
    // 切换失败保留 applied（由切换实现写 system.upgrade.fail 审计），不重建请求、不循环重试。
    let _ = switch_release_inner(state, &session, &request_ctx).await;
    SwitchRequestOutcome::Consumed
}

/// 启动平台路由后挂载的轻量切换请求 watcher（轮询 `data/ops/upgrade-switch-request.json`）。
/// 间隔由 `HIVEPOST_SWITCH_REQUEST_POLL_MS` 控制（默认 2000ms；0 关闭 watcher，供测试禁用）。
pub(crate) fn spawn_switch_request_watcher(state: PlatformWebState) {
    let poll_ms = env::var(SWITCH_REQUEST_POLL_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(SWITCH_REQUEST_WATCHER_DEFAULT_MS);
    if poll_ms == 0 {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let interval_ms = poll_ms.max(SWITCH_REQUEST_WATCHER_MIN_MS);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match process_switch_request_once(&state).await {
                SwitchRequestOutcome::None | SwitchRequestOutcome::Dropped => continue,
                SwitchRequestOutcome::Consumed => break,
            }
        }
    });
}

const AUTO_RETRY_COOLDOWN_MS: u64 = 6 * 3_600_000;
const AUTO_UPGRADE_REQUEST_ID: &str = "auto-security-update";

fn auto_system_session() -> PlatformSession {
    PlatformSession {
        session_id: "system-auto-update".to_string(),
        account_id: String::new(),
        username: "system".to_string(),
        public_handle: "system".to_string(),
        display_name: "自动安全更新".to_string(),
        status: "active".to_string(),
        workspace_id: None,
        workspace_role: None,
        workspace_slug: None,
        workspace_name: None,
        instance_admin: true,
        csrf_token: String::new(),
        expires_at_ms: u64::MAX,
        password_change_required: false,
        totp_enabled: false,
    }
}

fn auto_code_static(code: &str) -> &'static str {
    match code {
        "update.source" => "update.source",
        "update.fetch" => "update.fetch",
        "update.channel" => "update.channel",
        "update.manifest" => "update.manifest",
        "update.signature" => "update.signature",
        "update.trust-root" => "update.trust-root",
        "update.platform" => "update.platform",
        "update.downgrade" => "update.downgrade",
        "update.source-too-old" => "update.source-too-old",
        "update.state" => "update.state",
        "update.state-ahead" => "update.state-ahead",
        "update.schema-range" => "update.schema-range",
        "update.incompatible" => "update.incompatible",
        "upgrade.not-available" => "upgrade.not-available",
        "upgrade.in-progress" => "upgrade.in-progress",
        "upgrade.none" => "upgrade.none",
        "upgrade.state" => "upgrade.state",
        "upgrade.source" => "upgrade.source",
        "upgrade.fetch" => "upgrade.fetch",
        "upgrade.package-size" => "upgrade.package-size",
        "upgrade.package-hash" => "upgrade.package-hash",
        "upgrade.package" => "upgrade.package",
        "upgrade.config" => "upgrade.config",
        "upgrade.transaction" => "upgrade.transaction",
        "upgrade.io" => "upgrade.io",
        "upgrade.unpack" => "upgrade.unpack",
        "upgrade.apply-failed" => "upgrade.apply-failed",
        "upgrade.rollback-point" => "upgrade.rollback-point",
        "upgrade.manual-deploy" => "upgrade.manual-deploy",
        _ => "upgrade.auto-failed",
    }
}

async fn response_parts(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap_or_else(|_| Bytes::new());
    let value = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn record_auto_attempt(
    data_dir: &Path,
    version: &str,
    outcome: &str,
    code: Option<&str>,
    now_ms: u64,
) {
    let mut stored = load_state(data_dir);
    stored.auto_last_attempt = Some(json!({
        "version": version,
        "outcome": outcome,
        "code": code,
        "atMs": now_ms,
    }));
    let _ = save_state(data_dir, &stored);
}

fn save_auto_error(data_dir: &Path, failure: &CheckFailure, now_ms: u64) {
    let mut stored = load_state(data_dir);
    stored.last_error = Some(json!({
        "atMs": now_ms,
        "code": failure.code,
        "message": failure.message,
        "channel": "security",
        "source": "feed",
        "auto": true,
    }));
    let _ = save_state(data_dir, &stored);
}

/// 自动安全更新在暂存/解包/应用前置阶段失败时清理现场：还原准备前维护状态、清理暂存与解包目录、
/// 删除事务并审计 `system.upgrade.fail` 与失败事件（保留已创建的升级回滚点）。
async fn cleanup_auto_failed_upgrade(
    state: &PlatformWebState,
    tx: &UpgradeTransaction,
    stage: &str,
    code: &str,
    message: &str,
    now_ms: u64,
) {
    if !upgrade_tx_path(&state.data_dir).exists() {
        return;
    }
    let _ = super::console::set_maintenance_status(
        &state.data_dir,
        tx.maintenance_prev_enabled,
        tx.maintenance_prev_message.clone(),
    );
    let removed_staged = remove_staged_package(&state.data_dir, &tx.to_version);
    let removed_unpacked = remove_unpacked_package(&state.data_dir, &tx.to_version);
    remove_upgrade_tx(&state.data_dir);
    let removed_switch_request = remove_switch_request(&state.data_dir);
    audit_upgrade_system(
        state,
        AUDIT_UPGRADE_FAIL,
        "success",
        json!({
            "reason": "auto-failed",
            "stage": stage,
            "code": code,
            "trigger": "auto",
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "rollbackPointId": tx.rollback_point_id,
            "maintenanceRestored": true,
            "stagedRemoved": removed_staged,
            "unpackedRemoved": removed_unpacked,
            "switchRequestRemoved": removed_switch_request,
            "message": message,
        }),
    )
    .await;
    let _ = events::publish_event(
        &state.data_dir,
        "system.upgrade.failed",
        json!({
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "channel": "security",
            "trigger": "auto",
            "stage": stage,
            "reason": "auto-failed",
            "code": code,
        }),
        now_ms,
    );
}

/// `tasks.rs` 的 `update.auto` 任务实现：仅当实例管理员显式开启、处于维护窗口（或窗口未启用）、
/// 站点目录部署且无进行中升级事务时，只检查 `security` 通道官方签名清单；通过 4A 全量门控后复用
/// 升级事务（升级锁、维护模式、自动回滚点）、暂存、解包、应用与健康检查；应用成功到 `applied`
/// 后写入 `upgrade-switch-request.json`，由服务端 watcher 自动执行发布切换与重启并由新进程收尾；
/// 容器/systemd 形态保持 manual-deploy 提示。
pub(crate) async fn run_auto_security_in_ops(
    ctx: &super::tasks::TaskRunContext<'_>,
) -> Result<(String, Option<Value>), super::PlatformError> {
    use super::PlatformError;
    let settings = super::console::saved_update_settings(ctx.data_dir);
    if !settings.auto_security_enabled {
        return Err(PlatformError::new(
            "update.auto-disabled",
            "自动安全更新未开启（仅实例管理员可显式开启）",
        ));
    }
    let now_ms = site_backup::now_unix_ms();
    if !maintenance_window_allows(&settings.maintenance_window, now_ms) {
        return Ok((
            "不在维护窗口内，跳过自动安全更新".to_string(),
            Some(json!({ "status": "outside-window" })),
        ));
    }
    let form = deployment::detect_deployment_form();
    if form != DeploymentForm::Site {
        return Ok((
            "当前部署形态不支持原地自动安装，跳过自动安全更新".to_string(),
            Some(json!({
                "status": "manual-deploy",
                "deployment": form.as_str(),
                "guidance": deployment::manual_guidance(form, None),
            })),
        ));
    }
    if upgrade_tx_path(ctx.data_dir).exists() {
        return Ok((
            "已有进行中的升级事务，跳过自动安全更新".to_string(),
            Some(json!({ "status": "upgrade-in-progress" })),
        ));
    }
    if update_feed_url().is_none() {
        let failure = fail_code(
            "update.source",
            StatusCode::CONFLICT,
            format!("未配置更新源（{UPDATE_FEED_URL_ENV}），无法自动检查安全更新"),
        );
        save_auto_error(ctx.data_dir, &failure, now_ms);
        return Err(PlatformError::new("update.source", failure.message));
    }
    let state = super::agent::build_ops_state(ctx).await?;
    let keys = update_trust_keys();
    let raw_value = match resolve_manifest_value(None).await {
        Ok(value) => value,
        Err(failure) => {
            save_auto_error(&state.data_dir, &failure, now_ms);
            state
                .auth
                .record_instance_audit(
                    None,
                    "system",
                    AUDIT_ACTION,
                    "failure",
                    None,
                    Some("site"),
                    Some("update"),
                    json!({
                        "channel": "security",
                        "source": "feed",
                        "code": failure.code,
                        "fromVersion": env!("CARGO_PKG_VERSION"),
                        "auto": true,
                    }),
                )
                .await;
            return Err(PlatformError::new(failure.code, failure.message));
        }
    };
    let evaluated =
        match evaluate_update(&state, "security", "feed", raw_value, &keys, now_ms).await {
            Ok(value) => value,
            Err(failure) => {
                if failure.code == "update.channel" {
                    state
                        .auth
                        .record_instance_audit(
                            None,
                            "system",
                            AUDIT_ACTION,
                            "failure",
                            None,
                            Some("site"),
                            Some("update"),
                            json!({
                                "channel": "security",
                                "source": "feed",
                                "code": failure.code,
                                "fromVersion": env!("CARGO_PKG_VERSION"),
                                "auto": true,
                            }),
                        )
                        .await;
                    return Ok((
                        "更新源当前清单不是 security 通道，跳过自动安装".to_string(),
                        Some(json!({ "status": "channel-mismatch", "code": "update.channel" })),
                    ));
                }
                save_auto_error(&state.data_dir, &failure, now_ms);
                state
                    .auth
                    .record_instance_audit(
                        None,
                        "system",
                        AUDIT_ACTION,
                        "failure",
                        None,
                        Some("site"),
                        Some("update"),
                        json!({
                            "channel": "security",
                            "source": "feed",
                            "code": failure.code,
                            "fromVersion": env!("CARGO_PKG_VERSION"),
                            "auto": true,
                        }),
                    )
                    .await;
                return Err(PlatformError::new(failure.code, failure.message));
            }
        };
    let mut stored = load_state(&state.data_dir);
    let prior_attempt = stored.auto_last_attempt.clone();
    stored.last_check = Some(evaluated.check.clone());
    stored.last_error = None;
    let mut announce = false;
    if evaluated.status == "available"
        && stored.announced_version.as_deref() != Some(evaluated.version.as_str())
    {
        stored.announced_version = Some(evaluated.version.clone());
        announce = true;
    }
    if let Err(error) = save_state(&state.data_dir, &stored) {
        return Err(PlatformError::new("console.io", error));
    }
    if announce {
        let _ = events::publish_event(
            &state.data_dir,
            "system.upgrade.available",
            json!({
                "version": evaluated.version,
                "fromVersion": env!("CARGO_PKG_VERSION"),
                "channel": "security",
                "sha256": evaluated.package_sha256,
                "auto": true,
            }),
            now_ms,
        );
    }
    state
        .auth
        .record_instance_audit(
            None,
            "system",
            AUDIT_ACTION,
            "success",
            None,
            Some("site"),
            Some("update"),
            json!({
                "channel": "security",
                "source": "feed",
                "status": evaluated.status,
                "version": evaluated.version,
                "fromVersion": env!("CARGO_PKG_VERSION"),
                "sha256": evaluated.package_sha256,
                "keyFingerprint": evaluated.key_fingerprint,
                "blockerCount": evaluated.blocker_count,
                "auto": true,
            }),
        )
        .await;

    if evaluated.status == "up-to-date" {
        return Ok((
            format!("当前已是最新版本 v{}，无需自动更新", evaluated.version),
            Some(json!({ "status": "up-to-date", "version": evaluated.version })),
        ));
    }
    if evaluated.status != "available" {
        audit_upgrade_system(
            &state,
            AUDIT_UPGRADE_START,
            "failure",
            json!({
                "stage": "preflight",
                "code": "update.incompatible",
                "channel": "security",
                "source": "feed",
                "fromVersion": env!("CARGO_PKG_VERSION"),
                "toVersion": evaluated.version,
                "blockerCount": evaluated.blocker_count,
                "auto": true,
            }),
        )
        .await;
        record_auto_attempt(
            &state.data_dir,
            &evaluated.version,
            "failed",
            Some("update.incompatible"),
            now_ms,
        );
        return Err(PlatformError::new(
            "update.incompatible",
            "存在与目标版本不兼容的已安装扩展，自动安全更新已被阻断",
        ));
    }
    if let Some(last) = prior_attempt.as_ref() {
        let same_failed = last.get("version").and_then(Value::as_str)
            == Some(evaluated.version.as_str())
            && last.get("outcome").and_then(Value::as_str) == Some("failed");
        let last_at = last.get("atMs").and_then(Value::as_u64).unwrap_or(0);
        if same_failed && now_ms.saturating_sub(last_at) < AUTO_RETRY_COOLDOWN_MS {
            return Ok((
                format!(
                    "安全更新 v{} 上次自动更新失败，冷却中，稍后重试",
                    evaluated.version
                ),
                Some(json!({
                    "status": "cooldown",
                    "version": evaluated.version,
                    "lastAttempt": last,
                })),
            ));
        }
    }

    let tx =
        match prepare_upgrade_from_evaluated(&state, "security", &evaluated, now_ms, Some("auto"))
            .await
        {
            Ok(tx) => tx,
            Err(prepare_failure) => {
                let failure = prepare_failure.failure;
                audit_upgrade_system(
                    &state,
                    AUDIT_UPGRADE_START,
                    "failure",
                    json!({
                        "stage": "preflight",
                        "code": failure.code,
                        "channel": "security",
                        "source": "feed",
                        "fromVersion": env!("CARGO_PKG_VERSION"),
                        "toVersion": evaluated.version,
                        "blockerCount": prepare_failure
                            .blockers
                            .as_ref()
                            .map(Vec::len)
                            .unwrap_or(0),
                        "auto": true,
                    }),
                )
                .await;
                record_auto_attempt(
                    &state.data_dir,
                    &evaluated.version,
                    "failed",
                    Some(failure.code),
                    now_ms,
                );
                return Err(PlatformError::new(failure.code, failure.message));
            }
        };
    super::rollback_points::audit_rollback_system(
        &state,
        "success",
        json!({
            "op": "create",
            "trigger": "upgrade",
            "auto": true,
            "pointId": tx.rollback_point_id,
            "toVersion": tx.to_version,
            "sha256": tx.sha256,
        }),
    )
    .await;
    audit_upgrade_system(
        &state,
        AUDIT_UPGRADE_START,
        "success",
        json!({
            "stage": tx.stage,
            "trigger": "auto",
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "channel": tx.channel,
            "sha256": tx.sha256,
            "keyFingerprint": tx.key_fingerprint,
            "rollbackPointId": tx.rollback_point_id,
            "maintenanceEnabled": true,
            "auto": true,
        }),
    )
    .await;

    let session = auto_system_session();
    let request_ctx = RequestContext {
        request_id: AUTO_UPGRADE_REQUEST_ID.to_string(),
    };
    // 暂存（官方源下载）、解包校验、应用到站点（含健康检查与失败自动回滚）复用控制台同一实现；
    // 合成系统会话（account_id 为空）使审计记录为 system 身份且请求 id 固定为 auto-security-update。
    let stage_response =
        stage_upgrade_package(&state, &session, &request_ctx, StageInput::Feed).await;
    let (stage_status, stage_body) = response_parts(stage_response).await;
    if !stage_status.is_success() {
        let code = stage_body
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("upgrade.auto-failed");
        let message = stage_body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("自动暂存更新包失败");
        let failed_at = site_backup::now_unix_ms();
        cleanup_auto_failed_upgrade(&state, &tx, "staging", code, message, failed_at).await;
        record_auto_attempt(
            &state.data_dir,
            &tx.to_version,
            "failed",
            Some(code),
            failed_at,
        );
        return Err(PlatformError::new(auto_code_static(code), message));
    }
    let unpack_response = upgrade_unpack(
        State(state.clone()),
        Extension(session.clone()),
        Extension(request_ctx.clone()),
        Bytes::new(),
    )
    .await;
    let (unpack_status, unpack_body) = response_parts(unpack_response).await;
    if !unpack_status.is_success() {
        let code = unpack_body
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("upgrade.auto-failed");
        let message = unpack_body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("自动解包校验更新包失败");
        let failed_at = site_backup::now_unix_ms();
        cleanup_auto_failed_upgrade(&state, &tx, "unpacking", code, message, failed_at).await;
        record_auto_attempt(
            &state.data_dir,
            &tx.to_version,
            "failed",
            Some(code),
            failed_at,
        );
        return Err(PlatformError::new(auto_code_static(code), message));
    }
    let apply_response = upgrade_apply(
        State(state.clone()),
        Extension(session.clone()),
        Extension(request_ctx.clone()),
        Bytes::new(),
    )
    .await;
    let (apply_status, apply_body) = response_parts(apply_response).await;
    if !apply_status.is_success() {
        let code = apply_body
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("upgrade.auto-failed");
        let message = apply_body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("自动应用更新包失败");
        let failed_at = site_backup::now_unix_ms();
        if upgrade_tx_path(&state.data_dir).exists() {
            cleanup_auto_failed_upgrade(&state, &tx, "apply", code, message, failed_at).await;
        }
        record_auto_attempt(
            &state.data_dir,
            &tx.to_version,
            "failed",
            Some(code),
            failed_at,
        );
        return Err(PlatformError::new(auto_code_static(code), message));
    }
    let applied_at = site_backup::now_unix_ms();
    // 应用成功且事务为 applied/trigger=auto/security（站点形态）时写入切换重启请求，
    // 由运行中的服务端 watcher 校验后自动执行发布切换与重启，新进程启动收尾到 restarted。
    let applied_tx = match read_upgrade_tx(&state.data_dir) {
        Ok(Some(current))
            if current.stage == "applied"
                && current.trigger.as_deref() == Some("auto")
                && current.channel == "security"
                && form == DeploymentForm::Site =>
        {
            Some(current)
        }
        _ => None,
    };
    let switch_requested = match applied_tx.as_ref() {
        Some(current) => write_switch_request(&state.data_dir, current, "auto", applied_at).is_ok(),
        None => false,
    };
    record_auto_attempt(&state.data_dir, &tx.to_version, "applied", None, applied_at);
    let summary = if switch_requested {
        format!(
            "已自动安装安全更新 v{}（当前运行 v{}），已请求服务端切换发布并重启",
            tx.to_version, tx.from_version
        )
    } else {
        format!(
            "已自动安装安全更新 v{}（当前运行 v{}），等待管理员在更新页切换到新发布并重启",
            tx.to_version, tx.from_version
        )
    };
    Ok((
        summary,
        Some(json!({
            "status": "applied",
            "trigger": "auto",
            "fromVersion": tx.from_version,
            "toVersion": tx.to_version,
            "channel": "security",
            "rollbackPointId": tx.rollback_point_id,
            "release": format!("releases/{}", tx.to_version),
            "restartPending": true,
            "switchRequested": switch_requested,
        })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_url_parsing_requires_http_or_https_and_rejects_userinfo_or_query_authority() {
        let parsed = parse_http_url("https://updates.example.com/feed/stable.json").unwrap();
        assert!(parsed.tls);
        assert_eq!(parsed.host, "updates.example.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.path, "/feed/stable.json");

        let plain = parse_http_url("http://127.0.0.1:8080").unwrap();
        assert!(!plain.tls);
        assert_eq!(plain.host, "127.0.0.1");
        assert_eq!(plain.port, 8080);
        assert_eq!(plain.path, "/");

        for bad in [
            "",
            "ftp://example.com/x",
            "https://user:pass@example.com/x",
            "https://example.com/x#frag",
            "https://example.com:0/x",
            "https://exa mple.com/x",
            "file:///etc/passwd",
        ] {
            assert!(parse_http_url(bad).is_none(), "应拒绝非法更新源地址：{bad}");
        }
    }

    #[test]
    fn maintenance_window_covers_weekdays_overnight_and_next_bounds() {
        // 1970-01-01 00:00 UTC 是星期四（ISO 4）。
        let thursday_midnight = 0u64;
        let disabled = MaintenanceWindow::default();
        assert!(maintenance_window_allows(&disabled, thursday_midnight));
        let disabled_state = maintenance_window_state(&disabled, thursday_midnight);
        assert_eq!(disabled_state["enabled"], false);
        assert_eq!(disabled_state["allowedNow"], true);
        assert!(disabled_state["nextStartAtMs"].is_null());

        let window = MaintenanceWindow {
            enabled: true,
            weekdays: vec![4],
            start_minute: 0,
            duration_minutes: 60,
        };
        window.validate().unwrap();
        assert!(maintenance_window_allows(&window, thursday_midnight));
        let inside = maintenance_window_state(&window, thursday_midnight + 10 * MINUTE_MS);
        assert_eq!(inside["inWindow"], true);
        assert_eq!(inside["windowEndsAtMs"], 60 * MINUTE_MS);
        assert_eq!(inside["nextStartAtMs"], WEEK_MS);
        let after = thursday_midnight + 90 * MINUTE_MS;
        assert!(!maintenance_window_allows(&window, after));
        let outside = maintenance_window_state(&window, after);
        assert_eq!(outside["inWindow"], false);
        assert_eq!(outside["allowedNow"], false);
        assert_eq!(outside["nextStartAtMs"], WEEK_MS);
        assert!(outside["windowEndsAtMs"].is_null());

        // 跨午夜：周四 23:00 起 120 分钟，周五 00:30 仍开放、02:30 关闭。
        let overnight = MaintenanceWindow {
            enabled: true,
            weekdays: vec![4],
            start_minute: 23 * 60,
            duration_minutes: 120,
        };
        assert!(!maintenance_window_allows(&overnight, 22 * 60 * MINUTE_MS));
        assert!(maintenance_window_allows(
            &overnight,
            23 * 60 * MINUTE_MS + 30 * MINUTE_MS
        ));
        assert!(maintenance_window_allows(
            &overnight,
            DAY_MS + 30 * MINUTE_MS
        ));
        assert!(!maintenance_window_allows(
            &overnight,
            DAY_MS + 2 * 60 * MINUTE_MS + 30 * MINUTE_MS
        ));
        let overnight_state = maintenance_window_state(&overnight, DAY_MS + 30 * MINUTE_MS);
        assert_eq!(overnight_state["windowEndsAtMs"], DAY_MS + 60 * MINUTE_MS);

        for bad in [
            MaintenanceWindow {
                enabled: true,
                weekdays: vec![],
                start_minute: 0,
                duration_minutes: 60,
            },
            MaintenanceWindow {
                enabled: true,
                weekdays: vec![0],
                start_minute: 0,
                duration_minutes: 60,
            },
            MaintenanceWindow {
                enabled: true,
                weekdays: vec![1, 1],
                start_minute: 0,
                duration_minutes: 60,
            },
            MaintenanceWindow {
                enabled: true,
                weekdays: vec![1],
                start_minute: 1440,
                duration_minutes: 60,
            },
            MaintenanceWindow {
                enabled: true,
                weekdays: vec![1],
                start_minute: 0,
                duration_minutes: 10,
            },
            MaintenanceWindow {
                enabled: true,
                weekdays: vec![1],
                start_minute: 0,
                duration_minutes: 721,
            },
        ] {
            assert!(bad.validate().is_err(), "应拒绝非法维护窗口：{bad:?}");
            assert!(!maintenance_window_allows(&bad, 0));
        }

        // 归一化：旧设置缺字段保持默认关闭；非法窗口回退默认并关闭自动安全更新。
        let legacy: UpdateSettings = serde_json::from_str(r#"{"channel":"security"}"#).unwrap();
        assert_eq!(legacy.channel, "security");
        assert!(!legacy.auto_security_enabled);
        assert!(!legacy.maintenance_window.enabled);
        let bad_settings = UpdateSettings {
            channel: "nightly".to_string(),
            auto_security_enabled: true,
            maintenance_window: MaintenanceWindow {
                enabled: true,
                weekdays: vec![],
                start_minute: 0,
                duration_minutes: 60,
            },
        }
        .normalized();
        assert_eq!(bad_settings.channel, "stable");
        assert!(!bad_settings.auto_security_enabled);
        assert!(!bad_settings.maintenance_window.enabled);
    }

    #[test]
    fn switch_request_validation_checks_schema_time_deployment_and_transaction_match() {
        let now = 100_000_000u64;
        let tx = UpgradeTransaction {
            schema: UPGRADE_TX_SCHEMA,
            token: "a".repeat(32),
            stage: "applied".to_string(),
            from_version: "0.3.2".to_string(),
            to_version: "0.4.0".to_string(),
            channel: "security".to_string(),
            trigger: Some("auto".to_string()),
            sha256: "b".repeat(64),
            key_fingerprint: "c".repeat(16),
            rollback_point_id: Some("rp-1".to_string()),
            package_url: None,
            package_size_bytes: 10,
            staged: None,
            unpacked: None,
            applied_at_ms: Some(now - 1000),
            release: None,
            switched_at_ms: None,
            restart: None,
            maintenance_prev_enabled: false,
            maintenance_prev_message: None,
            started_at_ms: now - 5000,
            updated_at_ms: now - 1000,
        };
        let valid = SwitchRequest {
            schema: SWITCH_REQUEST_SCHEMA,
            token: "a".repeat(32),
            to_version: "0.4.0".to_string(),
            requested_at_ms: now - 500,
            source: "auto".to_string(),
        };
        assert_eq!(
            validate_switch_request(&valid, Some(&tx), now, DeploymentForm::Site),
            Ok(())
        );
        // 无效来源/版本。
        let mut bad_source = valid.clone();
        bad_source.source = "manual".to_string();
        assert_eq!(
            validate_switch_request(&bad_source, Some(&tx), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Invalid)
        );
        let mut bad_schema = valid.clone();
        bad_schema.schema = 2;
        assert_eq!(
            validate_switch_request(&bad_schema, Some(&tx), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Invalid)
        );
        // 过期（超过 TTL）与未来时间（超过允许偏差）均丢弃。
        let mut expired = valid.clone();
        expired.requested_at_ms = now - SWITCH_REQUEST_TTL_MS - 1;
        assert_eq!(
            validate_switch_request(&expired, Some(&tx), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Expired)
        );
        let mut future = valid.clone();
        future.requested_at_ms = now + SWITCH_REQUEST_FUTURE_SKEW_MS + 1;
        assert_eq!(
            validate_switch_request(&future, Some(&tx), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Expired)
        );
        // 非站点部署形态不原地切换。
        assert_eq!(
            validate_switch_request(&valid, Some(&tx), now, DeploymentForm::Container),
            Err(SwitchRequestReject::Deployment)
        );
        // 事务不存在或不在 applied 阶段 → stale。
        assert_eq!(
            validate_switch_request(&valid, None, now, DeploymentForm::Site),
            Err(SwitchRequestReject::Stale)
        );
        let mut prepared = tx.clone();
        prepared.stage = "package-unpacked".to_string();
        assert_eq!(
            validate_switch_request(&valid, Some(&prepared), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Stale)
        );
        // 令牌/目标版本/触发来源/通道不匹配 → mismatch。
        let mut mismatch_token = valid.clone();
        mismatch_token.token = "d".repeat(32);
        assert_eq!(
            validate_switch_request(&mismatch_token, Some(&tx), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Mismatch)
        );
        let mut mismatch_version = valid.clone();
        mismatch_version.to_version = "0.4.1".to_string();
        assert_eq!(
            validate_switch_request(&mismatch_version, Some(&tx), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Mismatch)
        );
        let mut manual_tx = tx.clone();
        manual_tx.trigger = None;
        assert_eq!(
            validate_switch_request(&valid, Some(&manual_tx), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Mismatch)
        );
        let mut stable_tx = tx;
        stable_tx.channel = "stable".to_string();
        assert_eq!(
            validate_switch_request(&valid, Some(&stable_tx), now, DeploymentForm::Site),
            Err(SwitchRequestReject::Mismatch)
        );

        // 读写删往返 + 0600（Unix）。
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path();
        assert!(read_switch_request(data_dir).unwrap().is_none());
        write_switch_request(data_dir, &stable_tx, "auto", now - 10).unwrap();
        let stored = read_switch_request(data_dir).unwrap().unwrap();
        assert_eq!(stored.to_version, "0.4.0");
        assert_eq!(stored.source, "auto");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(switch_request_path(data_dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(remove_switch_request(data_dir));
        assert!(!remove_switch_request(data_dir));
        assert!(read_switch_request(data_dir).unwrap().is_none());
    }

    #[test]
    fn maintenance_window_state_reports_next_start_and_invalid_window_as_closed() {
        // 1970-01-01 00:00 UTC 是星期四（ISO 4）；周一 01:30 UTC 的下次开始 = 4 天 90 分钟。
        let window = MaintenanceWindow {
            enabled: true,
            weekdays: vec![1],
            start_minute: 90,
            duration_minutes: 30,
        };
        window.validate().unwrap();
        let state = maintenance_window_state(&window, 0);
        assert_eq!(state["enabled"], true);
        assert_eq!(state["allowedNow"], false);
        assert_eq!(state["inWindow"], false);
        assert_eq!(state["timezone"], "UTC");
        assert_eq!(state["nextStartAtMs"], json!(4 * DAY_MS + 90 * MINUTE_MS));
        assert!(state["windowEndsAtMs"].is_null());
        // 窗口内：结束时间 = 开始 + 持续时长，下次开始 = 一周后同一时刻。
        let start = 4 * DAY_MS + 90 * MINUTE_MS;
        let inside = maintenance_window_state(&window, start + 5 * MINUTE_MS);
        assert_eq!(inside["inWindow"], true);
        assert_eq!(inside["allowedNow"], true);
        assert_eq!(inside["windowEndsAtMs"], json!(start + 30 * MINUTE_MS));
        assert_eq!(inside["nextStartAtMs"], json!(start + WEEK_MS));
        // 非法窗口：即使 enabled 也 fail-closed。
        let bad = MaintenanceWindow {
            enabled: true,
            weekdays: vec![],
            start_minute: 0,
            duration_minutes: 60,
        };
        let bad_state = maintenance_window_state(&bad, 0);
        assert_eq!(bad_state["allowedNow"], false);
        assert_eq!(bad_state["inWindow"], false);
        assert!(bad_state["nextStartAtMs"].is_null());
        assert!(bad_state["windowEndsAtMs"].is_null());
    }

    #[test]
    fn http_response_parsing_handles_content_length_and_chunked_bodies() {
        let plain =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(
            parse_http_response(plain, MAX_FEED_BYTES, "更新源").unwrap(),
            b"{}"
        );

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_response(chunked, MAX_FEED_BYTES, "更新源").unwrap(),
            b"{\"a\":1}"
        );

        let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_http_response(not_found, MAX_FEED_BYTES, "更新源")
            .unwrap_err()
            .contains("404"));
    }
}
