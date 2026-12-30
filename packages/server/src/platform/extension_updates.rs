//! 升级系统 4E · 扩展更新管道（插件 / 主题 / 应用复用同一签名清单与更新流程）：
//!
//! - 检查：`POST /api/console/updates/extensions/check` 校验签名扩展更新清单
//!   （`extension-update-manifest` v1，官方更新公钥 `HIVEPOST_UPDATE_PUBLIC_KEY` 验签；离线清单或
//!   `HIVEPOST_EXTENSION_FEED_URL` 拉取），对比已安装插件（内核状态）/ 主题（主题装配）/
//!   平台应用（`hivepost_platform.server_apps`）版本，做 `requiresHost` 宿主版本门控、
//!   `minFromVersion` 最低来源版本与降级拒绝，产出逐项状态（available / up-to-date /
//!   downgrade / source-too-old / requires-host / not-installed / incompatible）；
//! - 状态：`data/ops/extension-update-state.json`（0600、原子写）；审计 `extension.update.check`；
//! - 仅实例管理员 + CSRF（由保护路由守卫强制）。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::site_backup;
use super::updates;
use super::web::PlatformWebState;
use super::workspace::{json_error, with_kernel};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::manifest::Manifest;
use hivepost_core::publish::{verify_package, PackageKind};
use hivepost_host::extension_update_manifest::{
    verify_extension_update_manifest, ExtensionUpdateEntry, VerifiedExtensionUpdateManifest,
    MAX_EXTENSION_PACKAGE_BYTES,
};
use hivepost_host::update_manifest::parse_version_triple;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub const EXTENSION_FEED_URL_ENV: &str = "HIVEPOST_EXTENSION_FEED_URL";
const STATE_REL: &str = "ops/extension-update-state.json";
const STATE_SCHEMA: u32 = 1;
const MAX_STATE_BYTES: u64 = 512 * 1024;
const AUDIT_CHECK: &str = "extension.update.check";

pub(crate) fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/updates/extensions", get(extensions_get))
        .route(
            "/api/console/updates/extensions/check",
            post(extensions_check),
        )
        .route(
            "/api/console/updates/extensions/stage",
            post(extension_stage),
        )
        .route(
            "/api/console/updates/extensions/upload",
            post(extension_upload).layer(axum::extract::DefaultBodyLimit::max(
                MAX_EXTENSION_PACKAGE_BYTES as usize + 4096,
            )),
        )
        .route(
            "/api/console/updates/extensions/apply",
            post(extension_apply),
        )
}

static EXTENSION_OP_BUSY: AtomicBool = AtomicBool::new(false);

struct ExtensionOpGuard;

impl ExtensionOpGuard {
    fn acquire() -> Result<Self, ExtensionFailure> {
        if EXTENSION_OP_BUSY
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Ok(Self)
        } else {
            Err(ExtensionFailure::new(
                StatusCode::CONFLICT,
                "extension.busy",
                "另一项扩展更新操作正在进行，请稍后重试",
            ))
        }
    }
}

impl Drop for ExtensionOpGuard {
    fn drop(&mut self) {
        EXTENSION_OP_BUSY.store(false, Ordering::SeqCst);
    }
}

/// 扩展更新源地址（`HIVEPOST_EXTENSION_FEED_URL`，可选）。
pub(crate) fn extension_feed_url() -> Option<String> {
    std::env::var(EXTENSION_FEED_URL_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/* -------------------- 状态文件 -------------------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionUpdateItem {
    kind: String,
    id: String,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_from_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requires_host: Option<String>,
    package: hivepost_host::extension_update_manifest::ExtensionUpdatePackage,
    #[serde(default)]
    release_notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installed_version: Option<String>,
    status: String,
    compatible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionCheckResult {
    checked_at_ms: u64,
    channel: String,
    source: String,
    key_fingerprint: String,
    published_at: String,
    items: Vec<ExtensionUpdateItem>,
    available_count: u64,
    compatible_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionUpdateState {
    schema: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_check: Option<ExtensionCheckResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<Value>,
    #[serde(default)]
    staged: Vec<StagedExtension>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StagedExtension {
    kind: String,
    id: String,
    version: String,
    sha256: String,
    size_bytes: u64,
    source: String,
    entries: u64,
    staged_at_ms: u64,
    dir: String,
}

impl Default for ExtensionUpdateState {
    fn default() -> Self {
        Self {
            schema: STATE_SCHEMA,
            last_check: None,
            last_error: None,
            staged: Vec::new(),
        }
    }
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_REL)
}

fn load_state(data_dir: &Path) -> ExtensionUpdateState {
    let path = state_path(data_dir);
    let Ok(meta) = fs::metadata(&path) else {
        return ExtensionUpdateState::default();
    };
    if meta.len() > MAX_STATE_BYTES {
        return ExtensionUpdateState::default();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return ExtensionUpdateState::default();
    };
    match serde_json::from_str::<ExtensionUpdateState>(&raw) {
        Ok(state) if state.schema == STATE_SCHEMA => state,
        _ => ExtensionUpdateState::default(),
    }
}

fn save_state(data_dir: &Path, state: &ExtensionUpdateState) -> Result<(), String> {
    let path = state_path(data_dir);
    let Some(parent) = path.parent() else {
        return Err("扩展更新状态路径非法".to_string());
    };
    fs::create_dir_all(parent).map_err(|e| format!("创建扩展更新状态目录失败：{e}"))?;
    let body =
        serde_json::to_vec_pretty(state).map_err(|e| format!("序列化扩展更新状态失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &body).map_err(|e| format!("写入扩展更新状态失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("替换扩展更新状态失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 更新视图内嵌摘要（`GET /api/console/updates` 的 `extensionUpdates`）。
pub(crate) fn summary(data_dir: &Path) -> Value {
    let state = load_state(data_dir);
    state_view(&state)
}

fn state_view(state: &ExtensionUpdateState) -> Value {
    json!({
        "feed": {
            "configured": extension_feed_url().is_some(),
            "env": EXTENSION_FEED_URL_ENV,
        },
        "lastCheck": state.last_check,
        "lastError": state.last_error,
        "staged": state.staged,
    })
}

/* -------------------- 已安装扩展扫描 -------------------- */

fn installed_extensions(state: &PlatformWebState) -> (Vec<String>, Vec<String>, Vec<String>) {
    // 插件：内核状态已安装清单（id + 版本）。
    let mut plugins: Vec<String> = Vec::new();
    if let Ok(installed) = with_kernel(state, |kernel| Ok(kernel.state()?.installed)) {
        for plugin in installed {
            plugins.push(format!(
                "{}\u{0}{}",
                plugin.manifest.id, plugin.manifest.version
            ));
        }
    }
    // 主题：主题装配视图（内置 + 外部主题根）。
    let mut themes: Vec<String> = Vec::new();
    if let Ok(view) = hivepost_host::theme::theme_view(&state.data_dir) {
        if let Some(list) = view.get("themes").and_then(Value::as_array) {
            for theme in list {
                let id = theme.get("id").and_then(Value::as_str).unwrap_or("");
                let version = theme.get("version").and_then(Value::as_str).unwrap_or("");
                if !id.is_empty() {
                    themes.push(format!("{id}\u{0}{version}"));
                }
            }
        }
    }
    (plugins, themes, Vec::new())
}

fn installed_version(entries: &[String], id: &str) -> Option<String> {
    entries.iter().find_map(|item| {
        let (entry_id, version) = item.split_once('\u{0}')?;
        if entry_id == id {
            Some(version.to_string())
        } else {
            None
        }
    })
}

async fn installed_app_extensions(state: &PlatformWebState) -> Result<Vec<String>, ()> {
    let rows = state
        .db
        .run(|client| {
            Box::pin(async move {
                client
                    .query(
                        "SELECT app_id, version FROM hivepost_platform.server_apps \
                         WHERE status IN ('installed', 'disabled')",
                        &[],
                    )
                    .await
            })
        })
        .await
        .map_err(|_| ())?;
    let mut apps = Vec::new();
    for row in rows {
        let id: String = row.try_get(0).unwrap_or_default();
        let version: String = row.try_get(1).unwrap_or_default();
        if !id.is_empty() {
            apps.push(format!("{id}\u{0}{version}"));
        }
    }
    Ok(apps)
}

/* -------------------- 评估 -------------------- */

fn evaluate_entry(entry: &ExtensionUpdateEntry, installed: Option<&str>) -> ExtensionUpdateItem {
    let mut item = ExtensionUpdateItem {
        kind: entry.kind.clone(),
        id: entry.id.clone(),
        version: entry.version.clone(),
        min_from_version: entry.min_from_version.clone(),
        requires_host: entry.requires_host.clone(),
        package: entry.package.clone(),
        release_notes: entry.release_notes.clone(),
        installed_version: installed.map(str::to_string),
        status: "incompatible".to_string(),
        compatible: false,
        reason: None,
    };
    let Some(installed) = installed else {
        item.status = "not-installed".to_string();
        item.reason = Some("not-installed".to_string());
        return item;
    };
    let host_version = env!("CARGO_PKG_VERSION");
    if let Some(requires_host) = entry.requires_host.as_deref() {
        let allows = hivepost_core::manifest::VersionReq::parse(requires_host)
            .map(|req| req.allows(host_version))
            .unwrap_or(false);
        if !allows {
            item.status = "requires-host".to_string();
            item.reason = Some("requires-host".to_string());
            return item;
        }
    }
    let Some(target) = parse_version_triple(&entry.version) else {
        item.reason = Some("version".to_string());
        return item;
    };
    let Some(current) = parse_version_triple(installed) else {
        item.reason = Some("installed-version".to_string());
        return item;
    };
    if target < current {
        item.status = "downgrade".to_string();
        item.reason = Some("downgrade".to_string());
        return item;
    }
    if target == current {
        item.status = "up-to-date".to_string();
        item.compatible = true;
        return item;
    }
    if let Some(min_from) = entry.min_from_version.as_deref() {
        let Some(min_triple) = parse_version_triple(min_from) else {
            item.reason = Some("min-from-version".to_string());
            return item;
        };
        if current < min_triple {
            item.status = "source-too-old".to_string();
            item.reason = Some("source-too-old".to_string());
            return item;
        }
    }
    item.status = "available".to_string();
    item.compatible = true;
    item
}

fn evaluate_manifest(
    verified: &VerifiedExtensionUpdateManifest,
    plugins: &[String],
    themes: &[String],
    apps: &[String],
    checked_at_ms: u64,
    source: &str,
) -> ExtensionCheckResult {
    let items: Vec<ExtensionUpdateItem> = verified
        .manifest
        .extensions
        .iter()
        .map(|entry| {
            let installed = match entry.kind.as_str() {
                "plugin" => installed_version(plugins, &entry.id),
                "theme" => installed_version(themes, &entry.id),
                "app" => installed_version(apps, &entry.id),
                _ => None,
            };
            evaluate_entry(entry, installed.as_deref())
        })
        .collect();
    let available_count = items
        .iter()
        .filter(|item| item.status == "available")
        .count() as u64;
    let compatible_count = items.iter().filter(|item| item.compatible).count() as u64;
    ExtensionCheckResult {
        checked_at_ms,
        channel: verified.manifest.channel.clone(),
        source: source.to_string(),
        key_fingerprint: verified.key_fingerprint.clone(),
        published_at: verified.manifest.published_at.clone(),
        items,
        available_count,
        compatible_count,
    }
}

/* -------------------- HTTP -------------------- */

fn require_admin(session: &PlatformSession) -> Result<(), Response> {
    if session.instance_admin {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可访问升级与扩展更新接口",
        ))
    }
}

async fn audit_extension_check(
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
            AUDIT_CHECK,
            outcome,
            Some(request_ctx.request_id.as_str()),
            Some("site"),
            Some("extension-update"),
            detail,
        )
        .await;
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionCheckRequest {
    #[serde(default)]
    manifest: Option<Value>,
}

#[derive(Debug)]
struct ExtensionCheckFailure {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ExtensionCheckFailure {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

fn parse_check_request(body: &Bytes) -> Result<ExtensionCheckRequest, Response> {
    if body.iter().all(|value| value.is_ascii_whitespace()) {
        return Ok(ExtensionCheckRequest::default());
    }
    serde_json::from_slice::<ExtensionCheckRequest>(body).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "extension.request",
            "请求体不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

async fn resolve_extension_manifest(
    inline_manifest: Option<Value>,
) -> Result<(Value, &'static str), ExtensionCheckFailure> {
    match inline_manifest {
        Some(value) if value.is_object() => Ok((value, "offline")),
        Some(_) => Err(ExtensionCheckFailure::new(
            StatusCode::BAD_REQUEST,
            "extension.manifest",
            "离线扩展更新清单必须是 JSON 对象",
        )),
        None => {
            let Some(url) = extension_feed_url() else {
                return Err(ExtensionCheckFailure::new(
                    StatusCode::CONFLICT,
                    "extension.source",
                    format!("未配置扩展更新源（{EXTENSION_FEED_URL_ENV}），且未提供离线清单"),
                ));
            };
            let bytes = updates::fetch_feed(&url).map_err(|message| {
                ExtensionCheckFailure::new(StatusCode::BAD_GATEWAY, "extension.fetch", message)
            })?;
            let value = serde_json::from_slice::<Value>(&bytes).map_err(|_| {
                ExtensionCheckFailure::new(
                    StatusCode::BAD_REQUEST,
                    "extension.manifest",
                    "扩展更新源返回的清单不是合法 JSON",
                )
            })?;
            Ok((value, "feed"))
        }
    }
}

async fn extensions_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let stored = load_state(&state.data_dir);
    Json(state_view(&stored)).into_response()
}

async fn extensions_check(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let request = match parse_check_request(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let source = if request.manifest.is_some() {
        "offline"
    } else {
        "feed"
    };
    let outcome = async {
        let (raw, resolved_source) = resolve_extension_manifest(request.manifest).await?;
        let keys = updates::update_trust_keys();
        if keys.is_empty() {
            return Err(ExtensionCheckFailure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "extension.trust-root",
                format!(
                    "未配置更新验签公钥（{}），无法校验扩展更新清单",
                    updates::UPDATE_TRUST_KEY_ENV
                ),
            ));
        }
        let verified = verify_extension_update_manifest(&raw, &keys).map_err(|error| {
            let status = if error.code == "extension.trust-root" {
                StatusCode::SERVICE_UNAVAILABLE
            } else if error.code == "extension.signature" {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            ExtensionCheckFailure::new(status, error.code, error.message)
        })?;
        let (plugins, themes, mut apps) = installed_extensions(&state);
        let app_rows = installed_app_extensions(&state).await.map_err(|_| {
            ExtensionCheckFailure::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "extension.extensions",
                "读取已安装应用清单失败，无法判定扩展版本",
            )
        })?;
        apps.extend(app_rows);
        let now_ms = super::site_backup::now_unix_ms();
        let result =
            evaluate_manifest(&verified, &plugins, &themes, &apps, now_ms, resolved_source);
        Ok::<ExtensionCheckResult, ExtensionCheckFailure>(result)
    }
    .await;
    match outcome {
        Ok(result) => {
            let mut stored = load_state(&state.data_dir);
            stored.schema = STATE_SCHEMA;
            stored.last_error = None;
            let detail = json!({
                "source": result.source,
                "channel": result.channel,
                "items": result.items.len(),
                "available": result.available_count,
                "compatible": result.compatible_count,
                "keyFingerprint": result.key_fingerprint,
            });
            stored.last_check = Some(result);
            if let Err(message) = save_state(&state.data_dir, &stored) {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "extension.io", message);
            }
            audit_extension_check(&state, &session, &request_ctx, "success", detail).await;
            Json(state_view(&stored)).into_response()
        }
        Err(failure) => {
            let mut stored = load_state(&state.data_dir);
            stored.schema = STATE_SCHEMA;
            stored.last_error = Some(json!({
                "code": failure.code,
                "message": failure.message,
                "atMs": super::site_backup::now_unix_ms(),
            }));
            let _ = save_state(&state.data_dir, &stored);
            audit_extension_check(
                &state,
                &session,
                &request_ctx,
                "failure",
                json!({
                    "source": source,
                    "code": failure.code,
                }),
            )
            .await;
            json_error(failure.status, failure.code, failure.message)
        }
    }
}

/* -------------------- 扩展更新包暂存与离线上传（4E-2） -------------------- */

#[derive(Debug)]
struct ExtensionFailure {
    status: StatusCode,
    code: &'static str,
    message: String,
    extra: Option<Value>,
}

impl ExtensionFailure {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            extra: None,
        }
    }

    fn with_extra(mut self, extra: Value) -> Self {
        self.extra = Some(extra);
        self
    }

    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.message, "code": self.code });
        if let (Some(extra), Some(object)) = (self.extra, body.as_object_mut()) {
            if let Some(extra_object) = extra.as_object() {
                for (key, value) in extra_object {
                    object.insert(key.clone(), value.clone());
                }
            }
        }
        (self.status, Json(body)).into_response()
    }
}

fn random_suffix() -> String {
    use rand::rngs::OsRng;
    use rand::RngCore;
    let mut raw = [0u8; 4];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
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

const MAX_EXTENSION_ZIP_ENTRIES: usize = 2048;
const MAX_EXTENSION_ZIP_SINGLE_BYTES: u64 = 32 * 1024 * 1024;
const EXTENSION_ZIP_RESERVED_TOP: &[&str] = &[
    "updates", "data", "backups", "logs", "config", "current", "releases",
];

fn validate_extension_zip_path(name: &str) -> Result<String, String> {
    if name.is_empty() || name.len() > 400 {
        return Err("包内路径长度非法".to_string());
    }
    if name.starts_with('/') || name.contains('\\') || name.contains(':') {
        return Err(format!("包内路径非法：{name}"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("包内路径含控制字符".to_string());
    }
    let parts: Vec<&str> = name.split('/').collect();
    for part in &parts {
        if part.is_empty() || *part == "." || *part == ".." || part.starts_with('.') {
            return Err(format!("包内路径含非法段：{name}"));
        }
    }
    if let Some(first) = parts.first() {
        if EXTENSION_ZIP_RESERVED_TOP.contains(first) {
            return Err(format!("扩展包不得包含保留目录：{name}"));
        }
    }
    Ok(parts.join("/"))
}

/// 最小 ZIP 解包器（扩展更新包专用）：仅支持 stored / deflate、非 ZIP64、非加密条目，
/// 校验路径、大小、CRC-32 与条目数量上限。
fn extract_extension_zip(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if bytes.len() < 22 {
        return Err("ZIP 文件过短".to_string());
    }
    let mut eocd = None;
    let min_pos = bytes.len().saturating_sub(65_536 + 22);
    let mut pos = bytes.len() - 22;
    loop {
        if read_u32_le(bytes, pos) == Some(0x0605_4b50) {
            eocd = Some(pos);
            break;
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    let Some(eocd) = eocd else {
        return Err("ZIP 缺少目录结束标记".to_string());
    };
    let disk = read_u16_le(bytes, eocd + 4).unwrap_or(1);
    let cd_disk = read_u16_le(bytes, eocd + 6).unwrap_or(1);
    let entries_disk = read_u16_le(bytes, eocd + 8).unwrap_or(0) as usize;
    let entries_total = read_u16_le(bytes, eocd + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(bytes, eocd + 16).unwrap_or(0) as usize;
    if disk != 0 || cd_disk != 0 || entries_disk != entries_total {
        return Err("不支持分卷 ZIP".to_string());
    }
    if entries_total == 0 || entries_total > MAX_EXTENSION_ZIP_ENTRIES {
        return Err("ZIP 条目数量非法".to_string());
    }
    if cd_offset
        .checked_add(cd_size)
        .map(|end| end > bytes.len())
        .unwrap_or(true)
    {
        return Err("ZIP 中央目录越界".to_string());
    }
    let mut cursor = cd_offset;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    for _ in 0..entries_total {
        if cursor + 46 > bytes.len() || read_u32_le(bytes, cursor) != Some(0x0201_4b50) {
            return Err("ZIP 中央目录条目损坏".to_string());
        }
        let flags = read_u16_le(bytes, cursor + 8).unwrap_or(0);
        let method = read_u16_le(bytes, cursor + 10).unwrap_or(0);
        let crc = read_u32_le(bytes, cursor + 16).unwrap_or(0);
        let comp_size = read_u32_le(bytes, cursor + 20).unwrap_or(0);
        let uncomp_size = read_u32_le(bytes, cursor + 24).unwrap_or(0);
        let name_len = read_u16_le(bytes, cursor + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, cursor + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(bytes, cursor + 32).unwrap_or(0) as usize;
        let local_offset = read_u32_le(bytes, cursor + 42).unwrap_or(0);
        if flags & 0x0001 != 0 {
            return Err("不支持加密 ZIP 条目".to_string());
        }
        if comp_size == u32::MAX || uncomp_size == u32::MAX || local_offset == u32::MAX {
            return Err("不支持 ZIP64".to_string());
        }
        let name_end = cursor + 46 + name_len;
        if name_end > bytes.len() {
            return Err("ZIP 条目名越界".to_string());
        }
        let name = std::str::from_utf8(&bytes[cursor + 46..name_end])
            .map_err(|_| "ZIP 条目名不是合法 UTF-8".to_string())?
            .to_string();
        cursor = name_end + extra_len + comment_len;
        if cursor > bytes.len() {
            return Err("ZIP 条目扩展数据越界".to_string());
        }
        if name.ends_with('/') {
            validate_extension_zip_path(name.trim_end_matches('/'))?;
            continue;
        }
        let rel = validate_extension_zip_path(&name)?;
        if !seen.insert(rel.clone()) {
            return Err("ZIP 含重复条目".to_string());
        }
        if u64::from(uncomp_size) > MAX_EXTENSION_ZIP_SINGLE_BYTES {
            return Err("ZIP 单文件超过大小上限".to_string());
        }
        total_uncompressed = total_uncompressed
            .checked_add(u64::from(uncomp_size))
            .filter(|value| *value <= MAX_EXTENSION_PACKAGE_BYTES)
            .ok_or_else(|| "ZIP 解压总大小超过上限".to_string())?;
        let off = local_offset as usize;
        if off + 30 > bytes.len() || read_u32_le(bytes, off) != Some(0x0403_4b50) {
            return Err("ZIP 本地文件头损坏".to_string());
        }
        let local_name = read_u16_le(bytes, off + 26).unwrap_or(0) as usize;
        let local_extra = read_u16_le(bytes, off + 28).unwrap_or(0) as usize;
        let data_start = off + 30 + local_name + local_extra;
        let data_end = data_start
            .checked_add(comp_size as usize)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "ZIP 条目数据越界".to_string())?;
        let comp = &bytes[data_start..data_end];
        let data = match method {
            0 => {
                if comp.len() != uncomp_size as usize {
                    return Err("ZIP 条目大小不一致".to_string());
                }
                comp.to_vec()
            }
            8 => {
                let mut out = Vec::new();
                let mut limited =
                    flate2::read::DeflateDecoder::new(comp).take(u64::from(uncomp_size) + 1);
                limited
                    .read_to_end(&mut out)
                    .map_err(|_| "ZIP deflate 解压失败".to_string())?;
                if out.len() != uncomp_size as usize {
                    return Err("ZIP 解压大小与目录不一致".to_string());
                }
                out
            }
            _ => return Err("ZIP 条目使用了不支持的压缩方式".to_string()),
        };
        if crc32_ieee(&data) != crc {
            return Err("ZIP 条目 CRC-32 校验失败".to_string());
        }
        files.push((rel, data));
    }
    if files.is_empty() {
        return Err("ZIP 内没有文件".to_string());
    }
    Ok(files)
}

fn write_staged_extension_files(
    staging_root: &Path,
    files: &[(String, Vec<u8>)],
) -> Result<(), String> {
    for (rel, data) in files {
        let target = staging_root.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建暂存目录失败：{e}"))?;
        }
        fs::write(&target, data).map_err(|e| format!("写入暂存文件失败（{rel}）：{e}"))?;
    }
    Ok(())
}

fn copy_dir_tree(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("创建目录失败：{e}"))?;
    let mut children: Vec<PathBuf> = fs::read_dir(src)
        .map_err(|e| format!("读取目录失败：{e}"))?
        .filter_map(|entry| entry.ok().map(|value| value.path()))
        .collect();
    children.sort();
    for path in children {
        let name = path
            .file_name()
            .ok_or_else(|| "目录项名称非法".to_string())?;
        let target = dst.join(name);
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("读取文件信息失败：{e}"))?;
        if meta.is_dir() {
            copy_dir_tree(&path, &target)?;
        } else if meta.is_file() {
            fs::copy(&path, &target).map_err(|e| format!("复制文件失败：{e}"))?;
        }
    }
    Ok(())
}

fn extension_root(state: &PlatformWebState) -> Result<PathBuf, ExtensionFailure> {
    site_backup::site_root_from_data_dir(&state.data_dir).ok_or_else(|| {
        ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.config",
            "扩展更新仅支持站点目录模式",
        )
    })
}

fn validate_staged_extension(
    state: &PlatformWebState,
    kind: &str,
    id: &str,
    version: &str,
    dir: &Path,
) -> Result<Value, ExtensionFailure> {
    match kind {
        "plugin" => {
            let manifest_path = dir.join("plugin.json");
            if !manifest_path.is_file() {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.package",
                    "插件更新包缺少 plugin.json",
                ));
            }
            let manifest = Manifest::from_file(&manifest_path).map_err(|error| {
                ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.package",
                    format!("插件更新包清单非法：{}", kernel_text(&error)),
                )
            })?;
            if manifest.id != id || manifest.version != version {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.package",
                    format!(
                        "插件更新包清单与目标不一致（包内 {} v{}）",
                        manifest.id, manifest.version
                    ),
                ));
            }
            if !manifest.host_version_ok(env!("CARGO_PKG_VERSION")) {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.compat",
                    format!(
                        "插件要求宿主版本 {}，当前宿主 {}",
                        manifest.host_version,
                        env!("CARGO_PKG_VERSION")
                    ),
                ));
            }
            let caps: BTreeSet<String> = super::admin_plugins::SERVER_CAPABILITIES
                .iter()
                .map(|cap| cap.to_string())
                .collect();
            let missing = manifest.missing_required_needs(&caps);
            if !missing.is_empty() {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.compat",
                    format!("宿主给不出插件必需能力：{}", missing.join(", ")),
                ));
            }
            let registry = with_kernel(state, |kernel| Ok(kernel.publisher_registry().cloned()))
                .map_err(|_| {
                    ExtensionFailure::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "extension.kernel",
                        "内核状态锁不可用",
                    )
                })?;
            let Some(registry) = registry else {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.trust-root",
                    "未配置发布者信任根，无法验签插件更新包",
                ));
            };
            let verified =
                verify_package(dir, PackageKind::Plugin, &registry).map_err(|error| {
                    ExtensionFailure::new(
                        StatusCode::CONFLICT,
                        "extension.package",
                        format!("插件更新包验签失败：{}", kernel_text(&error)),
                    )
                })?;
            if verified.id != id || verified.version != version {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.package",
                    "插件更新包验签身份与目标不一致",
                ));
            }
            Ok(json!({
                "artifactSha256": verified.artifact_sha256,
                "publisherId": verified.publisher_id,
            }))
        }
        "theme" => {
            let manifest =
                hivepost_host::theme::validate_theme_package_dir(dir).map_err(|error| {
                    ExtensionFailure::new(
                        StatusCode::CONFLICT,
                        "extension.package",
                        format!("主题更新包非法：{}", kernel_text(&error)),
                    )
                })?;
            if manifest.id != id || manifest.version != version {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.package",
                    format!(
                        "主题更新包 theme.json 与目标不一致（包内 {} v{}）",
                        manifest.id, manifest.version
                    ),
                ));
            }
            Ok(json!({ "themeName": manifest.name }))
        }
        "app" => {
            let Some(registry_path) = state.app_publisher_registry.clone() else {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.trust-root",
                    "未配置发布者信任根，无法验签应用更新包",
                ));
            };
            let registry = crate::platform::apps::package::load_publisher_registry(&registry_path)
                .map_err(|error| {
                    ExtensionFailure::new(
                        StatusCode::CONFLICT,
                        "extension.trust-root",
                        error.message,
                    )
                })?;
            let verified = crate::platform::apps::package::verify_app_package(dir, &registry)
                .map_err(|error| {
                    ExtensionFailure::new(
                        StatusCode::CONFLICT,
                        "extension.package",
                        format!("应用更新包验签失败：{}", error.message),
                    )
                })?;
            if verified.manifest.id != id || verified.manifest.version != version {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.package",
                    format!(
                        "应用更新包清单与目标不一致（包内 {} v{}）",
                        verified.manifest.id, verified.manifest.version
                    ),
                ));
            }
            if !crate::platform::apps::manifest::platform_version_allows(
                &verified.manifest.platform_version,
                env!("CARGO_PKG_VERSION"),
            ) {
                return Err(ExtensionFailure::new(
                    StatusCode::CONFLICT,
                    "extension.compat",
                    format!(
                        "应用要求平台版本 {}，当前平台 {}",
                        verified.manifest.platform_version,
                        env!("CARGO_PKG_VERSION")
                    ),
                ));
            }
            Ok(json!({
                "artifactSha256": verified.artifact_sha256,
                "manifestSha256": verified.manifest_sha256,
            }))
        }
        _ => Err(ExtensionFailure::new(
            StatusCode::BAD_REQUEST,
            "extension.request",
            "未知扩展类型",
        )),
    }
}

fn clean_empty_extension_parents(root: &Path, rel_dir: &str) {
    let base = root.join("updates/extensions");
    let mut current = root.join(rel_dir);
    while current.starts_with(&base) && current != base {
        if fs::remove_dir(&current).is_err() {
            break;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent.to_path_buf();
    }
}

fn remove_staged_dir(root: &Path, rel_dir: &str) {
    let dir = root.join(rel_dir);
    if dir.is_dir() {
        let _ = fs::remove_dir_all(&dir);
    }
    clean_empty_extension_parents(root, rel_dir);
}

fn find_available_item(
    state: &PlatformWebState,
    kind: &str,
    id: &str,
    version: &str,
) -> Result<ExtensionUpdateItem, ExtensionFailure> {
    let stored = load_state(&state.data_dir);
    let Some(check) = stored.last_check else {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.not-checked",
            "尚未检查扩展更新，请先检查扩展更新清单",
        ));
    };
    let Some(item) = check
        .items
        .into_iter()
        .find(|item| item.kind == kind && item.id == id)
    else {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.state",
            "该扩展不在最近一次扩展更新检查结果中，请重新检查",
        ));
    };
    if item.version != version {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.state",
            format!(
                "目标版本 {} 与最近一次检查结果（{}）不一致，请重新检查",
                version, item.version
            ),
        ));
    }
    if item.status != "available" || !item.compatible {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.state",
            format!("扩展当前状态为 {}，不能暂存更新", item.status),
        ));
    }
    if stored
        .staged
        .iter()
        .any(|staged| staged.kind == kind && staged.id == id)
    {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.state",
            "该扩展已有暂存的更新版本，请先应用或重新检查",
        ));
    }
    Ok(item)
}

async fn audit_extension_update(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    outcome: &str,
    kind: &str,
    id: &str,
    detail: Value,
) {
    let target_id = format!("{kind}/{id}");
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            action,
            outcome,
            Some(request_ctx.request_id.as_str()),
            Some("extension"),
            Some(target_id.as_str()),
            detail,
        )
        .await;
}

async fn stage_fail_response(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    kind: &str,
    id: &str,
    version: &str,
    failure: ExtensionFailure,
) -> Response {
    audit_extension_update(
        state,
        session,
        request_ctx,
        "extension.update.fail",
        "failure",
        kind,
        id,
        json!({
            "reason": "stage-failed",
            "kind": kind,
            "id": id,
            "version": version,
            "code": failure.code,
        }),
    )
    .await;
    failure.into_response()
}

async fn stage_extension_bytes(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    item: &ExtensionUpdateItem,
    bytes: Vec<u8>,
    source: &str,
) -> Response {
    let kind = item.kind.as_str();
    let id = item.id.as_str();
    let version = item.version.as_str();
    if bytes.len() as u64 != item.package.size_bytes {
        let failure = ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.package-size",
            format!(
                "扩展更新包大小不符（收到 {} 字节，期望 {} 字节）",
                bytes.len(),
                item.package.size_bytes
            ),
        );
        return stage_fail_response(state, session, request_ctx, kind, id, version, failure).await;
    }
    if sha256_hex(&bytes) != item.package.sha256 {
        let failure = ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.package-hash",
            "扩展更新包摘要与已验签清单不一致",
        );
        return stage_fail_response(state, session, request_ctx, kind, id, version, failure).await;
    }
    let root = match extension_root(state) {
        Ok(root) => root,
        Err(failure) => {
            return stage_fail_response(state, session, request_ctx, kind, id, version, failure)
                .await
        }
    };
    let files = match extract_extension_zip(&bytes) {
        Ok(files) => files,
        Err(message) => {
            let failure = ExtensionFailure::new(
                StatusCode::CONFLICT,
                "extension.package",
                format!("扩展更新包解压校验失败：{message}"),
            );
            return stage_fail_response(state, session, request_ctx, kind, id, version, failure)
                .await;
        }
    };
    let rel_dir = format!("updates/extensions/{kind}/{id}/{version}");
    let final_dir = root.join(&rel_dir);
    let tmp_dir = final_dir
        .parent()
        .unwrap_or(&final_dir)
        .join(format!(".tmp-{version}-{}", random_suffix()));
    let stage_result = (|| -> Result<(), ExtensionFailure> {
        if let Some(parent) = tmp_dir.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ExtensionFailure::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "extension.io",
                    format!("创建扩展暂存目录失败：{e}"),
                )
            })?;
        }
        fs::create_dir_all(&tmp_dir).map_err(|e| {
            ExtensionFailure::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "extension.io",
                format!("创建扩展暂存目录失败：{e}"),
            )
        })?;
        write_staged_extension_files(&tmp_dir, &files).map_err(|e| {
            ExtensionFailure::new(StatusCode::INTERNAL_SERVER_ERROR, "extension.io", e)
        })?;
        validate_staged_extension(state, kind, id, version, &tmp_dir)?;
        if final_dir.exists() {
            fs::remove_dir_all(&final_dir).map_err(|e| {
                ExtensionFailure::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "extension.io",
                    format!("清理旧扩展暂存目录失败：{e}"),
                )
            })?;
        }
        fs::rename(&tmp_dir, &final_dir).map_err(|e| {
            ExtensionFailure::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "extension.io",
                format!("提交扩展暂存目录失败：{e}"),
            )
        })?;
        Ok(())
    })();
    if let Err(failure) = stage_result {
        let _ = fs::remove_dir_all(&tmp_dir);
        return stage_fail_response(state, session, request_ctx, kind, id, version, failure).await;
    }
    let staged_at_ms = site_backup::now_unix_ms();
    let staged = StagedExtension {
        kind: kind.to_string(),
        id: id.to_string(),
        version: version.to_string(),
        sha256: item.package.sha256.clone(),
        size_bytes: item.package.size_bytes,
        source: source.to_string(),
        entries: files.len() as u64,
        staged_at_ms,
        dir: rel_dir,
    };
    let mut stored = load_state(&state.data_dir);
    stored.schema = STATE_SCHEMA;
    stored
        .staged
        .retain(|entry| !(entry.kind == kind && entry.id == id));
    stored.staged.push(staged);
    if let Err(message) = save_state(&state.data_dir, &stored) {
        let _ = fs::remove_dir_all(&final_dir);
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "extension.io", message);
    }
    audit_extension_update(
        state,
        session,
        request_ctx,
        "extension.update.start",
        "success",
        kind,
        id,
        json!({
            "stage": "staged",
            "kind": kind,
            "id": id,
            "version": version,
            "source": source,
            "sha256": item.package.sha256,
            "bytes": item.package.size_bytes,
            "entries": files.len() as u64,
        }),
    )
    .await;
    Json(state_view(&stored)).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionStageRequest {
    kind: String,
    id: String,
    version: String,
}

fn validate_stage_target(kind: &str, id: &str, version: &str) -> Result<(), ExtensionFailure> {
    if !hivepost_host::extension_update_manifest::EXTENSION_KINDS.contains(&kind) {
        return Err(ExtensionFailure::new(
            StatusCode::BAD_REQUEST,
            "extension.request",
            "kind 只支持 plugin / theme / app",
        ));
    }
    if !valid_target_id(id) {
        return Err(ExtensionFailure::new(
            StatusCode::BAD_REQUEST,
            "extension.request",
            "扩展 id 非法",
        ));
    }
    if parse_version_triple(version).is_none() {
        return Err(ExtensionFailure::new(
            StatusCode::BAD_REQUEST,
            "extension.request",
            "version 必须是 MAJOR.MINOR.PATCH",
        ));
    }
    Ok(())
}

fn valid_target_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && !raw.starts_with('.')
        && !raw.ends_with('.')
        && raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

async fn extension_stage(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let request: ExtensionStageRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "extension.request",
                "请求体不是合法 JSON 或含未知/缺失字段",
            )
        }
    };
    let _guard = match ExtensionOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return failure.into_response(),
    };
    if let Err(failure) = validate_stage_target(&request.kind, &request.id, &request.version) {
        return failure.into_response();
    }
    let item = match find_available_item(&state, &request.kind, &request.id, &request.version) {
        Ok(item) => item,
        Err(failure) => return failure.into_response(),
    };
    let Some(url) = item.package.url.clone() else {
        return ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.source",
            "更新清单未提供下载地址，请使用离线扩展包上传",
        )
        .into_response();
    };
    let bytes = match updates::fetch_package(&url, item.package.size_bytes as usize) {
        Ok(bytes) => bytes,
        Err(message) => {
            return ExtensionFailure::new(StatusCode::BAD_GATEWAY, "extension.fetch", message)
                .into_response()
        }
    };
    stage_extension_bytes(&state, &session, &request_ctx, &item, bytes, "feed").await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionUploadQuery {
    kind: String,
    id: String,
    version: String,
}

async fn extension_upload(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Query(query): Query<ExtensionUploadQuery>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let _guard = match ExtensionOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return failure.into_response(),
    };
    if let Err(failure) = validate_stage_target(&query.kind, &query.id, &query.version) {
        return failure.into_response();
    }
    let item = match find_available_item(&state, &query.kind, &query.id, &query.version) {
        Ok(item) => item,
        Err(failure) => return failure.into_response(),
    };
    stage_extension_bytes(
        &state,
        &session,
        &request_ctx,
        &item,
        body.to_vec(),
        "offline",
    )
    .await
}

/* -------------------- 应用扩展更新（插件 / 主题 / 应用） -------------------- */

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionApplyItem {
    kind: String,
    id: String,
    version: String,
    #[serde(default)]
    confirm_permissions: bool,
    #[serde(default)]
    confirm_destructive: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionApplyRequest {
    items: Vec<ExtensionApplyItem>,
}

const MAX_EXTENSION_APPLY_ITEMS: usize = 16;

fn kernel_text(error: &hivepost_core::KernelError) -> String {
    match error {
        hivepost_core::KernelError::Validation(message)
        | hivepost_core::KernelError::Conflict(message)
        | hivepost_core::KernelError::NotFound(message)
        | hivepost_core::KernelError::NotAllowed(message)
        | hivepost_core::KernelError::Unauthenticated(message)
        | hivepost_core::KernelError::Forbidden(message)
        | hivepost_core::KernelError::Coded { message, .. } => message.clone(),
        hivepost_core::KernelError::Io(inner) => inner.to_string(),
        hivepost_core::KernelError::Json(inner) => inner.to_string(),
    }
}

fn kernel_failure(error: hivepost_core::KernelError) -> ExtensionFailure {
    let status = match error.code() {
        Some("signature.missing")
        | Some("signature.invalid")
        | Some("signature.revoked")
        | Some("signature.revoked-key")
        | Some("signature.key-retired")
        | Some("signature.unknown-key")
        | Some("signature.unknown-publisher")
        | Some("signature.listing-mismatch")
        | Some("publish.listing-invalid")
        | Some("publish.listing-mismatch") => StatusCode::CONFLICT,
        _ => match &error {
            hivepost_core::KernelError::Validation(_)
            | hivepost_core::KernelError::Coded { .. } => StatusCode::CONFLICT,
            hivepost_core::KernelError::Conflict(_) | hivepost_core::KernelError::NotAllowed(_) => {
                StatusCode::CONFLICT
            }
            hivepost_core::KernelError::NotFound(_) => StatusCode::NOT_FOUND,
            hivepost_core::KernelError::Io(_) | hivepost_core::KernelError::Json(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            _ => StatusCode::CONFLICT,
        },
    };
    let code = if matches!(
        error,
        hivepost_core::KernelError::Io(_) | hivepost_core::KernelError::Json(_)
    ) {
        "extension.io"
    } else {
        "extension.apply-failed"
    };
    let message = if code == "extension.io" {
        "内部错误，请稍后重试".to_string()
    } else {
        kernel_text(&error)
    };
    ExtensionFailure::new(status, code, message)
}

async fn apply_extension_item(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    item: &ExtensionApplyItem,
) -> Result<Value, ExtensionFailure> {
    let (kind, id, version) = (item.kind.as_str(), item.id.as_str(), item.version.as_str());
    validate_stage_target(kind, id, version)?;
    let root = extension_root(state)?;
    let stored = load_state(&state.data_dir);
    let Some(staged) = stored
        .staged
        .iter()
        .find(|entry| entry.kind == kind && entry.id == id && entry.version == version)
        .cloned()
    else {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.not-staged",
            "该扩展更新尚未暂存或版本不一致，请先暂存",
        ));
    };
    let staged_dir = root.join(&staged.dir);
    if !staged_dir.is_dir() {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.not-staged",
            "暂存目录缺失，请重新暂存扩展更新包",
        ));
    }
    let result = match kind {
        "plugin" => apply_plugin_update(state, id, version, &staged_dir, item.confirm_permissions)?,
        "theme" => apply_theme_update(&root, id, version, &staged_dir)?,
        "app" => {
            apply_app_update(state, session, request_ctx, id, version, &staged_dir, item).await?
        }
        _ => unreachable!("validated kind"),
    };
    // 成功后清理暂存目录与状态，保留其余暂存项。
    remove_staged_dir(&root, &staged.dir);
    let mut next = load_state(&state.data_dir);
    next.schema = STATE_SCHEMA;
    next.staged
        .retain(|entry| !(entry.kind == kind && entry.id == id));
    let _ = save_state(&state.data_dir, &next);
    Ok(result)
}

fn apply_plugin_update(
    state: &PlatformWebState,
    id: &str,
    version: &str,
    staged_dir: &Path,
    confirm_permissions: bool,
) -> Result<Value, ExtensionFailure> {
    let mut kernel = state.kernel.lock().map_err(|_| {
        ExtensionFailure::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "extension.kernel",
            "内核状态锁不可用",
        )
    })?;
    if kernel.publisher_registry().is_none() {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.trust-root",
            "未配置发布者信任根，无法验签插件更新包",
        ));
    }
    kernel
        .stage_update_from_path(staged_dir)
        .map_err(kernel_failure)?;
    let view = kernel.state().map_err(kernel_failure)?;
    let plugin = view
        .installed
        .iter()
        .find(|plugin| plugin.manifest.id == id)
        .ok_or_else(|| {
            ExtensionFailure::new(
                StatusCode::CONFLICT,
                "extension.apply-failed",
                "插件未安装，无法应用更新",
            )
        })?
        .clone();
    let pending = plugin.pending_update.as_ref().ok_or_else(|| {
        ExtensionFailure::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "extension.apply-failed",
            "插件更新暂存状态缺失",
        )
    })?;
    if pending.manifest.version != version {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.state",
            "待确认的插件更新版本与目标不一致",
        ));
    }
    let permissions_added = pending.permissions_added.clone();
    let permissions_removed = pending.permissions_removed.clone();
    let trust_reset = pending
        .trust
        .as_ref()
        .map(|trust| trust.reset)
        .unwrap_or(false);
    if (!permissions_added.is_empty() || trust_reset) && !confirm_permissions {
        let summary = if permissions_added.is_empty() {
            "信任重置（发布者或控制权变更）".to_string()
        } else {
            format!("新增权限：{}", permissions_added.join("、"))
        };
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.permissions-unconfirmed",
            format!("插件更新需要确认：{summary}。确认后请重新提交并设置 confirmPermissions=true"),
        )
        .with_extra(json!({
            "permissionsAdded": permissions_added,
            "permissionsRemoved": permissions_removed,
            "trustReset": trust_reset,
            "toVersion": version,
        })));
    }
    let from_version = plugin.manifest.version.clone();
    let was_enabled = plugin.enabled;
    kernel.confirm_update(id).map_err(kernel_failure)?;
    Ok(json!({
        "ok": true,
        "kind": "plugin",
        "id": id,
        "fromVersion": from_version,
        "toVersion": version,
        "wasEnabled": was_enabled,
        "enabledAfter": false,
        "needsEnable": was_enabled,
        "permissionsAdded": permissions_added,
        "permissionsRemoved": permissions_removed,
        "trustReset": trust_reset,
        "reloaded": true,
    }))
}

fn apply_theme_update(
    root: &Path,
    id: &str,
    version: &str,
    staged_dir: &Path,
) -> Result<Value, ExtensionFailure> {
    let manifest =
        hivepost_host::theme::validate_theme_package_dir(staged_dir).map_err(|error| {
            ExtensionFailure::new(
                StatusCode::CONFLICT,
                "extension.package",
                format!("主题更新包非法：{}", kernel_text(&error)),
            )
        })?;
    if manifest.id != id || manifest.version != version {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.package",
            "主题更新包 theme.json 与目标不一致",
        ));
    }
    let themes_dir = root.join("themes");
    fs::create_dir_all(&themes_dir).map_err(|e| {
        ExtensionFailure::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "extension.io",
            format!("创建主题目录失败：{e}"),
        )
    })?;
    let target = themes_dir.join(id);
    let from_version = fs::read_to_string(target.join("theme.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| {
            value
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    let ext_root = root.join("updates/extensions");
    let candidate = ext_root.join(format!(".install-theme-{id}-{}", random_suffix()));
    let backup = ext_root.join(format!(".backup-theme-{id}-{}", random_suffix()));
    copy_dir_tree(staged_dir, &candidate).map_err(|message| {
        let _ = fs::remove_dir_all(&candidate);
        ExtensionFailure::new(StatusCode::INTERNAL_SERVER_ERROR, "extension.io", message)
    })?;
    let had_old = target.exists();
    if had_old {
        fs::rename(&target, &backup).map_err(|e| {
            let _ = fs::remove_dir_all(&candidate);
            ExtensionFailure::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "extension.io",
                format!("备份旧主题失败：{e}"),
            )
        })?;
    }
    if let Err(error) = fs::rename(&candidate, &target) {
        let _ = fs::remove_dir_all(&candidate);
        if had_old {
            let _ = fs::rename(&backup, &target);
        }
        return Err(ExtensionFailure::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "extension.io",
            format!("替换主题目录失败：{error}"),
        ));
    }
    let assembled = hivepost_host::theme::assemble_themes(std::slice::from_ref(&themes_dir));
    let valid = assembled
        .as_ref()
        .map(|themes| {
            themes
                .iter()
                .any(|theme| theme.id == id && theme.version == version)
        })
        .unwrap_or(false);
    if !valid {
        let _ = fs::remove_dir_all(&target);
        if had_old {
            let _ = fs::rename(&backup, &target);
        }
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.package",
            "主题装配校验失败，已回退旧版本",
        ));
    }
    if had_old {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(json!({
        "ok": true,
        "kind": "theme",
        "id": id,
        "fromVersion": from_version,
        "toVersion": version,
        "reloaded": true,
        "settingsPreserved": true,
    }))
}

async fn apply_app_update(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    id: &str,
    version: &str,
    staged_dir: &Path,
    item: &ExtensionApplyItem,
) -> Result<Value, ExtensionFailure> {
    let Some(registry_path) = state.app_publisher_registry.clone() else {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.trust-root",
            "未配置发布者信任根，无法验签应用更新包",
        ));
    };
    let registry = crate::platform::apps::package::load_publisher_registry(&registry_path)
        .map_err(|error| {
            ExtensionFailure::new(StatusCode::CONFLICT, "extension.trust-root", error.message)
        })?;
    let verified = crate::platform::apps::package::verify_app_package(staged_dir, &registry)
        .map_err(|error| {
            ExtensionFailure::new(
                StatusCode::CONFLICT,
                "extension.package",
                format!("应用更新包验签失败：{}", error.message),
            )
        })?;
    if verified.manifest.id != id || verified.manifest.version != version {
        return Err(ExtensionFailure::new(
            StatusCode::CONFLICT,
            "extension.package",
            "应用更新包清单与目标不一致",
        ));
    }
    let data_dir = state.data_dir.clone();
    let staged_abs = staged_dir.to_path_buf();
    let runtime = state.app_runtime.clone();
    let account_id = session.account_id.clone();
    let request_id = request_ctx.request_id.clone();
    let confirm_destructive = item.confirm_destructive;
    let registry_for_call = registry.clone();
    let outcome = state
        .db
        .run(move |client| {
            let data_dir = data_dir.clone();
            let staged_abs = staged_abs.clone();
            let runtime = runtime.clone();
            let account_id = account_id.clone();
            let request_id = request_id.clone();
            let registry = registry_for_call.clone();
            Box::pin(async move {
                let result = crate::platform::apps::lifecycle::apply_package_from_dir(
                    client,
                    &data_dir,
                    &staged_abs,
                    &registry,
                    confirm_destructive,
                    None,
                    &runtime,
                    crate::platform::apps::lifecycle::PackageMode::Upgrade,
                    "account",
                    Some(&account_id),
                    Some(&request_id),
                )
                .await;
                Ok(result)
            })
        })
        .await;
    match outcome {
        Ok(Ok(report)) => {
            let mut value = report.to_json();
            if let Some(object) = value.as_object_mut() {
                object.insert("ok".to_string(), json!(true));
                object.insert("kind".to_string(), json!("app"));
                object.insert("id".to_string(), json!(id));
                object.insert("reloaded".to_string(), json!(true));
            }
            Ok(value)
        }
        Ok(Err(error)) => {
            let code = if error.code == "app.migration" {
                "extension.destructive-confirm"
            } else {
                "extension.apply-failed"
            };
            Err(ExtensionFailure::new(
                StatusCode::CONFLICT,
                code,
                error.message,
            ))
        }
        Err(_) => Err(ExtensionFailure::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "extension.io",
            "应用更新事务失败，请稍后重试",
        )),
    }
}

async fn extension_apply(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let request: ExtensionApplyRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "extension.request",
                "请求体不是合法 JSON 或含未知/缺失字段",
            )
        }
    };
    if request.items.is_empty() || request.items.len() > MAX_EXTENSION_APPLY_ITEMS {
        return json_error(
            StatusCode::BAD_REQUEST,
            "extension.request",
            format!("items 数量需在 1..={MAX_EXTENSION_APPLY_ITEMS} 之间"),
        );
    }
    let mut seen: Vec<(String, String)> = Vec::new();
    for item in &request.items {
        if let Err(failure) = validate_stage_target(&item.kind, &item.id, &item.version) {
            return failure.into_response();
        }
        let key = (item.kind.clone(), item.id.clone());
        if seen.contains(&key) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "extension.request",
                "同一批次不得重复应用同一扩展",
            );
        }
        seen.push(key);
    }
    let _guard = match ExtensionOpGuard::acquire() {
        Ok(guard) => guard,
        Err(failure) => return failure.into_response(),
    };
    let batch = request.items.len() > 1;
    let mut results: Vec<Value> = Vec::new();
    let mut first_failure: Option<ExtensionFailure> = None;
    for item in &request.items {
        let outcome = apply_extension_item(&state, &session, &request_ctx, item).await;
        let event_at_ms = site_backup::now_unix_ms();
        match outcome {
            Ok(detail) => {
                let kind = item.kind.as_str();
                let id = item.id.as_str();
                let detail_for_audit = detail.clone();
                audit_extension_update(
                    &state,
                    &session,
                    &request_ctx,
                    "extension.update.success",
                    "success",
                    kind,
                    id,
                    json!({
                        "kind": kind,
                        "id": id,
                        "fromVersion": detail_for_audit.get("fromVersion").cloned().unwrap_or(Value::Null),
                        "toVersion": item.version,
                        "permissionsAdded": detail_for_audit.get("permissionsAdded").cloned().unwrap_or(json!([])),
                        "result": detail_for_audit,
                    }),
                )
                .await;
                let _ = super::events::publish_event(
                    &state.data_dir,
                    "extension.update.succeeded",
                    json!({
                        "extensionKind": kind,
                        "id": id,
                        "fromVersion": detail_for_audit.get("fromVersion").cloned().unwrap_or(Value::Null),
                        "toVersion": item.version,
                        "version": item.version,
                    }),
                    event_at_ms,
                );
                let mut entry = detail;
                if let Some(object) = entry.as_object_mut() {
                    object.insert("itemOk".to_string(), json!(true));
                }
                results.push(entry);
            }
            Err(failure) => {
                audit_extension_update(
                    &state,
                    &session,
                    &request_ctx,
                    "extension.update.fail",
                    "failure",
                    &item.kind,
                    &item.id,
                    json!({
                        "reason": "apply-failed",
                        "kind": item.kind,
                        "id": item.id,
                        "version": item.version,
                        "code": failure.code,
                    }),
                )
                .await;
                let _ = super::events::publish_event(
                    &state.data_dir,
                    "extension.update.failed",
                    json!({
                        "extensionKind": item.kind,
                        "id": item.id,
                        "toVersion": item.version,
                        "version": item.version,
                        "reason": "apply-failed",
                        "code": failure.code,
                    }),
                    event_at_ms,
                );
                results.push(json!({
                    "ok": false,
                    "itemOk": false,
                    "kind": item.kind,
                    "id": item.id,
                    "version": item.version,
                    "code": failure.code,
                    "error": failure.message,
                }));
                if first_failure.is_none() {
                    first_failure = Some(failure);
                }
            }
        }
    }
    if !batch {
        if let Some(failure) = first_failure {
            return failure.into_response();
        }
        let first = results.into_iter().next().unwrap_or_else(|| json!({}));
        let mut body = first.clone();
        if let Some(object) = body.as_object_mut() {
            object.insert("ok".to_string(), json!(true));
            object.insert("results".to_string(), json!([first]));
        }
        return Json(body).into_response();
    }
    let failed = results
        .iter()
        .filter(|result| result.get("itemOk").and_then(Value::as_bool) != Some(true))
        .count();
    let stored = load_state(&state.data_dir);
    let mut response = state_view(&stored);
    if let Some(object) = response.as_object_mut() {
        object.insert("ok".to_string(), json!(failed == 0));
        object.insert("results".to_string(), json!(results));
        object.insert("applied".to_string(), json!(results.len() - failed));
        object.insert("failed".to_string(), json!(failed));
    }
    Json(response).into_response()
}
