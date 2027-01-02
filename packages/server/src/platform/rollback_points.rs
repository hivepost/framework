//! 升级系统 4B · 宿主内部回滚点（不依赖用户备份口令的升级回滚点）：
//!
//! - 每个回滚点 = 数据库逻辑快照（`database.bin`，复用整实例备份的平台表 + 应用数据闭包导出语义）+ 程序/站点文件快照（`files.bin`：`VERSION`、`config/`、`themes/`、`plugins/`、`apps/`、`data/` 本机状态等；排除 `backups/`、`logs/`、`updates/`、`data/ops/rollback-points/` 与宿主回滚密钥）+ 带 MAC 的 `manifest.json`，存放于 `data/ops/rollback-points/<pointId>/`（0600、原子写、最多 5 个）；
//! - 宿主临时密钥 `data/ops/rollback-key`（32 字节随机 hex、0600、首次使用生成）：HKDF 派生 AES-256-GCM 加密密钥与 HMAC-SHA256 清单 MAC 密钥；密钥只留在宿主本机，API/审计/状态不回显；
//! - 控制台接口（仅实例管理员 + CSRF）：列出/创建/详情/校验/恢复/删除回滚点；恢复自动开启维护模式并在结束后还原、先完整校验快照再动数据、文件替换失败或数据库恢复失败时自动回退到恢复前状态；数据库恢复在单事务内完成（失败整事务回滚）；
//! - 审计 `system.upgrade.rollback`（`detail.op = create|verify|restore|delete`，只记 id/摘要/计数）；
//! - 4A 更新检查视图的 `rollback` 摘要由本模块提供（能力/密钥/数量/最近回滚点），后续 4C 升级引擎在应用更新前自动创建 `trigger: upgrade` 的回滚点。

use super::auth::PlatformSession;
use super::backup;
use super::console;
use super::logging::RequestContext;
use super::site_backup;
use super::web::PlatformWebState;
use super::workspace::json_error;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const POINTS_DIR_REL: &str = "ops/rollback-points";
const INDEX_FILE: &str = "index.json";
const KEY_REL: &str = "ops/rollback-key";
const MANIFEST_FILE: &str = "manifest.json";
const DATABASE_BLOB_FILE: &str = "database.bin";
const FILES_BLOB_FILE: &str = "files.bin";

const POINT_FORMAT: &str = "hivepost-rollback-point";
const POINT_FORMAT_VERSION: u32 = 1;
const INDEX_SCHEMA: u32 = 1;
const BLOB_MAGIC: &[u8; 8] = b"HPRBLOB1";
const FILE_MAGIC: &[u8; 10] = b"HPRBFILE1\n";

pub const MAX_POINTS: usize = 5;
const MAX_FILES: usize = 20_000;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SINGLE_FILE: u64 = 128 * 1024 * 1024;
const MAX_BLOB_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_INDEX_BYTES: u64 = 256 * 1024;
const MAX_PATH_BYTES: usize = 1024;
const AUDIT_ACTION: &str = "system.upgrade.rollback";
const RESTORE_MAINTENANCE_NOTICE: &str = "回滚点恢复进行中，请稍候。";

static ROLLBACK_BUSY: AtomicBool = AtomicBool::new(false);

pub fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route(
            "/api/console/updates/rollback-points",
            get(list_points).post(create_point),
        )
        .route(
            "/api/console/updates/rollback-points/{point_id}",
            get(point_detail).delete(delete_point),
        )
        .route(
            "/api/console/updates/rollback-points/{point_id}/verify",
            post(verify_point),
        )
        .route(
            "/api/console/updates/rollback-points/{point_id}/restore",
            post(restore_point),
        )
}

/* -------------------- 错误与通用工具 -------------------- */

pub(crate) struct RollbackError {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

impl RollbackError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn corrupt(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "rollback.corrupt", message)
    }

    fn not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "rollback.not-found",
            "回滚点不存在或已删除",
        )
    }

    fn busy() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "rollback.busy",
            "另一项回滚点操作正在进行，请稍后重试",
        )
    }

    fn key(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "rollback.key", message)
    }

    fn into_response(self) -> Response {
        json_error(self.status, self.code, self.message)
    }
}

struct BusyGuard;

impl BusyGuard {
    fn acquire() -> Result<Self, RollbackError> {
        if ROLLBACK_BUSY
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Ok(Self)
        } else {
            Err(RollbackError::busy())
        }
    }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        ROLLBACK_BUSY.store(false, Ordering::SeqCst);
    }
}

fn require_admin(session: &PlatformSession) -> Result<(), RollbackError> {
    if session.instance_admin {
        Ok(())
    } else {
        Err(RollbackError::new(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可管理回滚点",
        ))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn valid_point_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn site_root(data_dir: &Path) -> Result<PathBuf, RollbackError> {
    site_backup::site_root_from_data_dir(data_dir).ok_or_else(|| {
        RollbackError::new(
            StatusCode::CONFLICT,
            "rollback.config",
            "回滚点仅支持站点目录模式（data 目录需位于站点根下）",
        )
    })
}

fn points_root(data_dir: &Path) -> PathBuf {
    data_dir.join(POINTS_DIR_REL)
}

fn point_dir(data_dir: &Path, point_id: &str) -> PathBuf {
    points_root(data_dir).join(point_id)
}

fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(KEY_REL)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Err("目标路径非法".to_string());
    };
    fs::create_dir_all(parent).map_err(|e| format!("创建目录失败：{e}"))?;
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|v| v.to_str()).unwrap_or("file")
    ));
    fs::write(&tmp, bytes).map_err(|e| format!("写入文件失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| format!("替换文件失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn read_limited(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, RollbackError> {
    let meta = fs::metadata(path).map_err(|_| RollbackError::corrupt(format!("{label}不可读")))?;
    if meta.len() > max_bytes {
        return Err(RollbackError::corrupt(format!("{label}超过大小上限")));
    }
    fs::read(path).map_err(|_| RollbackError::corrupt(format!("{label}读取失败")))
}

/* -------------------- 宿主临时密钥与加密 -------------------- */

fn parse_key_hex(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    Some(bytes)
}

fn load_key(data_dir: &Path) -> Option<[u8; 32]> {
    let raw = fs::read_to_string(key_path(data_dir)).ok()?;
    parse_key_hex(&raw)
}

fn load_or_create_key(data_dir: &Path) -> Result<[u8; 32], RollbackError> {
    if let Some(key) = load_key(data_dir) {
        return Ok(key);
    }
    let path = key_path(data_dir);
    if let Ok(raw) = fs::read_to_string(&path) {
        return parse_key_hex(&raw)
            .ok_or_else(|| RollbackError::key("宿主回滚密钥文件损坏，拒绝继续"));
    }
    let Some(parent) = path.parent() else {
        return Err(RollbackError::key("宿主回滚密钥路径非法"));
    };
    fs::create_dir_all(parent).map_err(|_| RollbackError::key("创建宿主回滚密钥目录失败"))?;
    let hex_key = random_hex(32);
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            file.write_all(hex_key.as_bytes())
                .and_then(|_| file.write_all(b"\n"))
                .map_err(|_| RollbackError::key("写入宿主回滚密钥失败"))?;
            parse_key_hex(&hex_key).ok_or_else(|| RollbackError::key("生成的宿主回滚密钥非法"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let raw = fs::read_to_string(&path)
                .map_err(|_| RollbackError::key("读取宿主回滚密钥失败"))?;
            parse_key_hex(&raw).ok_or_else(|| RollbackError::key("宿主回滚密钥文件损坏，拒绝继续"))
        }
        Err(_) => Err(RollbackError::key("创建宿主回滚密钥失败")),
    }
}

fn derive_key(master: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(b"hivepost-rollback/v1"), master);
    let mut out = [0u8; 32];
    hkdf.expand(info, &mut out)
        .expect("32 字节派生密钥长度合法");
    out
}

fn seal_blob(master: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(plaintext)
        .map_err(|e| format!("压缩快照失败：{e}"))?;
    let compressed = encoder.finish().map_err(|e| format!("压缩快照失败：{e}"))?;
    let key = derive_key(master, b"aes-256-gcm");
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "初始化加密器失败".to_string())?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), compressed.as_slice())
        .map_err(|_| "加密回滚点快照失败".to_string())?;
    let mut out = Vec::with_capacity(BLOB_MAGIC.len() + 12 + ciphertext.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// 解密快照；调用前已核对密文文件摘要与清单 MAC，解密失败即视为宿主密钥不匹配。
fn open_blob(master: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, RollbackError> {
    if blob.len() < BLOB_MAGIC.len() + 12 + 16 || &blob[..BLOB_MAGIC.len()] != BLOB_MAGIC {
        return Err(RollbackError::corrupt("回滚点快照密文格式非法"));
    }
    let nonce = Nonce::from_slice(&blob[BLOB_MAGIC.len()..BLOB_MAGIC.len() + 12]);
    let ciphertext = &blob[BLOB_MAGIC.len() + 12..];
    let key = derive_key(master, b"aes-256-gcm");
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| RollbackError::key("初始化解密器失败"))?;
    let compressed = cipher.decrypt(nonce, ciphertext).map_err(|_| {
        RollbackError::key("回滚点快照无法用当前宿主密钥解密（密钥不匹配或快照被替换）")
    })?;
    let mut decoder = GzDecoder::new(compressed.as_slice());
    let mut plaintext = Vec::new();
    decoder
        .read_to_end(&mut plaintext)
        .map_err(|_| RollbackError::corrupt("回滚点快照解压失败"))?;
    Ok(plaintext)
}

fn compute_manifest_mac(master: &[u8; 32], manifest: &PointManifest) -> Result<String, String> {
    let mut value =
        serde_json::to_value(manifest).map_err(|e| format!("序列化回滚点清单失败：{e}"))?;
    if let Some(object) = value.as_object_mut() {
        object.remove("mac");
    }
    let canonical = hivepost_core::digest::canonicalize(&value)
        .map_err(|_| "规范化回滚点清单失败".to_string())?;
    let mac_key = derive_key(master, b"hmac-sha256");
    let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key)
        .map_err(|_| "初始化清单校验失败".to_string())?;
    hmac.update(canonical.as_bytes());
    Ok(hex::encode(hmac.finalize().into_bytes()))
}

fn verify_manifest_mac(master: &[u8; 32], manifest: &PointManifest) -> Result<bool, String> {
    let Some(provided) = hex::decode(&manifest.mac).ok() else {
        return Ok(false);
    };
    let mut value =
        serde_json::to_value(manifest).map_err(|e| format!("序列化回滚点清单失败：{e}"))?;
    if let Some(object) = value.as_object_mut() {
        object.remove("mac");
    }
    let canonical = hivepost_core::digest::canonicalize(&value)
        .map_err(|_| "规范化回滚点清单失败".to_string())?;
    let mac_key = derive_key(master, b"hmac-sha256");
    let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key)
        .map_err(|_| "初始化清单校验失败".to_string())?;
    hmac.update(canonical.as_bytes());
    Ok(hmac.verify_slice(&provided).is_ok())
}

/* -------------------- 清单与索引模型 -------------------- */

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PointDatabaseMeta {
    schema_version: i32,
    tables: BTreeMap<String, usize>,
    rows: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PointFilesMeta {
    count: u64,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PointBlobStorage {
    file: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PointManifest {
    format: String,
    format_version: u32,
    pub(crate) point_id: String,
    trigger: String,
    created_at_ms: u64,
    from_version: String,
    site_schema: u32,
    database: PointDatabaseMeta,
    files: PointFilesMeta,
    database_blob: PointBlobStorage,
    files_blob: PointBlobStorage,
    mac: String,
}

impl PointManifest {
    fn size_bytes(&self) -> u64 {
        self.database_blob
            .bytes
            .saturating_add(self.files_blob.bytes)
    }
}

fn manifest_summary_view(manifest: &PointManifest) -> Value {
    json!({
        "pointId": manifest.point_id,
        "trigger": manifest.trigger,
        "createdAtMs": manifest.created_at_ms,
        "fromVersion": manifest.from_version,
        "siteSchema": manifest.site_schema,
        "database": {
            "schemaVersion": manifest.database.schema_version,
            "tableCount": manifest.database.tables.len(),
            "rows": manifest.database.rows,
        },
        "files": {
            "count": manifest.files.count,
            "bytes": manifest.files.bytes,
        },
        "sizeBytes": manifest.size_bytes(),
    })
}

fn manifest_detail_view(manifest: &PointManifest) -> Value {
    let mut view = manifest_summary_view(manifest);
    if let Some(object) = view.as_object_mut() {
        object.insert(
            "database".to_string(),
            json!({
                "schemaVersion": manifest.database.schema_version,
                "tables": manifest.database.tables,
                "tableCount": manifest.database.tables.len(),
                "rows": manifest.database.rows,
                "sha256": manifest.database.sha256,
            }),
        );
        object.insert(
            "files".to_string(),
            json!({
                "count": manifest.files.count,
                "bytes": manifest.files.bytes,
                "sha256": manifest.files.sha256,
            }),
        );
        object.insert(
            "blobs".to_string(),
            json!({
                "database": manifest.database_blob,
                "files": manifest.files_blob,
            }),
        );
        object.insert("mac".to_string(), json!(manifest.mac));
    }
    view
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IndexEntry {
    point_id: String,
    trigger: String,
    created_at_ms: u64,
    from_version: String,
    site_schema: u32,
    db_rows: u64,
    db_tables: u64,
    files_count: u64,
    files_bytes: u64,
    size_bytes: u64,
}

impl IndexEntry {
    fn from_manifest(manifest: &PointManifest) -> Self {
        Self {
            point_id: manifest.point_id.clone(),
            trigger: manifest.trigger.clone(),
            created_at_ms: manifest.created_at_ms,
            from_version: manifest.from_version.clone(),
            site_schema: manifest.site_schema,
            db_rows: manifest.database.rows,
            db_tables: manifest.database.tables.len() as u64,
            files_count: manifest.files.count,
            files_bytes: manifest.files.bytes,
            size_bytes: manifest.size_bytes(),
        }
    }

    fn view(&self) -> Value {
        json!({
            "pointId": self.point_id,
            "trigger": self.trigger,
            "createdAtMs": self.created_at_ms,
            "fromVersion": self.from_version,
            "siteSchema": self.site_schema,
            "database": {
                "tableCount": self.db_tables,
                "rows": self.db_rows,
            },
            "files": {
                "count": self.files_count,
                "bytes": self.files_bytes,
            },
            "sizeBytes": self.size_bytes,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RollbackIndex {
    schema: u32,
    points: Vec<IndexEntry>,
}

impl Default for RollbackIndex {
    fn default() -> Self {
        Self {
            schema: INDEX_SCHEMA,
            points: Vec::new(),
        }
    }
}

fn index_path(data_dir: &Path) -> PathBuf {
    points_root(data_dir).join(INDEX_FILE)
}

fn load_index(data_dir: &Path) -> RollbackIndex {
    let path = index_path(data_dir);
    let Ok(meta) = fs::metadata(&path) else {
        return RollbackIndex::default();
    };
    if meta.len() > MAX_INDEX_BYTES {
        return RollbackIndex::default();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return RollbackIndex::default();
    };
    match serde_json::from_str::<RollbackIndex>(&raw) {
        Ok(index) if index.schema == INDEX_SCHEMA => RollbackIndex {
            schema: INDEX_SCHEMA,
            points: index
                .points
                .into_iter()
                .filter(|entry| valid_point_id(&entry.point_id))
                .collect(),
        },
        _ => RollbackIndex::default(),
    }
}

fn save_index(data_dir: &Path, index: &RollbackIndex) -> Result<(), RollbackError> {
    let body = serde_json::to_vec_pretty(index).map_err(|_| {
        RollbackError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rollback.io",
            "序列化回滚点索引失败",
        )
    })?;
    write_private(&index_path(data_dir), &body).map_err(|_| {
        RollbackError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rollback.io",
            "写入回滚点索引失败",
        )
    })
}

fn live_index_entries(data_dir: &Path) -> Vec<IndexEntry> {
    load_index(data_dir)
        .points
        .into_iter()
        .filter(|entry| {
            point_dir(data_dir, &entry.point_id)
                .join(MANIFEST_FILE)
                .is_file()
        })
        .collect()
}

/// 4A 更新检查视图里的回滚点摘要：能力（站点目录模式）、宿主密钥状态、数量与最近一个回滚点。
pub(crate) fn summary(data_dir: &Path) -> Value {
    let entries = live_index_entries(data_dir);
    let latest = entries.first().map(|entry| {
        json!({
            "pointId": entry.point_id,
            "trigger": entry.trigger,
            "createdAtMs": entry.created_at_ms,
            "fromVersion": entry.from_version,
        })
    });
    json!({
        "capable": site_backup::site_root_from_data_dir(data_dir).is_some(),
        "keyReady": load_key(data_dir).is_some(),
        "maxPoints": MAX_POINTS,
        "count": entries.len(),
        "latest": latest,
        "points": entries.iter().map(IndexEntry::view).collect::<Vec<_>>(),
    })
}

/* -------------------- 站点文件快照容器 -------------------- */

struct FileEntry {
    path: String,
    data: Vec<u8>,
}

fn rel_to_slash(rel: &Path) -> Result<String, String> {
    let mut parts: Vec<&str> = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(value) => {
                let text = value
                    .to_str()
                    .ok_or_else(|| "站点文件路径不是合法 UTF-8".to_string())?;
                parts.push(text);
            }
            Component::CurDir => {}
            _ => return Err("站点文件相对路径含非法组件".to_string()),
        }
    }
    if parts.is_empty() {
        return Err("站点文件相对路径为空".to_string());
    }
    Ok(parts.join("/"))
}

fn path_from_rel(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.len() > MAX_PATH_BYTES || rel.starts_with('/') || rel.contains('\\') {
        return Err("回滚点文件路径非法".to_string());
    }
    let mut out = PathBuf::new();
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("回滚点文件路径含非法组件".to_string());
        }
        if part.contains(':') || part.contains('\0') {
            return Err("回滚点文件路径含非法字符".to_string());
        }
        out.push(part);
    }
    Ok(out)
}

fn is_excluded_rel(rel: &str) -> bool {
    let first = rel.split('/').next().unwrap_or("");
    if matches!(
        first,
        "backups" | "logs" | "updates" | "releases" | "current"
    ) {
        return true;
    }
    if first.starts_with(".rollback-") {
        return true;
    }
    rel == "data/ops/rollback-points"
        || rel.starts_with("data/ops/rollback-points/")
        || rel == "data/ops/rollback-key"
        || rel == "data/ops/rollback-key.tmp"
        || rel == "data/ops/upgrade-transaction.json"
        || rel == "data/ops/upgrade-transaction.json.tmp"
        || rel == "data/ops/upgrade-switch-request.json"
        || rel == "data/ops/upgrade-switch-request.json.tmp"
}

fn walk_site_files(
    site: &Path,
    dir: &Path,
    with_content: bool,
    out: &mut Vec<FileEntry>,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("读取站点目录失败：{e}"))?
        .filter_map(|entry| entry.ok().map(|value| value.path()))
        .collect();
    children.sort();
    for path in children {
        // 运行中的站点会原子替换/清理运行时文件：目录项在列举后消失（NotFound）时跳过，
        // 其它读取错误仍 fail-closed。
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("读取站点文件信息失败：{error}")),
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = path
            .strip_prefix(site)
            .map_err(|_| "站点文件相对路径失败".to_string())?;
        let rel_str = rel_to_slash(rel)?;
        if is_excluded_rel(&rel_str) {
            continue;
        }
        if meta.is_dir() {
            walk_site_files(site, &path, with_content, out, total_bytes)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if out.len() >= MAX_FILES {
            return Err("站点文件数量超过回滚点上限".to_string());
        }
        if meta.len() > MAX_SINGLE_FILE {
            return Err(format!("站点文件 {rel_str} 超过回滚点单文件上限"));
        }
        *total_bytes = total_bytes
            .checked_add(meta.len())
            .filter(|value| *value <= MAX_TOTAL_BYTES)
            .ok_or_else(|| "站点文件总大小超过回滚点上限".to_string())?;
        let data = if with_content {
            match fs::read(&path) {
                Ok(data) => data,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(format!("读取站点文件失败（{rel_str}）：{error}"));
                }
            }
        } else {
            Vec::new()
        };
        out.push(FileEntry {
            path: rel_str,
            data,
        });
    }
    Ok(())
}

fn collect_site_files(site: &Path) -> Result<Vec<FileEntry>, String> {
    let mut out = Vec::new();
    let mut total = 0u64;
    walk_site_files(site, site, true, &mut out, &mut total)?;
    out.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(out)
}

fn collect_site_rel_paths(site: &Path) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut total = 0u64;
    walk_site_files(site, site, false, &mut out, &mut total)?;
    out.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(out.into_iter().map(|entry| entry.path).collect())
}

fn pack_file_entries(entries: &[FileEntry]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(FILE_MAGIC);
    out.extend_from_slice(&(entries.len() as u64).to_be_bytes());
    for entry in entries {
        let path = entry.path.as_bytes();
        if path.is_empty() || path.len() > MAX_PATH_BYTES {
            return Err("回滚点文件路径过长".to_string());
        }
        out.extend_from_slice(&(path.len() as u32).to_be_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&(entry.data.len() as u64).to_be_bytes());
        out.extend_from_slice(&entry.data);
    }
    Ok(out)
}

fn unpack_file_entries(bytes: &[u8]) -> Result<Vec<FileEntry>, RollbackError> {
    if bytes.len() < FILE_MAGIC.len() + 8 || &bytes[..FILE_MAGIC.len()] != FILE_MAGIC {
        return Err(RollbackError::corrupt("回滚点文件快照格式非法"));
    }
    let mut cursor = FILE_MAGIC.len();
    let read_u64 = |cursor: &mut usize| -> Result<u64, RollbackError> {
        if *cursor + 8 > bytes.len() {
            return Err(RollbackError::corrupt("回滚点文件快照不完整"));
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[*cursor..*cursor + 8]);
        *cursor += 8;
        Ok(u64::from_be_bytes(raw))
    };
    let count = read_u64(&mut cursor)?;
    if count > MAX_FILES as u64 {
        return Err(RollbackError::corrupt("回滚点文件快照数量超过上限"));
    }
    let mut entries: Vec<FileEntry> = Vec::with_capacity(count as usize);
    let mut total_bytes = 0u64;
    for _ in 0..count {
        if cursor + 4 > bytes.len() {
            return Err(RollbackError::corrupt("回滚点文件快照不完整"));
        }
        let mut raw_len = [0u8; 4];
        raw_len.copy_from_slice(&bytes[cursor..cursor + 4]);
        cursor += 4;
        let path_len = u32::from_be_bytes(raw_len) as usize;
        if path_len == 0 || path_len > MAX_PATH_BYTES || cursor + path_len > bytes.len() {
            return Err(RollbackError::corrupt("回滚点文件路径非法"));
        }
        let path = std::str::from_utf8(&bytes[cursor..cursor + path_len])
            .map_err(|_| RollbackError::corrupt("回滚点文件路径不是合法 UTF-8"))?
            .to_string();
        cursor += path_len;
        path_from_rel(&path).map_err(RollbackError::corrupt)?;
        if is_excluded_rel(&path) {
            return Err(RollbackError::corrupt("回滚点文件快照包含禁止恢复的路径"));
        }
        let data_len = read_u64(&mut cursor)?;
        if data_len > MAX_SINGLE_FILE || cursor + data_len as usize > bytes.len() {
            return Err(RollbackError::corrupt("回滚点文件内容长度非法"));
        }
        total_bytes = total_bytes
            .checked_add(data_len)
            .filter(|value| *value <= MAX_TOTAL_BYTES)
            .ok_or_else(|| RollbackError::corrupt("回滚点文件快照超过大小上限"))?;
        let data = bytes[cursor..cursor + data_len as usize].to_vec();
        cursor += data_len as usize;
        entries.push(FileEntry { path, data });
    }
    if cursor != bytes.len() {
        return Err(RollbackError::corrupt("回滚点文件快照含多余数据"));
    }
    Ok(entries)
}

/* -------------------- 回滚点读取与完整性校验 -------------------- */

struct OpenedPoint {
    manifest: PointManifest,
    database_bytes: Vec<u8>,
    files: Vec<FileEntry>,
}

fn read_manifest(data_dir: &Path, point_id: &str) -> Result<PointManifest, RollbackError> {
    if !valid_point_id(point_id) {
        return Err(RollbackError::not_found());
    }
    let path = point_dir(data_dir, point_id).join(MANIFEST_FILE);
    if !path.is_file() {
        return Err(RollbackError::not_found());
    }
    let raw = read_limited(&path, MAX_MANIFEST_BYTES, "回滚点清单")?;
    let manifest: PointManifest = serde_json::from_slice(&raw)
        .map_err(|_| RollbackError::corrupt("回滚点清单结构非法或含未知字段"))?;
    if manifest.format != POINT_FORMAT || manifest.format_version != POINT_FORMAT_VERSION {
        return Err(RollbackError::corrupt("回滚点清单格式或版本不受支持"));
    }
    if manifest.point_id != point_id {
        return Err(RollbackError::corrupt("回滚点清单与目录不一致"));
    }
    if !matches!(manifest.trigger.as_str(), "manual" | "upgrade") {
        return Err(RollbackError::corrupt("回滚点触发来源非法"));
    }
    Ok(manifest)
}

fn read_blob_file(
    data_dir: &Path,
    point_id: &str,
    meta: &PointBlobStorage,
    expected_name: &str,
) -> Result<Vec<u8>, RollbackError> {
    if meta.file != expected_name || meta.bytes > MAX_BLOB_FILE_BYTES {
        return Err(RollbackError::corrupt("回滚点快照明细非法"));
    }
    let path = point_dir(data_dir, point_id).join(expected_name);
    let bytes = read_limited(&path, MAX_BLOB_FILE_BYTES, "回滚点快照文件")?;
    if bytes.len() as u64 != meta.bytes || sha256_hex(&bytes) != meta.sha256 {
        return Err(RollbackError::corrupt("回滚点快照文件摘要不一致"));
    }
    Ok(bytes)
}

fn open_point(data_dir: &Path, point_id: &str) -> Result<OpenedPoint, RollbackError> {
    let manifest = read_manifest(data_dir, point_id)?;
    let master = load_key(data_dir)
        .ok_or_else(|| RollbackError::key("宿主回滚密钥缺失或损坏，无法解密回滚点"))?;
    let mac_ok = verify_manifest_mac(&master, &manifest)
        .map_err(|_| RollbackError::corrupt("回滚点清单校验失败"))?;
    if !mac_ok {
        return Err(RollbackError::corrupt(
            "回滚点清单 MAC 校验失败（可能被篡改）",
        ));
    }
    let database_blob = read_blob_file(
        data_dir,
        point_id,
        &manifest.database_blob,
        DATABASE_BLOB_FILE,
    )?;
    let files_blob = read_blob_file(data_dir, point_id, &manifest.files_blob, FILES_BLOB_FILE)?;
    let database_bytes = open_blob(&master, &database_blob)?;
    if sha256_hex(&database_bytes) != manifest.database.sha256 {
        return Err(RollbackError::corrupt("回滚点数据库快照摘要不一致"));
    }
    let summary = backup::validate_platform_snapshot(&database_bytes)
        .map_err(|_| RollbackError::corrupt("回滚点数据库快照结构非法或不兼容"))?;
    if summary.schema_version != manifest.database.schema_version
        || summary.rows != manifest.database.rows
    {
        return Err(RollbackError::corrupt("回滚点数据库快照与清单摘要不一致"));
    }
    let files_plain = open_blob(&master, &files_blob)?;
    if sha256_hex(&files_plain) != manifest.files.sha256 {
        return Err(RollbackError::corrupt("回滚点文件快照摘要不一致"));
    }
    let files = unpack_file_entries(&files_plain)?;
    if files.len() as u64 != manifest.files.count
        || files
            .iter()
            .map(|entry| entry.data.len() as u64)
            .sum::<u64>()
            != manifest.files.bytes
    {
        return Err(RollbackError::corrupt("回滚点文件快照与清单摘要不一致"));
    }
    Ok(OpenedPoint {
        manifest,
        database_bytes,
        files,
    })
}

/* -------------------- 文件应用与恢复 -------------------- */

fn apply_files(site: &Path, entries: &[FileEntry]) -> Result<usize, String> {
    let target: BTreeSet<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    let existing = collect_site_rel_paths(site)?;
    let mut removed = 0usize;
    for rel in existing {
        if !target.contains(rel.as_str()) {
            let path = site.join(path_from_rel(&rel)?);
            fs::remove_file(&path).map_err(|e| format!("删除多余文件失败（{rel}）：{e}"))?;
            removed += 1;
        }
    }
    for entry in entries {
        let path = site.join(path_from_rel(&entry.path)?);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败：{e}"))?;
        }
        fs::write(&path, &entry.data)
            .map_err(|e| format!("写入文件失败（{}）：{e}", entry.path))?;
        super::deployment::set_executable_if_program(&path);
    }
    Ok(removed)
}

/// 升级应用失败时的自动回滚入口（复用回滚点恢复逻辑；调用方负责清除升级事务与审计）。
pub(crate) async fn restore_point_for_upgrade(
    state: &PlatformWebState,
    point_id: &str,
) -> Result<(), RollbackError> {
    restore_point_inner(state, point_id).await.map(|_| ())
}

/* -------------------- HTTP 处理器 -------------------- */

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EmptyBody {}

pub(crate) async fn audit_rollback(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    outcome: &str,
    detail: Value,
) {
    let is_system = session.account_id.is_empty();
    state
        .auth
        .record_instance_audit(
            if is_system {
                None
            } else {
                Some(&session.account_id)
            },
            if is_system { "system" } else { "account" },
            AUDIT_ACTION,
            outcome,
            Some(request_ctx.request_id.as_str()),
            Some("site"),
            Some("rollback"),
            detail,
        )
        .await;
}

/// 系统身份（自动安全更新任务）写回滚点审计：不记具体账号与请求 id。
pub(crate) async fn audit_rollback_system(state: &PlatformWebState, outcome: &str, detail: Value) {
    state
        .auth
        .record_instance_audit(
            None,
            "system",
            AUDIT_ACTION,
            outcome,
            None,
            Some("site"),
            Some("rollback"),
            detail,
        )
        .await;
}

async fn list_points(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(error) = require_admin(&session) {
        return error.into_response();
    }
    let entries = live_index_entries(&state.data_dir);
    Json(json!({
        "points": entries.iter().map(IndexEntry::view).collect::<Vec<_>>(),
        "maxPoints": MAX_POINTS,
        "rollback": summary(&state.data_dir),
    }))
    .into_response()
}

async fn create_point(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(error) = require_admin(&session) {
        return error.into_response();
    }
    if !body.iter().all(|value| value.is_ascii_whitespace())
        && serde_json::from_slice::<EmptyBody>(&body).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "rollback.request",
            "创建回滚点不接受未知字段（请求体为 {} 或空）",
        );
    }
    let started = Instant::now();
    let result = create_point_with_trigger(&state, "manual").await;
    match result {
        Ok(manifest) => {
            audit_rollback(
                &state,
                &session,
                &request_ctx,
                "success",
                json!({
                    "op": "create",
                    "pointId": manifest.point_id,
                    "trigger": manifest.trigger,
                    "dbRows": manifest.database.rows,
                    "dbTables": manifest.database.tables.len(),
                    "files": manifest.files.count,
                    "filesBytes": manifest.files.bytes,
                    "sizeBytes": manifest.size_bytes(),
                    "durationMs": started.elapsed().as_millis() as u64,
                }),
            )
            .await;
            Json(json!({
                "ok": true,
                "point": manifest_detail_view(&manifest),
                "rollback": summary(&state.data_dir),
            }))
            .into_response()
        }
        Err(error) => {
            audit_rollback(
                &state,
                &session,
                &request_ctx,
                "failure",
                json!({
                    "op": "create",
                    "code": error.code,
                    "durationMs": started.elapsed().as_millis() as u64,
                }),
            )
            .await;
            error.into_response()
        }
    }
}

/// 创建回滚点（`trigger`：`manual` 手动 / `upgrade` 升级前自动创建）。
pub(crate) async fn create_point_with_trigger(
    state: &PlatformWebState,
    trigger: &str,
) -> Result<PointManifest, RollbackError> {
    if !matches!(trigger, "manual" | "upgrade") {
        return Err(RollbackError::new(
            StatusCode::BAD_REQUEST,
            "rollback.request",
            "回滚点触发来源只支持 manual / upgrade",
        ));
    }
    let _guard = BusyGuard::acquire()?;
    let site = site_root(&state.data_dir)?;
    let database_url = console::backup_database_url(&state.data_dir).ok_or_else(|| {
        RollbackError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rollback.config",
            "站点缺少数据库连接配置，无法创建回滚点",
        )
    })?;
    let created_at_ms = now_ms();
    let (database_bytes, db_summary) =
        backup::export_platform_snapshot(&database_url, &state.data_dir)
            .await
            .map_err(|error| {
                RollbackError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "rollback.db",
                    format!("导出数据库快照失败（{}）：{}", error.code, error.message),
                )
            })?;
    let files = collect_site_files(&site)
        .map_err(|message| RollbackError::new(StatusCode::CONFLICT, "rollback.files", message))?;
    let files_count = files.len() as u64;
    let files_bytes_total = files
        .iter()
        .map(|entry| entry.data.len() as u64)
        .sum::<u64>();
    let files_container = pack_file_entries(&files)
        .map_err(|message| RollbackError::new(StatusCode::CONFLICT, "rollback.files", message))?;
    let files_sha256 = sha256_hex(&files_container);

    let master = load_or_create_key(&state.data_dir)?;
    let database_blob = seal_blob(&master, &database_bytes).map_err(|message| {
        RollbackError::new(StatusCode::INTERNAL_SERVER_ERROR, "rollback.io", message)
    })?;
    let files_blob = seal_blob(&master, &files_container).map_err(|message| {
        RollbackError::new(StatusCode::INTERNAL_SERVER_ERROR, "rollback.io", message)
    })?;

    let site_schema = read_site_schema(&state.data_dir);
    let point_id = format!("rb-{created_at_ms}-{}", &random_hex(2));
    if point_dir(&state.data_dir, &point_id).exists() {
        return Err(RollbackError::new(
            StatusCode::CONFLICT,
            "rollback.busy",
            "回滚点 id 冲突，请重试",
        ));
    }
    let mut manifest = PointManifest {
        format: POINT_FORMAT.to_string(),
        format_version: POINT_FORMAT_VERSION,
        point_id: point_id.clone(),
        trigger: trigger.to_string(),
        created_at_ms,
        from_version: env!("CARGO_PKG_VERSION").to_string(),
        site_schema,
        database: PointDatabaseMeta {
            schema_version: db_summary.schema_version,
            tables: db_summary.tables,
            rows: db_summary.rows,
            sha256: sha256_hex(&database_bytes),
        },
        files: PointFilesMeta {
            count: files_count,
            bytes: files_bytes_total,
            sha256: files_sha256,
        },
        database_blob: PointBlobStorage {
            file: DATABASE_BLOB_FILE.to_string(),
            bytes: database_blob.len() as u64,
            sha256: sha256_hex(&database_blob),
        },
        files_blob: PointBlobStorage {
            file: FILES_BLOB_FILE.to_string(),
            bytes: files_blob.len() as u64,
            sha256: sha256_hex(&files_blob),
        },
        mac: String::new(),
    };
    manifest.mac = compute_manifest_mac(&master, &manifest).map_err(|message| {
        RollbackError::new(StatusCode::INTERNAL_SERVER_ERROR, "rollback.io", message)
    })?;

    let dir = point_dir(&state.data_dir, &point_id);
    let write_result = (|| -> Result<(), String> {
        fs::create_dir_all(&dir).map_err(|e| format!("创建回滚点目录失败：{e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        write_private(
            &dir.join(MANIFEST_FILE),
            &serde_json::to_vec_pretty(&manifest)
                .map_err(|e| format!("序列化回滚点清单失败：{e}"))?,
        )?;
        write_private(&dir.join(DATABASE_BLOB_FILE), &database_blob)?;
        write_private(&dir.join(FILES_BLOB_FILE), &files_blob)?;
        Ok(())
    })();
    if let Err(message) = write_result {
        let _ = fs::remove_dir_all(&dir);
        return Err(RollbackError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rollback.io",
            message,
        ));
    }

    // 更新索引并按上限淘汰最旧回滚点。
    let mut index = load_index(&state.data_dir);
    index
        .points
        .retain(|entry| entry.point_id != manifest.point_id);
    index.points.insert(0, IndexEntry::from_manifest(&manifest));
    index
        .points
        .sort_by_key(|entry| std::cmp::Reverse(entry.created_at_ms));
    let pruned: Vec<IndexEntry> = if index.points.len() > MAX_POINTS {
        index.points.split_off(MAX_POINTS)
    } else {
        Vec::new()
    };
    if let Err(error) = save_index(&state.data_dir, &index) {
        let _ = fs::remove_dir_all(&dir);
        return Err(error);
    }
    for old in pruned {
        let _ = fs::remove_dir_all(point_dir(&state.data_dir, &old.point_id));
    }
    Ok(manifest)
}

fn read_site_schema(data_dir: &Path) -> u32 {
    let Some(root) = site_backup::site_root_from_data_dir(data_dir) else {
        return hivepost_host::site_upgrade::SITE_STATE_SCHEMA;
    };
    let layout = hivepost_host::site::SiteLayout::new(root);
    hivepost_host::site_upgrade::load_site_state(&layout)
        .ok()
        .flatten()
        .map(|state| state.schema)
        .unwrap_or(hivepost_host::site_upgrade::SITE_STATE_SCHEMA)
}

async fn point_detail(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(point_id): AxumPath<String>,
) -> Response {
    if let Err(error) = require_admin(&session) {
        return error.into_response();
    }
    match read_manifest(&state.data_dir, &point_id) {
        Ok(manifest) => Json(json!({
            "point": manifest_detail_view(&manifest),
            "rollback": summary(&state.data_dir),
        }))
        .into_response(),
        Err(error) => error.into_response(),
    }
}

async fn verify_point(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(point_id): AxumPath<String>,
) -> Response {
    if let Err(error) = require_admin(&session) {
        return error.into_response();
    }
    let started = Instant::now();
    let result = (|| -> Result<OpenedPoint, RollbackError> {
        let _guard = BusyGuard::acquire()?;
        open_point(&state.data_dir, &point_id)
    })();
    match result {
        Ok(opened) => {
            audit_rollback(
                &state,
                &session,
                &request_ctx,
                "success",
                json!({
                    "op": "verify",
                    "pointId": opened.manifest.point_id,
                    "files": opened.files.len(),
                    "dbRows": opened.manifest.database.rows,
                    "durationMs": started.elapsed().as_millis() as u64,
                }),
            )
            .await;
            Json(json!({
                "ok": true,
                "verifiedAtMs": now_ms(),
                "point": manifest_detail_view(&opened.manifest),
                "verified": {
                    "files": opened.files.len(),
                    "database": {
                        "schemaVersion": opened.manifest.database.schema_version,
                        "tableCount": opened.manifest.database.tables.len(),
                        "rows": opened.manifest.database.rows,
                    },
                },
            }))
            .into_response()
        }
        Err(error) => {
            audit_rollback(
                &state,
                &session,
                &request_ctx,
                "failure",
                json!({
                    "op": "verify",
                    "pointId": point_id,
                    "code": error.code,
                    "durationMs": started.elapsed().as_millis() as u64,
                }),
            )
            .await;
            error.into_response()
        }
    }
}

async fn restore_point(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(point_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Err(error) = require_admin(&session) {
        return error.into_response();
    }
    if !body.iter().all(|value| value.is_ascii_whitespace())
        && serde_json::from_slice::<EmptyBody>(&body).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "rollback.request",
            "恢复回滚点不接受未知字段（请求体为 {} 或空）",
        );
    }
    let started = Instant::now();
    let result = restore_point_inner(&state, &point_id).await;
    match result {
        Ok(restored) => {
            // 恢复成功后清理升级事务与待处理切换请求（避免旧事务/旧请求继续驱动发布切换）。
            let (upgrade_tx_removed, switch_request_removed) =
                super::updates::clear_upgrade_state_after_restore(&state.data_dir);
            // 恢复后健康检查摘要（复用站点健康/应用后健康检查语义，不回显敏感值）。
            let health = super::updates::restore_health_summary(&state).await;
            let health_status = health
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("warning")
                .to_string();
            let health_checks = health
                .get("checks")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            let health_failed_checks: Vec<String> = health
                .get("checks")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter(|item| item["status"] == "error")
                        .filter_map(|item| item["id"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            audit_rollback(
                &state,
                &session,
                &request_ctx,
                "success",
                json!({
                    "op": "restore",
                    "pointId": point_id,
                    "filesRestored": restored.files_restored,
                    "filesRemoved": restored.files_removed,
                    "dbRows": restored.db_rows,
                    "dbTables": restored.db_tables,
                    "healthStatus": health_status,
                    "healthFailedChecks": health_failed_checks,
                    "healthCheckCount": health_checks,
                    "upgradeTransactionRemoved": upgrade_tx_removed,
                    "switchRequestRemoved": switch_request_removed,
                    "restartRecommended": true,
                    "durationMs": started.elapsed().as_millis() as u64,
                }),
            )
            .await;
            Json(json!({
                "ok": true,
                "restored": {
                    "pointId": point_id,
                    "filesRestored": restored.files_restored,
                    "filesRemoved": restored.files_removed,
                    "database": {
                        "schemaVersion": restored.schema_version,
                        "tableCount": restored.db_tables,
                        "rows": restored.db_rows,
                    },
                    "maintenanceRestored": true,
                    "health": health,
                    "upgradeCleared": {
                        "transactionRemoved": upgrade_tx_removed,
                        "switchRequestRemoved": switch_request_removed,
                    },
                    "restartRecommended": true,
                },
                "rollback": summary(&state.data_dir),
            }))
            .into_response()
        }
        Err(error) => {
            audit_rollback(
                &state,
                &session,
                &request_ctx,
                "failure",
                json!({
                    "op": "restore",
                    "pointId": point_id,
                    "code": error.code,
                    "durationMs": started.elapsed().as_millis() as u64,
                }),
            )
            .await;
            error.into_response()
        }
    }
}

struct RestoreOutcome {
    files_restored: usize,
    files_removed: usize,
    schema_version: i32,
    db_tables: usize,
    db_rows: u64,
}

async fn restore_point_inner(
    state: &PlatformWebState,
    point_id: &str,
) -> Result<RestoreOutcome, RollbackError> {
    let _guard = BusyGuard::acquire()?;
    let site = site_root(&state.data_dir)?;
    let database_url = console::backup_database_url(&state.data_dir).ok_or_else(|| {
        RollbackError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rollback.config",
            "站点缺少数据库连接配置，无法恢复回滚点",
        )
    })?;
    // 1) 完整校验快照（解密、MAC、摘要、结构、路径安全），任何问题都在改动数据前拒绝。
    let opened = open_point(&state.data_dir, point_id)?;
    // 2) 记录恢复前的文件快照，用于失败回退（内存中，排除项与回滚点一致）。
    let pre_entries = collect_site_files(&site).map_err(|message| {
        RollbackError::new(StatusCode::INTERNAL_SERVER_ERROR, "rollback.io", message)
    })?;
    // 3) 自动维护模式（恢复前的状态与文案在结束后还原）。
    let (prev_enabled, prev_message) = console::maintenance_status(&state.data_dir);
    if !prev_enabled {
        console::set_maintenance_status(
            &state.data_dir,
            true,
            Some(RESTORE_MAINTENANCE_NOTICE.to_string()),
        )
        .map_err(|_| {
            RollbackError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "rollback.io",
                "开启维护模式失败，已中止恢复",
            )
        })?;
    }
    let restore_maintenance = || {
        let _ =
            console::set_maintenance_status(&state.data_dir, prev_enabled, prev_message.clone());
    };
    // 4) 应用站点文件（快照未包含的文件会被移除；排除目录保持不动）。
    let files_removed = match apply_files(&site, &opened.files) {
        Ok(removed) => removed,
        Err(message) => {
            let _ = apply_files(&site, &pre_entries);
            super::deployment::repair_current_link(&site);
            restore_maintenance();
            return Err(RollbackError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "rollback.restore",
                format!("恢复站点文件失败，已回退到恢复前文件：{message}"),
            ));
        }
    };
    // 发布目录不在快照内：恢复站点文件后按恢复出的 VERSION 重新对齐 current 指针。
    super::deployment::repair_current_link(&site);
    // 5) 恢复数据库（单事务；失败整事务回滚并回退已替换的文件）。
    let summary =
        match backup::restore_platform_snapshot(&database_url, &opened.database_bytes).await {
            Ok(summary) => summary,
            Err(error) => {
                let _ = apply_files(&site, &pre_entries);
                super::deployment::repair_current_link(&site);
                restore_maintenance();
                let code = if error.code == "rollback.corrupt" {
                    "rollback.corrupt"
                } else {
                    "rollback.restore"
                };
                return Err(RollbackError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    code,
                    format!("恢复数据库快照失败，已回退站点文件：{}", error.message),
                ));
            }
        };
    // 6) 还原恢复前的维护模式状态（文件/数据库快照里的旧状态不生效）。
    restore_maintenance();
    Ok(RestoreOutcome {
        files_restored: opened.files.len(),
        files_removed,
        schema_version: summary.schema_version,
        db_tables: summary.tables.len(),
        db_rows: summary.rows,
    })
}

async fn delete_point(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(point_id): AxumPath<String>,
) -> Response {
    if let Err(error) = require_admin(&session) {
        return error.into_response();
    }
    let result = (|| -> Result<PointManifest, RollbackError> {
        let _guard = BusyGuard::acquire()?;
        let manifest = read_manifest(&state.data_dir, &point_id)?;
        let dir = point_dir(&state.data_dir, &point_id);
        fs::remove_dir_all(&dir).map_err(|_| {
            RollbackError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "rollback.io",
                "删除回滚点目录失败",
            )
        })?;
        let mut index = load_index(&state.data_dir);
        index.points.retain(|entry| entry.point_id != point_id);
        save_index(&state.data_dir, &index)?;
        Ok(manifest)
    })();
    match result {
        Ok(manifest) => {
            audit_rollback(
                &state,
                &session,
                &request_ctx,
                "success",
                json!({
                    "op": "delete",
                    "pointId": manifest.point_id,
                    "trigger": manifest.trigger,
                }),
            )
            .await;
            Json(json!({
                "ok": true,
                "deleted": manifest.point_id,
                "rollback": summary(&state.data_dir),
            }))
            .into_response()
        }
        Err(error) => {
            audit_rollback(
                &state,
                &session,
                &request_ctx,
                "failure",
                json!({ "op": "delete", "pointId": point_id, "code": error.code }),
            )
            .await;
            error.into_response()
        }
    }
}
