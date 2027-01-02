//! S0-4 整实例备份、离线校验与干净主机恢复；S1 切片 4 追加工作区对象文件闭包与单工作区恢复。
//!
//! 备份闭包（目录形式，便于独立校验）：
//! - `kernel.hpbak`：既有 HPEXP001 加密内核备份（保险柜信封/托管包/事实链/密文数据 blob）；
//! - `platform.enc`：Argon2id + AES-256-GCM 加密的平台数据（PG `hivepost_platform` 表行、
//!   发布者信任根与平台 HSM 密钥等恢复材料；formatVersion=2 时内含工作区对象闭包摘要）；
//! - `workspace-objects/`：formatVersion=2 的 `data_dir/workspaces/<id>/objects/**` 密文对象
//!   文件闭包（按 `storage_relpath` 镜像；只含被 `workspace_objects` 索引的对象，不含明文）；
//! - `manifest.json`：只含格式版本（schema v3 起为 2）、时间、组件字节数与 SHA-256、
//!   schema 版本与包含项；不含口令、令牌、正文、连接串或密钥。
//!
//! 恢复先完整校验清单/解密/对象闭包/内核闭包到暂存目录，再在单事务中重建平台 schema 并导入数据；
//! 任一失败不留下半恢复实例。单工作区恢复只导入指定工作区及其依赖的账号/设备、对象闭包与审计，
//! 不导入其他工作区、会话或实例管理员授权。S0 仅承载合成数据，不宣称 E2EE。

use super::apps::manifest::{app_schema_name, parse_app_manifest, parse_app_manifest_shape};
use super::config::DatabaseConfig;
use super::db::{connect_verified, DbScope};
use super::migrations::{
    checksum_hex, MIGRATION_LOCK_KEY, MIGRATION_METADATA_SQL, PLATFORM_MIGRATIONS,
    PLATFORM_SCHEMA_VERSION,
};
use super::PlatformError;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use hivepost_core::backup::{
    self as kernel_backup, BackupFileSummary, BackupRestore, BackupUnlockInputs,
};
use hivepost_core::kernel::{BackupFileExport, HostProfile, Kernel};
use hivepost_core::publisher::PublisherRegistry;
use hivepost_core::workspace_vault::{
    container_digest, parse_workspace_directory, parse_workspace_key_envelope,
    parse_workspace_recovery_package, verify_directory_chain, MAX_OBJECT_FILE_BYTES,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_postgres::Client;
use unicode_normalization::UnicodeNormalization;

pub const SERVER_BACKUP_FORMAT: &str = "hivepost-server-backup";
/// schema v9 起使用 v5：`platform.enc` 25 表不变（新增 `vault_mode='ordinary'` 约束）；
/// schema v8 旧备份为 v4（25 表），schema v7 旧备份为 v3（23 表）。
pub const SERVER_BACKUP_VERSION: u32 = 5;
const SERVER_BACKUP_VERSION_V4: u32 = 4;
const SERVER_BACKUP_VERSION_V3: u32 = 3;
const SERVER_BACKUP_VERSION_V2: u32 = 2;
const SERVER_BACKUP_VERSION_LEGACY: u32 = 1;
const MANIFEST_FILE: &str = "manifest.json";
const KERNEL_BACKUP_FILE: &str = "kernel.hpbak";
const PLATFORM_BACKUP_FILE: &str = "platform.enc";
const APP_DATA_BACKUP_FILE: &str = "app-data.enc";
const WORKSPACE_OBJECTS_DIR: &str = "workspace-objects";
const MEDIA_DIR: &str = "media";
const MAX_MEDIA_OBJECT_BYTES: u64 = 16 * 1024 * 1024;
const WORKSPACE_OBJECTS_CLOSURE_FORMAT: &str = "hivepost-server-workspace-objects";
const WORKSPACE_OBJECTS_CLOSURE_VERSION: u32 = 1;
const BACKUP_CLOSURE_CODE: &str = "backup.closure";
const PLATFORM_FILE_FORMAT: &str = "hivepost-server-platform-file";
const PLATFORM_PAYLOAD_FORMAT: &str = "hivepost-server-platform-payload";
const PLATFORM_FORMAT_VERSION: u32 = 1;
const APP_DATA_FILE_FORMAT: &str = "hivepost-server-app-data-file";
const APP_DATA_PAYLOAD_FORMAT: &str = "hivepost-server-app-data-payload";
const APP_DATA_FORMAT_VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: u64 = 128 * 1024;
const MAX_PLATFORM_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_APP_DATA_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_REGISTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_TABLE_ROWS: usize = 200_000;
const KDF_MEMORY_MIN: u32 = 8 * 1024;
const KDF_MEMORY_MAX: u32 = 256 * 1024;
const KDF_ITERATIONS_MAX: u32 = 10;
const KDF_PARALLELISM_MAX: u32 = 8;

/// schema v2 平台表清单（旧备份兼容读取；不含 S1 工作区 E2EE 表）。
const BACKUP_TABLES_V2: &[&str] = &[
    "roles",
    "accounts",
    "workspaces",
    "workspace_memberships",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

/// schema v3 平台表清单（冻结：旧 v3 备份仍可整实例恢复并自动续迁到 v4）。
const BACKUP_TABLES_V3: &[&str] = &[
    "roles",
    "accounts",
    "account_roots",
    "account_devices",
    "workspaces",
    "workspace_memberships",
    "workspace_invitations",
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_objects",
    "workspace_object_refs",
    "workspace_quotas",
    "workspace_plugins",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

/// 当前平台表清单（schema v4 起 20 表，v5 未增表；导出键集合与恢复校验的精确白名单）。
const BACKUP_TABLES: &[&str] = &[
    "roles",
    "accounts",
    "account_roots",
    "account_devices",
    "workspaces",
    "workspace_memberships",
    "workspace_invitations",
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_objects",
    "workspace_object_refs",
    "workspace_quotas",
    "workspace_plugins",
    "workspace_recovery_claims",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

/// schema v7 平台表清单（ADR 0109 §6.3：23 表，新增 server_apps/server_app_migrations/workspace_apps；
/// `server_app_operations` 为可丢弃生命周期观测，不进备份/恢复）。
const BACKUP_TABLES_V7: &[&str] = &[
    "roles",
    "accounts",
    "account_roots",
    "account_devices",
    "workspaces",
    "workspace_memberships",
    "workspace_invitations",
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_objects",
    "workspace_object_refs",
    "workspace_quotas",
    "workspace_plugins",
    "workspace_recovery_claims",
    "server_apps",
    "server_app_migrations",
    "workspace_apps",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

/// schema v8 平台表清单（ADR 0110 §5.2 D7：25 表 = v7 23 表 + `instance_settings` + `account_totp`；
/// 排除 `server_app_operations`（既有）、`login_throttle`、`login_challenges`（临时运维表））。
const BACKUP_TABLES_V8: &[&str] = &[
    "roles",
    "accounts",
    "account_roots",
    "account_devices",
    "account_totp",
    "workspaces",
    "workspace_memberships",
    "workspace_invitations",
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_objects",
    "workspace_object_refs",
    "workspace_quotas",
    "workspace_plugins",
    "workspace_recovery_claims",
    "server_apps",
    "server_app_migrations",
    "workspace_apps",
    "instance_settings",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

/// schema v12 平台表清单（29 表 = v8 25 表 + 类型化内容 4 表：content_types /
/// content_entries / content_terms / content_entry_terms；v9–v11 均未增表）。
const BACKUP_TABLES_V12: &[&str] = &[
    "roles",
    "accounts",
    "account_roots",
    "account_devices",
    "account_totp",
    "workspaces",
    "workspace_memberships",
    "workspace_invitations",
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_objects",
    "workspace_object_refs",
    "workspace_quotas",
    "workspace_plugins",
    "workspace_recovery_claims",
    "server_apps",
    "server_app_migrations",
    "workspace_apps",
    "instance_settings",
    "content_types",
    "content_entries",
    "content_terms",
    "content_entry_terms",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

/// schema v13 平台表清单（30 表 = v12 29 表 + `media_assets`；内容寻址媒体文件另存
/// `data/media/objects/`，通过备份清单 `media` 组件闭包校验）。
const BACKUP_TABLES_V13: &[&str] = &[
    "roles",
    "accounts",
    "account_roots",
    "account_devices",
    "account_totp",
    "workspaces",
    "workspace_memberships",
    "workspace_invitations",
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_objects",
    "workspace_object_refs",
    "workspace_quotas",
    "workspace_plugins",
    "workspace_recovery_claims",
    "server_apps",
    "server_app_migrations",
    "workspace_apps",
    "instance_settings",
    "media_assets",
    "content_types",
    "content_entries",
    "content_terms",
    "content_entry_terms",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

/// schema v15 平台表清单（31 表 = v13 30 表 + `agent_conversations`；v14 只加账号公开资料列，
/// v15 新增成员 Agent 对话归属表；对话正文仍在本机 `data/ops/agent.json`）。
/// schema v16 只新增临时认证表 `auth_handoff_codes`，schema v17 只新增临时工作流表
/// `tenant_domain_requests`（均与 `login_challenges` 同类，不进备份清单）；平台备份表清单仍为 31 表
/// （`BACKUP_TABLES_V16` / `BACKUP_TABLES_V17` 与 v15 相同）。
const BACKUP_TABLES_V15: &[&str] = &[
    "roles",
    "accounts",
    "agent_conversations",
    "account_roots",
    "account_devices",
    "account_totp",
    "workspaces",
    "workspace_memberships",
    "workspace_invitations",
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_objects",
    "workspace_object_refs",
    "workspace_quotas",
    "workspace_plugins",
    "workspace_recovery_claims",
    "server_apps",
    "server_app_migrations",
    "workspace_apps",
    "instance_settings",
    "media_assets",
    "content_types",
    "content_entries",
    "content_terms",
    "content_entry_terms",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

const BACKUP_TABLES_V16: &[&str] = BACKUP_TABLES_V15;
const BACKUP_TABLES_V17: &[&str] = BACKUP_TABLES_V16;

fn backup_tables_for_schema(schema_version: i32) -> &'static [&'static str] {
    if schema_version <= 2 {
        BACKUP_TABLES_V2
    } else if schema_version == 3 {
        BACKUP_TABLES_V3
    } else if schema_version <= 6 {
        BACKUP_TABLES
    } else if schema_version == 7 {
        BACKUP_TABLES_V7
    } else if schema_version <= 11 {
        BACKUP_TABLES_V8
    } else if schema_version == 12 {
        BACKUP_TABLES_V12
    } else if schema_version <= 14 {
        BACKUP_TABLES_V13
    } else if schema_version == 15 {
        BACKUP_TABLES_V15
    } else if schema_version == 16 {
        BACKUP_TABLES_V16
    } else {
        BACKUP_TABLES_V17
    }
}

/// 恢复插入顺序（满足外键依赖；`roles` 先清空迁移种子后再写回备份值）。
const INSERT_ORDER: &[&str] = &[
    "roles",
    "accounts",
    "agent_conversations",
    "account_roots",
    "account_devices",
    "account_totp",
    "server_apps",
    "server_app_migrations",
    "media_assets",
    "content_types",
    "content_terms",
    "content_entries",
    "content_entry_terms",
    "workspaces",
    "instance_settings",
    "workspace_apps",
    "workspace_memberships",
    "workspace_invitations",
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_objects",
    "workspace_object_refs",
    "workspace_quotas",
    "workspace_plugins",
    "workspace_recovery_claims",
    "instance_role_grants",
    "sessions",
    "audit_events",
    "schema_migrations",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupIncludes {
    pub publisher_registry: bool,
    pub host_platform_key: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub app_data: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub app_packages: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub media_files: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KernelComponent {
    pub file: String,
    pub bytes: u64,
    pub sha256: String,
    pub format: String,
    pub format_version: u32,
    pub closure: Option<String>,
    pub vault_seq: u64,
    pub fact_count: u64,
    pub entry_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlatformComponent {
    pub file: String,
    pub bytes: u64,
    pub sha256: String,
    pub schema_version: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppDataComponent {
    pub file: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MediaComponent {
    pub file: String,
    pub files: u64,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerBackupManifest {
    pub format: String,
    pub format_version: u32,
    pub created_at_ms: u64,
    pub kernel: KernelComponent,
    pub platform: PlatformComponent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_data: Option<AppDataComponent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaComponent>,
    pub includes: BackupIncludes,
}

/// 单个工作区的密文对象闭包摘要（存于加密平台载荷，按 `storage_relpath` 排序计算）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceObjectClosureEntry {
    pub files: u64,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkspaceObjectClosure {
    format: String,
    format_version: u32,
    workspaces: BTreeMap<String, WorkspaceObjectClosureEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedWorkspaceObjectsReport {
    pub files: u64,
    pub bytes: u64,
    pub workspaces: BTreeMap<String, WorkspaceObjectClosureEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedKernelReport {
    pub bytes: u64,
    pub sha256: String,
    pub format: String,
    pub format_version: u32,
    pub closure: Option<String>,
    pub vault_seq: u64,
    pub fact_count: usize,
    pub entry_count: usize,
    pub restored_files: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedPlatformReport {
    pub bytes: u64,
    pub sha256: String,
    pub schema_version: i32,
    pub tables: BTreeMap<String, usize>,
    pub includes: BackupIncludes,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedAppDataReport {
    pub apps: usize,
    pub package_files: u64,
    pub rows: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedMediaReport {
    pub files: u64,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupVerificationReport {
    pub format: String,
    pub format_version: u32,
    pub created_at_ms: u64,
    pub kernel: VerifiedKernelReport,
    pub platform: VerifiedPlatformReport,
    pub workspace_objects: Option<VerifiedWorkspaceObjectsReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_data: Option<VerifiedAppDataReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media: Option<VerifiedMediaReport>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupCreateReport {
    pub manifest: ServerBackupManifest,
    pub output_dir: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub format: String,
    pub format_version: u32,
    pub created_at_ms: u64,
    pub kernel: VerifiedKernelReport,
    pub platform: VerifiedPlatformReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_objects: Option<VerifiedWorkspaceObjectsReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_data: Option<VerifiedAppDataReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media: Option<VerifiedMediaReport>,
    pub data_dir: String,
    pub publisher_registry_restored: bool,
    pub host_platform_key_restored: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreWorkspaceReport {
    pub format: String,
    pub format_version: u32,
    pub created_at_ms: u64,
    pub workspace_id: String,
    pub schema_version: i32,
    pub tables: BTreeMap<String, usize>,
    pub accounts_restored: usize,
    pub devices_restored: usize,
    pub apps_restored: usize,
    pub workspace_objects: WorkspaceObjectClosureEntry,
    pub data_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KdfParams {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EncryptedPlatformFile {
    format: String,
    format_version: u32,
    kdf: String,
    kdf_params: KdfParams,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlatformExtras {
    #[serde(default)]
    publisher_registry: Option<String>,
    #[serde(default)]
    host_platform_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlatformPayload {
    format: String,
    format_version: u32,
    schema_version: i32,
    tables: BTreeMap<String, Vec<Value>>,
    extras: PlatformExtras,
    /// schema v3 备份（manifest formatVersion=2）的工作区对象文件闭包摘要；旧 v1 备份缺省为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_objects: Option<WorkspaceObjectClosure>,
}

/// S2-E 应用数据组件载荷（ADR 0109 §8.1）：覆盖所有已安装/保留应用的集合行与
/// 已验证包快照文件；S2-A 空 `apps:[]` 仍兼容读取。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AppDataApp {
    app_id: String,
    artifact_sha256: String,
    schema_version: i32,
    package_files: BTreeMap<String, String>,
    collections: BTreeMap<String, Vec<Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AppDataPayload {
    format: String,
    format_version: u32,
    schema_version: i32,
    apps: Vec<AppDataApp>,
}

pub struct CreateBackupOptions<'a> {
    pub data_dir: &'a Path,
    pub plugins_dir: &'a Path,
    pub publisher_registry: Option<&'a Path>,
    pub database_url: &'a str,
    pub password: &'a str,
    pub out_dir: &'a Path,
    /// 显式平台 HSM 密钥（hex32）；未提供时尝试读取 `<data_dir>/host/platform-hsm.key`。
    pub host_platform_key: Option<&'a str>,
}

pub struct RestoreBackupOptions<'a> {
    pub backup_dir: &'a Path,
    pub data_dir: &'a Path,
    pub plugins_dir: &'a Path,
    pub database_url: &'a str,
    pub password: &'a str,
    /// 指定时把备份中的发布者信任根写到该路径；备份不含信任根时报错。
    pub publisher_registry_out: Option<&'a Path>,
    /// 备份未包含平台 HSM 密钥时使用的外部密钥（hex32），仅写入恢复后数据目录。
    pub host_platform_key: Option<&'a str>,
}

pub struct RestoreWorkspaceOptions<'a> {
    pub backup_dir: &'a Path,
    pub workspace_id: &'a str,
    pub data_dir: &'a Path,
    pub database_url: &'a str,
    pub password: &'a str,
}

struct DecryptedBackup {
    manifest: ServerBackupManifest,
    payload: PlatformPayload,
    kernel_bytes: Vec<u8>,
    app_data: Option<AppDataPayload>,
}

fn err(code: &'static str, message: impl Into<String>) -> PlatformError {
    PlatformError::new(code, message)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn is_lower_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn pg_error(config: &DatabaseConfig, context: &str, error: tokio_postgres::Error) -> PlatformError {
    err(
        "server-backup.database",
        format!("{context}：{}", config.sanitize(&error.to_string())),
    )
}

fn map_kernel_error(context: &str, error: hivepost_core::KernelError) -> PlatformError {
    err("server-backup.kernel", format!("{context}：{error}"))
}

fn backup_host_profile(platform_hsm_key_hex: &str) -> HostProfile {
    HostProfile::new(
        "服务器参考宿主",
        env!("CARGO_PKG_VERSION"),
        &[
            "wasm-engine",
            "crypto-sha256",
            "js-runtime",
            "cloud-recovery",
            "always-online",
            "pick-write",
            "network",
            "public-entry",
        ],
    )
    .with_platform_hsm_key(platform_hsm_key_hex)
    .with_default_plugins(&["fact-log", "user-admin"])
}

fn normalize_hex_key(raw: &str) -> Result<String, PlatformError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !is_lower_hex(&trimmed) {
        return Err(err(
            "server-backup.config",
            "平台 HSM 密钥必须是 32 字节（64 位小写 hex）",
        ));
    }
    Ok(trimmed)
}

fn read_host_key(data_dir: &Path, explicit: Option<&str>) -> Result<Option<String>, PlatformError> {
    if let Some(raw) = explicit {
        return normalize_hex_key(raw).map(Some);
    }
    let path = data_dir.join("host").join("platform-hsm.key");
    match fs::read_to_string(&path) {
        Ok(raw) => normalize_hex_key(&raw).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(err(
            "server-backup.config",
            format!("读取平台 HSM 密钥失败：{error}"),
        )),
    }
}

fn read_limited_file(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, PlatformError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| err("server-backup.invalid", format!("缺少{label}或无法读取")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(err(
            "server-backup.invalid",
            format!("{label}必须是普通文件（不接受符号链接）"),
        ));
    }
    if meta.len() > max_bytes {
        return Err(err("server-backup.invalid", format!("{label}超过大小上限")));
    }
    let bytes =
        fs::read(path).map_err(|_| err("server-backup.invalid", format!("读取{label}失败")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(err("server-backup.invalid", format!("{label}超过大小上限")));
    }
    Ok(bytes)
}

fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| err("server-backup.io", format!("创建目录失败：{e}")))?;
    }
    #[cfg(unix)]
    let options = {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true).mode(0o600);
        options
    };
    #[cfg(not(unix))]
    let options = {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        options
    };
    let mut file = options
        .open(path)
        .map_err(|e| err("server-backup.io", format!("写入文件失败：{e}")))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| err("server-backup.io", format!("写入文件失败：{e}")))
}

fn create_private_dir(path: &Path) -> Result<(), PlatformError> {
    fs::create_dir_all(path).map_err(|e| err("server-backup.io", format!("创建目录失败：{e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn unique_sibling(parent: &Path, label: &str, tag: &str) -> PathBuf {
    parent.join(format!(
        ".{label}.{tag}-{}",
        hex::encode(random_bytes::<8>())
    ))
}

fn normalize_password(password: &str) -> String {
    password.nfc().collect()
}

fn derive_backup_key(
    password: &str,
    salt: &[u8],
    params: &KdfParams,
) -> Result<[u8; 32], PlatformError> {
    if params.memory_kib < KDF_MEMORY_MIN
        || params.memory_kib > KDF_MEMORY_MAX
        || params.iterations == 0
        || params.iterations > KDF_ITERATIONS_MAX
        || params.parallelism == 0
        || params.parallelism > KDF_PARALLELISM_MAX
    {
        return Err(err("server-backup.kdf", "备份密钥派生参数超出安全范围"));
    }
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|_| err("server-backup.kdf", "备份密钥派生参数非法"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let normalized = normalize_password(password);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(normalized.as_bytes(), salt, &mut key)
        .map_err(|_| err("server-backup.kdf", "备份密钥派生失败"))?;
    Ok(key)
}

fn encrypt_platform_payload(
    payload: &PlatformPayload,
    password: &str,
) -> Result<Vec<u8>, PlatformError> {
    let params = KdfParams {
        memory_kib: hivepost_core::vault::DEFAULT_ARGON2_M,
        iterations: hivepost_core::vault::DEFAULT_ARGON2_T,
        parallelism: hivepost_core::vault::DEFAULT_ARGON2_P,
    };
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<12>();
    let key = derive_backup_key(password, &salt, &params)?;
    let plaintext = serde_json::to_vec(payload)
        .map_err(|_| err("server-backup.invalid", "平台备份序列化失败"))?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| err("server-backup.kdf", "备份加密初始化失败"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
        .map_err(|_| err("server-backup.encrypt", "平台备份加密失败"))?;
    let wrapper = EncryptedPlatformFile {
        format: PLATFORM_FILE_FORMAT.to_string(),
        format_version: PLATFORM_FORMAT_VERSION,
        kdf: "argon2id".to_string(),
        kdf_params: params,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    };
    serde_json::to_vec(&wrapper).map_err(|_| err("server-backup.invalid", "平台加密文件序列化失败"))
}

fn decrypt_platform_payload(
    bytes: &[u8],
    password: &str,
) -> Result<PlatformPayload, PlatformError> {
    let wrapper: EncryptedPlatformFile = serde_json::from_slice(bytes).map_err(|_| {
        err(
            "server-backup.corrupt",
            "平台加密文件不是合法 JSON 或字段非法",
        )
    })?;
    if wrapper.format != PLATFORM_FILE_FORMAT || wrapper.format_version != PLATFORM_FORMAT_VERSION {
        return Err(err(
            "server-backup.unsupported",
            "平台加密文件格式或版本不受支持",
        ));
    }
    if wrapper.kdf != "argon2id" {
        return Err(err("server-backup.kdf", "平台备份密钥派生算法不受支持"));
    }
    if wrapper.salt.len() != 32 || !is_lower_hex(&wrapper.salt) {
        return Err(err("server-backup.corrupt", "平台备份盐值形状非法"));
    }
    if wrapper.nonce.len() != 24 || !is_lower_hex(&wrapper.nonce) {
        return Err(err("server-backup.corrupt", "平台备份 nonce 形状非法"));
    }
    if wrapper.ciphertext.len() < 32
        || !wrapper.ciphertext.len().is_multiple_of(2)
        || !is_lower_hex(&wrapper.ciphertext)
    {
        return Err(err("server-backup.corrupt", "平台备份密文形状非法"));
    }
    let salt =
        hex::decode(&wrapper.salt).map_err(|_| err("server-backup.corrupt", "平台备份盐值非法"))?;
    let nonce = hex::decode(&wrapper.nonce)
        .map_err(|_| err("server-backup.corrupt", "平台备份 nonce 非法"))?;
    let ciphertext = hex::decode(&wrapper.ciphertext)
        .map_err(|_| err("server-backup.corrupt", "平台备份密文非法"))?;
    let key = derive_backup_key(password, &salt, &wrapper.kdf_params)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| err("server-backup.kdf", "备份解密初始化失败"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
        .map_err(|_| {
            err(
                "server-backup.password",
                "备份口令不正确，或平台备份数据已损坏/被篡改",
            )
        })?;
    serde_json::from_slice(&plaintext).map_err(|_| {
        err(
            "server-backup.corrupt",
            "平台备份明文结构非法或包含未知字段",
        )
    })
}

fn encrypt_app_data_payload(
    payload: &AppDataPayload,
    password: &str,
) -> Result<Vec<u8>, PlatformError> {
    let params = KdfParams {
        memory_kib: hivepost_core::vault::DEFAULT_ARGON2_M,
        iterations: hivepost_core::vault::DEFAULT_ARGON2_T,
        parallelism: hivepost_core::vault::DEFAULT_ARGON2_P,
    };
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<12>();
    let key = derive_backup_key(password, &salt, &params)?;
    let plaintext = serde_json::to_vec(payload)
        .map_err(|_| err("server-backup.invalid", "应用数据备份序列化失败"))?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| err("server-backup.kdf", "备份加密初始化失败"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
        .map_err(|_| err("server-backup.encrypt", "应用数据备份加密失败"))?;
    let wrapper = EncryptedPlatformFile {
        format: APP_DATA_FILE_FORMAT.to_string(),
        format_version: APP_DATA_FORMAT_VERSION,
        kdf: "argon2id".to_string(),
        kdf_params: params,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    };
    serde_json::to_vec(&wrapper)
        .map_err(|_| err("server-backup.invalid", "应用数据加密文件序列化失败"))
}

fn decrypt_app_data_payload(bytes: &[u8], password: &str) -> Result<AppDataPayload, PlatformError> {
    let wrapper: EncryptedPlatformFile = serde_json::from_slice(bytes).map_err(|_| {
        err(
            "server-backup.corrupt",
            "应用数据加密文件不是合法 JSON 或字段非法",
        )
    })?;
    if wrapper.format != APP_DATA_FILE_FORMAT || wrapper.format_version != APP_DATA_FORMAT_VERSION {
        return Err(err(
            "server-backup.unsupported",
            "应用数据加密文件格式或版本不受支持",
        ));
    }
    if wrapper.kdf != "argon2id" {
        return Err(err("server-backup.kdf", "应用数据备份密钥派生算法不受支持"));
    }
    if wrapper.salt.len() != 32 || !is_lower_hex(&wrapper.salt) {
        return Err(err("server-backup.corrupt", "应用数据备份盐值形状非法"));
    }
    if wrapper.nonce.len() != 24 || !is_lower_hex(&wrapper.nonce) {
        return Err(err("server-backup.corrupt", "应用数据备份 nonce 形状非法"));
    }
    let salt = hex::decode(&wrapper.salt)
        .map_err(|_| err("server-backup.corrupt", "应用数据备份盐值非法"))?;
    let nonce = hex::decode(&wrapper.nonce)
        .map_err(|_| err("server-backup.corrupt", "应用数据备份 nonce 非法"))?;
    let ciphertext = hex::decode(&wrapper.ciphertext)
        .map_err(|_| err("server-backup.corrupt", "应用数据备份密文非法"))?;
    let key = derive_backup_key(password, &salt, &wrapper.kdf_params)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| err("server-backup.kdf", "备份解密初始化失败"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
        .map_err(|_| {
            err(
                "server-backup.password",
                "备份口令不正确，或应用数据备份已损坏/被篡改",
            )
        })?;
    serde_json::from_slice(&plaintext).map_err(|_| {
        err(
            "server-backup.corrupt",
            "应用数据备份明文结构非法或包含未知字段",
        )
    })
}

fn validate_platform_payload(payload: &PlatformPayload) -> Result<(), PlatformError> {
    if payload.format != PLATFORM_PAYLOAD_FORMAT
        || payload.format_version != PLATFORM_FORMAT_VERSION
    {
        return Err(err(
            "server-backup.unsupported",
            "平台备份载荷格式或版本不受支持",
        ));
    }
    let schema_version = payload.schema_version;
    if schema_version <= 0 {
        return Err(err("server-backup.corrupt", "平台备份 schema 版本非法"));
    }
    if schema_version > PLATFORM_SCHEMA_VERSION {
        return Err(err(
            "platform.schema-ahead",
            format!(
                "备份平台 schema v{schema_version} 高于当前程序支持的 v{PLATFORM_SCHEMA_VERSION}；请使用匹配或更新版本恢复"
            ),
        ));
    }
    let expected_table_list: &[&str] = backup_tables_for_schema(schema_version);
    let expected_tables: BTreeSet<String> = expected_table_list
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    let actual_tables: BTreeSet<String> = payload.tables.keys().cloned().collect();
    if actual_tables != expected_tables {
        return Err(err(
            "server-backup.corrupt",
            "平台备份表集合与当前格式不一致",
        ));
    }
    let mut total_rows = 0usize;
    for (table, rows) in &payload.tables {
        total_rows = total_rows.saturating_add(rows.len());
        if total_rows > MAX_TABLE_ROWS {
            return Err(err("server-backup.too-large", "平台备份表行数超过上限"));
        }
        if rows.iter().any(|row| !row.is_object()) {
            return Err(err(
                "server-backup.corrupt",
                format!("平台备份表 {table} 存在非对象行"),
            ));
        }
    }
    let migration_rows = payload
        .tables
        .get("schema_migrations")
        .ok_or_else(|| err("server-backup.corrupt", "平台备份缺少 schema_migrations"))?;
    let mut seen = BTreeSet::new();
    for row in migration_rows {
        let version = row
            .get("version")
            .and_then(Value::as_i64)
            .ok_or_else(|| err("server-backup.corrupt", "迁移记录缺少 version"))?;
        if version < 1 || version > i64::from(schema_version) {
            return Err(err(
                "server-backup.migration-history",
                "平台备份迁移记录版本与 schema 版本不一致",
            ));
        }
        let version = version as i32;
        let Some(migration) = PLATFORM_MIGRATIONS
            .iter()
            .find(|migration| migration.version == version)
        else {
            return Err(err(
                "server-backup.migration-history",
                "平台备份包含当前程序不认识的迁移版本",
            ));
        };
        let name = row.get("name").and_then(Value::as_str).unwrap_or("");
        let checksum = row.get("checksum").and_then(Value::as_str).unwrap_or("");
        if name != migration.name || checksum != checksum_hex(migration.sql) {
            return Err(err(
                "server-backup.migration-history",
                "平台备份迁移名称或校验和与当前程序不一致",
            ));
        }
        if !seen.insert(version) {
            return Err(err(
                "server-backup.migration-history",
                "平台备份迁移记录存在重复版本",
            ));
        }
    }
    if seen.len() != schema_version as usize
        || !(1..=schema_version).all(|version| seen.contains(&version))
    {
        return Err(err(
            "server-backup.migration-history",
            "平台备份迁移记录不连续",
        ));
    }
    if let Some(key) = payload.extras.host_platform_key.as_deref() {
        normalize_hex_key(key)
            .map_err(|_| err("server-backup.corrupt", "平台备份中的平台 HSM 密钥形状非法"))?;
    }
    if let Some(registry) = payload.extras.publisher_registry.as_deref() {
        if registry.len() > MAX_REGISTRY_BYTES {
            return Err(err("server-backup.too-large", "平台备份中的信任根过大"));
        }
        let value: Value = serde_json::from_str(registry).map_err(|_| {
            err(
                "server-backup.corrupt",
                "平台备份中的发布者信任根不是合法 JSON",
            )
        })?;
        if !value.is_object() {
            return Err(err(
                "server-backup.corrupt",
                "平台备份中的发布者信任根必须是 JSON 对象",
            ));
        }
    }
    if let Some(closure) = payload.workspace_objects.as_ref() {
        if schema_version < 3 {
            return Err(err(
                "server-backup.corrupt",
                "旧 schema 备份不得声明工作区对象闭包",
            ));
        }
        if closure.format != WORKSPACE_OBJECTS_CLOSURE_FORMAT
            || closure.format_version != WORKSPACE_OBJECTS_CLOSURE_VERSION
        {
            return Err(err(
                "server-backup.unsupported",
                "平台备份中的工作区对象闭包格式或版本不受支持",
            ));
        }
        for (workspace_id, entry) in &closure.workspaces {
            if !is_safe_workspace_id(workspace_id) {
                return Err(err(
                    "server-backup.corrupt",
                    "平台备份中的工作区对象闭包包含非法工作区 id",
                ));
            }
            if entry.sha256.len() != 64 || !is_lower_hex(&entry.sha256) {
                return Err(err(
                    "server-backup.corrupt",
                    "平台备份中的工作区对象闭包摘要形状非法",
                ));
            }
        }
        let workspace_rows = payload
            .tables
            .get("workspaces")
            .ok_or_else(|| err("server-backup.corrupt", "平台备份缺少 workspaces"))?;
        let mut workspace_ids = BTreeSet::new();
        for row in workspace_rows {
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| err("server-backup.corrupt", "工作区行缺少 id"))?;
            workspace_ids.insert(id.to_string());
        }
        let closure_ids: BTreeSet<String> = closure.workspaces.keys().cloned().collect();
        if workspace_ids != closure_ids {
            return Err(err(
                "backup.closure",
                "工作区对象闭包与平台工作区集合不一致",
            ));
        }
    }
    Ok(())
}

fn embedded_publisher_registry(
    platform: &PlatformPayload,
) -> Result<Option<PublisherRegistry>, PlatformError> {
    let Some(raw) = platform.extras.publisher_registry.as_deref() else {
        return Ok(None);
    };
    if raw.len() > MAX_REGISTRY_BYTES {
        return Err(err("app.signature-invalid", "备份内发布者信任根过大"));
    }
    let registry: PublisherRegistry = serde_json::from_str(raw)
        .map_err(|_| err("app.signature-invalid", "备份内发布者信任根不是合法 JSON"))?;
    registry
        .validate()
        .map_err(|_| err("app.signature-invalid", "备份内发布者信任根校验失败"))?;
    Ok(Some(registry))
}

fn validate_app_data_payload(
    payload: &AppDataPayload,
    platform: &PlatformPayload,
) -> Result<(), PlatformError> {
    if payload.format != APP_DATA_PAYLOAD_FORMAT
        || payload.format_version != APP_DATA_FORMAT_VERSION
    {
        return Err(err(
            "server-backup.unsupported",
            "应用数据备份载荷格式或版本不受支持",
        ));
    }
    if payload.schema_version <= 0 || payload.schema_version > PLATFORM_SCHEMA_VERSION {
        return Err(err("server-backup.corrupt", "应用数据备份 schema 版本非法"));
    }
    if payload.schema_version != platform.schema_version {
        return Err(err(
            "server-backup.corrupt",
            "应用数据备份 schema 版本与平台载荷不一致",
        ));
    }
    if payload.schema_version < 7 {
        return Err(err(
            "server-backup.unsupported",
            "旧 schema 备份不得携带应用数据组件",
        ));
    }
    let server_rows = payload_table(platform, "server_apps")?;
    let migration_rows = payload_table(platform, "server_app_migrations")?;
    let workspace_rows = payload_table(platform, "workspaces")?;
    let workspace_app_rows = payload_table(platform, "workspace_apps")?;
    let mut workspace_ids = BTreeSet::new();
    for row in workspace_rows {
        let id = row
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| err("server-backup.corrupt", "工作区行缺少 id"))?;
        workspace_ids.insert(id.to_string());
    }
    let mut server_map: BTreeMap<String, &Value> = BTreeMap::new();
    for row in server_rows {
        let app_id = row
            .get("app_id")
            .and_then(Value::as_str)
            .ok_or_else(|| err("server-backup.corrupt", "应用安装行缺少 app_id"))?;
        if app_schema_name(app_id).is_err() {
            return Err(err("server-backup.corrupt", "应用安装行 app_id 非法"));
        }
        if server_map.insert(app_id.to_string(), row).is_some() {
            return Err(err("server-backup.corrupt", "应用安装行 app_id 重复"));
        }
    }
    let mut workspace_app_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for row in workspace_app_rows {
        let workspace_id = row
            .get("workspace_id")
            .and_then(Value::as_str)
            .ok_or_else(|| err("server-backup.corrupt", "工作区应用行缺少 workspace_id"))?;
        let app_id = row
            .get("app_id")
            .and_then(Value::as_str)
            .ok_or_else(|| err("server-backup.corrupt", "工作区应用行缺少 app_id"))?;
        if !workspace_ids.contains(workspace_id) {
            return Err(err(
                "server-backup.corrupt",
                "工作区应用行指向不存在的工作区",
            ));
        }
        if !server_map.contains_key(app_id) {
            return Err(err("server-backup.corrupt", "工作区应用行指向未安装的应用"));
        }
        workspace_app_pairs.insert((workspace_id.to_string(), app_id.to_string()));
    }
    let trust_registry = if payload.apps.is_empty() {
        None
    } else {
        Some(embedded_publisher_registry(platform)?.ok_or_else(|| {
            err(
                "app.signature-invalid",
                "包含应用数据的备份缺少发布者信任根",
            )
        })?)
    };
    let mut entry_ids: BTreeSet<String> = BTreeSet::new();
    for app in &payload.apps {
        if app_schema_name(&app.app_id).is_err() {
            return Err(err("server-backup.corrupt", "应用数据闭包 appId 非法"));
        }
        if !entry_ids.insert(app.app_id.clone()) {
            return Err(err("server-backup.corrupt", "应用数据闭包包含重复 appId"));
        }
        let Some(row) = server_map.get(&app.app_id) else {
            return Err(err("server-backup.corrupt", "应用数据闭包包含未安装应用"));
        };
        let artifact = row
            .get("artifact_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| err("server-backup.corrupt", "应用安装行缺少 artifact_sha256"))?;
        if artifact.len() != 64 || !is_lower_hex(artifact) || app.artifact_sha256 != artifact {
            return Err(err(
                "server-backup.corrupt",
                "应用数据 artifactSha256 与安装记录不一致",
            ));
        }
        let row_schema_version = row
            .get("schema_version")
            .and_then(Value::as_i64)
            .ok_or_else(|| err("server-backup.corrupt", "应用安装行缺少 schema_version"))?;
        if app.schema_version < 1 || app.schema_version as i64 != row_schema_version {
            return Err(err(
                "server-backup.corrupt",
                "应用数据 schemaVersion 与安装记录不一致",
            ));
        }
        let manifest_json = row
            .get("manifest_json")
            .and_then(Value::as_str)
            .ok_or_else(|| err("server-backup.corrupt", "应用安装行缺少 manifest_json"))?;
        let manifest_sha = row
            .get("manifest_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| err("server-backup.corrupt", "应用安装行缺少 manifest_sha256"))?;
        if manifest_json.len() > 65536
            || manifest_sha.len() != 64
            || sha256_hex(manifest_json.as_bytes()) != manifest_sha
        {
            return Err(err("server-backup.corrupt", "应用清单摘要与安装记录不一致"));
        }
        let signature_json = row
            .get("signature_json")
            .and_then(Value::as_str)
            .ok_or_else(|| err("server-backup.corrupt", "应用安装行缺少 signature_json"))?;
        let manifest = super::apps::manifest::parse_app_manifest_shape(manifest_json.as_bytes())
            .map_err(|_| err("server-backup.corrupt", "应用清单不可解析"))?;
        if manifest.id != app.app_id {
            return Err(err("server-backup.corrupt", "应用清单 id 与记录不一致"));
        }
        let mut decoded: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut decoded_total = 0usize;
        for (rel, encoded) in &app.package_files {
            if encoded.len() > 32 * 1024 * 1024 {
                return Err(err("server-backup.too-large", "应用快照文件编码超过上限"));
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| err("server-backup.corrupt", "应用快照文件 base64 非法"))?;
            decoded_total = decoded_total
                .checked_add(bytes.len())
                .ok_or_else(|| err("server-backup.too-large", "应用快照总大小溢出"))?;
            if decoded_total > super::apps::package::APP_PACKAGE_MAX_BYTES {
                return Err(err("server-backup.too-large", "应用快照总大小超过上限"));
            }
            decoded.insert(rel.clone(), bytes);
        }
        super::apps::package::verify_snapshot_files(
            &manifest,
            &app.artifact_sha256,
            manifest_sha,
            signature_json,
            &decoded,
        )
        .map_err(|_| err("server-backup.corrupt", "应用包快照文件或摘要校验失败"))?;
        let control_epoch = row
            .get("publisher_control_epoch")
            .and_then(Value::as_i64)
            .filter(|value| *value >= 0)
            .ok_or_else(|| err("server-backup.corrupt", "应用安装行控制权代次非法"))?;
        if let Some(registry) = trust_registry.as_ref() {
            super::apps::package::verify_app_snapshot_trust(
                &manifest,
                &app.artifact_sha256,
                manifest_sha,
                signature_json,
                control_epoch as u64,
                registry,
            )?;
        }
        let expected_collections: BTreeSet<String> = manifest
            .collections
            .iter()
            .map(|collection| collection.name.clone())
            .collect();
        let actual_collections: BTreeSet<String> = app.collections.keys().cloned().collect();
        if actual_collections != expected_collections {
            return Err(err("server-backup.corrupt", "应用数据集合与清单声明不一致"));
        }
        let mut app_migrations: Vec<&Value> = migration_rows
            .iter()
            .filter(|row| row.get("app_id").and_then(Value::as_str) == Some(app.app_id.as_str()))
            .collect();
        app_migrations.sort_by_key(|row| row.get("version").and_then(Value::as_i64).unwrap_or(0));
        if app_migrations.len() != app.schema_version as usize {
            return Err(err(
                "server-backup.corrupt",
                "应用迁移历史与 schema 版本不一致",
            ));
        }
        let schema_name = app_schema_name(&app.app_id)
            .map_err(|_| err("server-backup.corrupt", "应用 schema 名非法"))?;
        let collection_names: Vec<String> = manifest
            .collections
            .iter()
            .map(|collection| collection.name.clone())
            .collect();
        for (idx, migration) in app_migrations.iter().enumerate() {
            let expected_version = idx as i64 + 1;
            let version = migration
                .get("version")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let name = migration.get("name").and_then(Value::as_str).unwrap_or("");
            let checksum = migration
                .get("checksum")
                .and_then(Value::as_str)
                .unwrap_or("");
            let destructive = migration
                .get("destructive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let sql_text = migration
                .get("sql_text")
                .and_then(Value::as_str)
                .ok_or_else(|| err("server-backup.corrupt", "应用迁移记录缺少 sql_text"))?;
            if version != expected_version {
                return Err(err("server-backup.corrupt", "应用迁移历史版本不连续"));
            }
            let Some(meta) = manifest.migrations.get(idx) else {
                return Err(err("server-backup.corrupt", "应用迁移历史超出清单声明"));
            };
            if meta.version != version as u32
                || meta.name != name
                || meta.sha256 != checksum
                || meta.destructive != destructive
            {
                return Err(err("server-backup.corrupt", "应用迁移历史与清单不一致"));
            }
            if sha256_hex(sql_text.as_bytes()) != checksum {
                return Err(err("server-backup.corrupt", "应用迁移 SQL 校验和不一致"));
            }
            super::apps::migrator::validate_app_migration_sql(
                sql_text,
                &schema_name,
                &collection_names,
            )
            .map_err(|_| err("server-backup.corrupt", "应用迁移 SQL 未通过安全校验"))?;
        }
        let mut total_rows = 0usize;
        for rows in app.collections.values() {
            for row in rows {
                total_rows += 1;
                if total_rows > MAX_TABLE_ROWS {
                    return Err(err("server-backup.too-large", "应用数据行数超过上限"));
                }
                let Some(map) = row.as_object() else {
                    return Err(err("server-backup.corrupt", "应用数据行不是 JSON 对象"));
                };
                let Some(workspace_id) = map.get("workspace_id").and_then(Value::as_str) else {
                    return Err(err("server-backup.corrupt", "应用数据行缺少 workspace_id"));
                };
                if !workspace_ids.contains(workspace_id) {
                    return Err(err("server-backup.corrupt", "应用数据行指向不存在的工作区"));
                }
                if !workspace_app_pairs.contains(&(workspace_id.to_string(), app.app_id.clone())) {
                    return Err(err(
                        "server-backup.corrupt",
                        "应用数据行缺少对应的 workspace_apps 记录",
                    ));
                }
                if serde_json::to_vec(row)
                    .map(|bytes| bytes.len() > 64 * 1024)
                    .unwrap_or(true)
                {
                    return Err(err("server-backup.corrupt", "应用数据行超过单行大小上限"));
                }
            }
        }
    }
    if entry_ids.len() != server_map.len() {
        return Err(err(
            "server-backup.checksum",
            "应用数据闭包未覆盖全部已安装应用",
        ));
    }
    Ok(())
}

fn app_data_summary(payload: Option<&AppDataPayload>) -> Option<VerifiedAppDataReport> {
    payload.map(|payload| VerifiedAppDataReport {
        apps: payload.apps.len(),
        package_files: payload
            .apps
            .iter()
            .map(|app| app.package_files.len() as u64)
            .sum(),
        rows: payload
            .apps
            .iter()
            .flat_map(|app| app.collections.values())
            .map(|rows| rows.len() as u64)
            .sum(),
    })
}

/// 破坏性应用迁移的升级前备份凭据校验（ADR 0109 §7.4）：要求当前 schema 的 v4 整实例备份，
/// 组件文件存在且字节数/摘要与清单一致；不读取口令、不修改备份。
pub fn validate_pre_upgrade_backup(backup_dir: &Path) -> Result<(), PlatformError> {
    let manifest = read_manifest(backup_dir)?;
    if manifest.format_version != SERVER_BACKUP_VERSION
        || manifest.platform.schema_version != PLATFORM_SCHEMA_VERSION
    {
        return Err(err(
            "app.migration",
            "破坏性迁移需要当前 schema 的 formatVersion=5 整实例备份",
        ));
    }
    let platform_bytes = read_limited_file(
        &backup_dir.join(PLATFORM_BACKUP_FILE),
        MAX_PLATFORM_FILE_BYTES,
        "平台备份",
    )?;
    if platform_bytes.len() as u64 != manifest.platform.bytes
        || sha256_hex(&platform_bytes) != manifest.platform.sha256
    {
        return Err(err("app.migration", "升级前备份平台组件摘要不一致"));
    }
    let kernel_bytes = read_limited_file(
        &backup_dir.join(KERNEL_BACKUP_FILE),
        kernel_backup::max_backup_package_bytes() as u64,
        "内核备份",
    )?;
    if kernel_bytes.len() as u64 != manifest.kernel.bytes
        || sha256_hex(&kernel_bytes) != manifest.kernel.sha256
    {
        return Err(err("app.migration", "升级前备份内核组件摘要不一致"));
    }
    let Some(app_component) = manifest.app_data.as_ref() else {
        return Err(err("app.migration", "升级前备份缺少应用数据组件"));
    };
    let app_bytes = read_limited_file(
        &backup_dir.join(APP_DATA_BACKUP_FILE),
        MAX_APP_DATA_FILE_BYTES,
        "应用数据备份",
    )?;
    if app_bytes.len() as u64 != app_component.bytes
        || sha256_hex(&app_bytes) != app_component.sha256
    {
        return Err(err("app.migration", "升级前备份应用数据组件摘要不一致"));
    }
    Ok(())
}

fn is_safe_workspace_id(value: &str) -> bool {
    value.starts_with("ws_")
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn closure_expected_relpath(workspace_id: &str, cipher_sha256: &str) -> String {
    format!(
        "workspaces/{workspace_id}/objects/{}/{cipher_sha256}.blob",
        &cipher_sha256[..2]
    )
}

struct ExpectedWorkspaceObject {
    workspace_id: String,
    byte_size: u64,
    cipher_sha256: String,
}

fn row_string<'a>(row: &'a Value, field: &str, context: &str) -> Result<&'a str, PlatformError> {
    row.get(field).and_then(Value::as_str).ok_or_else(|| {
        err(
            "server-backup.corrupt",
            format!("{context}缺少或非法字段 {field}"),
        )
    })
}

fn collect_expected_workspace_objects(
    payload: &PlatformPayload,
    only_workspace: Option<&str>,
) -> Result<(BTreeMap<String, ExpectedWorkspaceObject>, BTreeSet<String>), PlatformError> {
    let mut workspace_ids = BTreeSet::new();
    if payload.schema_version >= 3 {
        let workspace_rows = payload
            .tables
            .get("workspaces")
            .ok_or_else(|| err("server-backup.corrupt", "平台备份缺少 workspaces"))?;
        for row in workspace_rows {
            let id = row_string(row, "id", "工作区行")?;
            if only_workspace.is_none_or(|only| only == id) {
                workspace_ids.insert(id.to_string());
            }
        }
    }
    let mut expected = BTreeMap::new();
    if payload.schema_version < 3 {
        return Ok((expected, workspace_ids));
    }
    let object_rows = payload
        .tables
        .get("workspace_objects")
        .ok_or_else(|| err("server-backup.corrupt", "平台备份缺少 workspace_objects"))?;
    for row in object_rows {
        let workspace_id = row_string(row, "workspace_id", "工作区对象行")?;
        if only_workspace.is_some_and(|only| only != workspace_id) {
            continue;
        }
        if !is_safe_workspace_id(workspace_id) {
            return Err(err(
                "server-backup.corrupt",
                "工作区对象行包含非法工作区 id",
            ));
        }
        if only_workspace.is_none() && !workspace_ids.contains(workspace_id) {
            return Err(err(
                "server-backup.corrupt",
                "工作区对象行指向不存在的工作区",
            ));
        }
        let cipher_sha256 = row_string(row, "cipher_sha256", "工作区对象行")?;
        if cipher_sha256.len() != 64 || !is_lower_hex(cipher_sha256) {
            return Err(err(
                "server-backup.corrupt",
                "工作区对象行 cipher_sha256 形状非法",
            ));
        }
        let byte_size = row
            .get("byte_size")
            .and_then(Value::as_i64)
            .filter(|size| *size > 0 && *size <= MAX_OBJECT_FILE_BYTES as i64)
            .ok_or_else(|| err("server-backup.corrupt", "工作区对象行 byte_size 非法"))?
            as u64;
        let storage_relpath = row_string(row, "storage_relpath", "工作区对象行")?;
        let expected_relpath = closure_expected_relpath(workspace_id, cipher_sha256);
        if storage_relpath != expected_relpath {
            return Err(err(
                "backup.closure",
                "工作区对象行 storage_relpath 与内容寻址路径不一致",
            ));
        }
        if expected
            .insert(
                storage_relpath.to_string(),
                ExpectedWorkspaceObject {
                    workspace_id: workspace_id.to_string(),
                    byte_size,
                    cipher_sha256: cipher_sha256.to_string(),
                },
            )
            .is_some()
        {
            return Err(err("backup.closure", "工作区对象闭包存在重复对象路径"));
        }
    }
    Ok((expected, workspace_ids))
}

fn workspace_closure_digest(entries: &BTreeMap<String, (u64, String)>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"hivepost-server-workspace-objects-v1\n");
    for (relpath, (bytes, sha256)) in entries {
        hasher.update(relpath.as_bytes());
        hasher.update(b"\n");
        hasher.update(bytes.to_string().as_bytes());
        hasher.update(b"\n");
        hasher.update(sha256.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn build_workspace_object_closure(
    data_dir: &Path,
    payload: &PlatformPayload,
    write_root: Option<&Path>,
) -> Result<Option<WorkspaceObjectClosure>, PlatformError> {
    if payload.schema_version < 3 {
        return Ok(None);
    }
    let (expected, workspace_ids) = collect_expected_workspace_objects(payload, None)?;
    if let Some(root) = write_root {
        create_private_dir(root)?;
    }
    let mut per_workspace: BTreeMap<String, BTreeMap<String, (u64, String)>> = workspace_ids
        .iter()
        .map(|workspace_id| (workspace_id.clone(), BTreeMap::new()))
        .collect();
    for (relpath, entry) in &expected {
        let source = data_dir.join(relpath);
        let meta = fs::symlink_metadata(&source).map_err(|_| {
            err(
                BACKUP_CLOSURE_CODE,
                format!("工作区对象密文缺失：{}", entry.workspace_id),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "工作区对象密文必须是普通文件（不接受符号链接）",
            ));
        }
        if meta.len() != entry.byte_size {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "工作区对象密文大小与对象索引不一致",
            ));
        }
        let bytes =
            fs::read(&source).map_err(|_| err(BACKUP_CLOSURE_CODE, "读取工作区对象密文失败"))?;
        if bytes.len() as u64 != entry.byte_size {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "工作区对象密文大小与对象索引不一致",
            ));
        }
        let digest = container_digest(&bytes)
            .map_err(|_| err(BACKUP_CLOSURE_CODE, "工作区对象容器结构非法或摘要无法计算"))?;
        if digest != entry.cipher_sha256 {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "工作区对象密文摘要与对象索引不一致",
            ));
        }
        if let Some(root) = write_root {
            write_private_bytes(&root.join(relpath), &bytes)?;
        }
        let whole_sha = sha256_hex(&bytes);
        per_workspace
            .get_mut(&entry.workspace_id)
            .ok_or_else(|| err("server-backup.corrupt", "工作区对象行指向不存在的工作区"))?
            .insert(relpath.clone(), (entry.byte_size, whole_sha));
    }
    let mut workspaces = BTreeMap::new();
    for (workspace_id, entries) in per_workspace {
        let files = entries.len() as u64;
        let bytes = entries.values().map(|(bytes, _)| *bytes).sum::<u64>();
        let sha256 = workspace_closure_digest(&entries);
        workspaces.insert(
            workspace_id,
            WorkspaceObjectClosureEntry {
                files,
                bytes,
                sha256,
            },
        );
    }
    Ok(Some(WorkspaceObjectClosure {
        format: WORKSPACE_OBJECTS_CLOSURE_FORMAT.to_string(),
        format_version: WORKSPACE_OBJECTS_CLOSURE_VERSION,
        workspaces,
    }))
}

fn scan_workspace_object_files(root: &Path) -> Result<BTreeMap<String, PathBuf>, PlatformError> {
    let mut files = BTreeMap::new();
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        Err(_) => return Err(err(BACKUP_CLOSURE_CODE, "无法检查工作区对象闭包目录")),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err(BACKUP_CLOSURE_CODE, "工作区对象闭包目录必须是普通目录"));
            }
        }
    }
    fn walk(
        dir: &Path,
        prefix: &str,
        out: &mut BTreeMap<String, PathBuf>,
    ) -> Result<(), PlatformError> {
        let entries = fs::read_dir(dir)
            .map_err(|_| err(BACKUP_CLOSURE_CODE, "读取工作区对象闭包目录失败"))?;
        for entry in entries.flatten() {
            let name = entry
                .file_name()
                .to_str()
                .ok_or_else(|| err(BACKUP_CLOSURE_CODE, "工作区对象闭包文件名非法"))?
                .to_string();
            if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
                return Err(err(BACKUP_CLOSURE_CODE, "工作区对象闭包文件名非法"));
            }
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta = fs::symlink_metadata(entry.path())
                .map_err(|_| err(BACKUP_CLOSURE_CODE, "检查工作区对象闭包文件失败"))?;
            if meta.file_type().is_symlink() {
                return Err(err(BACKUP_CLOSURE_CODE, "工作区对象闭包不接受符号链接"));
            }
            if meta.is_dir() {
                walk(&entry.path(), &rel, out)?;
            } else if meta.is_file() {
                out.insert(rel, entry.path());
            } else {
                return Err(err(BACKUP_CLOSURE_CODE, "工作区对象闭包包含非常规文件"));
            }
        }
        Ok(())
    }
    walk(root, "", &mut files)?;
    Ok(files)
}

fn verify_workspace_object_closure(
    backup_dir: &Path,
    payload: &PlatformPayload,
    only_workspace: Option<&str>,
) -> Result<Option<VerifiedWorkspaceObjectsReport>, PlatformError> {
    let Some(closure) = payload.workspace_objects.as_ref() else {
        return Ok(None);
    };
    if closure.format != WORKSPACE_OBJECTS_CLOSURE_FORMAT
        || closure.format_version != WORKSPACE_OBJECTS_CLOSURE_VERSION
    {
        return Err(err(
            "server-backup.unsupported",
            "平台备份中的工作区对象闭包格式或版本不受支持",
        ));
    }
    let (all_expected, all_workspaces) = collect_expected_workspace_objects(payload, None)?;
    if let Some(workspace_id) = only_workspace {
        if !all_workspaces.contains(workspace_id) || !closure.workspaces.contains_key(workspace_id)
        {
            return Err(err(
                "server-backup.workspace-not-found",
                "备份中不存在指定工作区或其对象闭包",
            ));
        }
    } else {
        let closure_ids: BTreeSet<String> = closure.workspaces.keys().cloned().collect();
        if closure_ids != all_workspaces {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "工作区对象闭包与平台工作区集合不一致",
            ));
        }
    }
    let actual = scan_workspace_object_files(&backup_dir.join(WORKSPACE_OBJECTS_DIR))?;
    for relpath in actual.keys() {
        if !all_expected.contains_key(relpath) {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "备份包含未被对象索引引用的多余文件",
            ));
        }
    }
    let target_expected: BTreeMap<&String, &ExpectedWorkspaceObject> = all_expected
        .iter()
        .filter(|(_, entry)| {
            only_workspace.is_none_or(|workspace_id| entry.workspace_id == workspace_id)
        })
        .collect();
    for relpath in target_expected.keys() {
        if !actual.contains_key(*relpath) {
            return Err(err(BACKUP_CLOSURE_CODE, "备份缺少被索引的工作区对象密文"));
        }
    }
    let mut per_workspace: BTreeMap<String, BTreeMap<String, (u64, String)>> = BTreeMap::new();
    for (relpath, entry) in &target_expected {
        let path = actual
            .get(*relpath)
            .ok_or_else(|| err(BACKUP_CLOSURE_CODE, "备份缺少被索引的工作区对象密文"))?;
        let bytes = read_limited_file(path, MAX_OBJECT_FILE_BYTES as u64 + 1, "工作区对象密文")
            .map_err(|_| err(BACKUP_CLOSURE_CODE, "读取工作区对象密文失败"))?;
        if bytes.len() as u64 != entry.byte_size {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "备份工作区对象密文大小与对象索引不一致",
            ));
        }
        let digest = container_digest(&bytes).map_err(|_| {
            err(
                BACKUP_CLOSURE_CODE,
                "备份工作区对象容器结构非法或摘要无法计算",
            )
        })?;
        if digest != entry.cipher_sha256 {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "备份工作区对象密文摘要与对象索引不一致",
            ));
        }
        per_workspace
            .entry(entry.workspace_id.clone())
            .or_default()
            .insert((*relpath).clone(), (entry.byte_size, sha256_hex(&bytes)));
    }
    let target_workspaces: BTreeSet<&String> = if let Some(workspace_id) = only_workspace {
        all_workspaces
            .iter()
            .filter(|id| id.as_str() == workspace_id)
            .collect()
    } else {
        all_workspaces.iter().collect()
    };
    let mut report_workspaces = BTreeMap::new();
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    for workspace_id in target_workspaces {
        let entries = per_workspace.get(workspace_id).cloned().unwrap_or_default();
        let files = entries.len() as u64;
        let bytes = entries.values().map(|(bytes, _)| *bytes).sum::<u64>();
        let sha256 = workspace_closure_digest(&entries);
        let recorded = closure
            .workspaces
            .get(workspace_id)
            .ok_or_else(|| err(BACKUP_CLOSURE_CODE, "平台载荷缺少工作区对象闭包摘要条目"))?;
        if recorded.files != files || recorded.bytes != bytes || recorded.sha256 != sha256 {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "工作区对象闭包摘要与平台载荷记录不一致",
            ));
        }
        total_files += files;
        total_bytes += bytes;
        report_workspaces.insert(
            workspace_id.clone(),
            WorkspaceObjectClosureEntry {
                files,
                bytes,
                sha256,
            },
        );
    }
    Ok(Some(VerifiedWorkspaceObjectsReport {
        files: total_files,
        bytes: total_bytes,
        workspaces: report_workspaces,
    }))
}

fn media_object_relpath(sha: &str) -> String {
    format!("objects/{}/{}", &sha[..2], sha)
}

fn media_report(component: Option<&MediaComponent>) -> Option<VerifiedMediaReport> {
    component.map(|media| VerifiedMediaReport {
        files: media.files,
        bytes: media.bytes,
        sha256: media.sha256.clone(),
    })
}

/// 从平台表 `media_assets`（含 `variants` 摘要）导出期望的媒体对象摘要集合。
fn expected_media_shas(payload: &PlatformPayload) -> Result<BTreeSet<String>, PlatformError> {
    let mut out = BTreeSet::new();
    let Some(rows) = payload.tables.get("media_assets") else {
        return Ok(out);
    };
    for row in rows {
        let sha = row_string(row, "sha256", "媒体资产")?;
        if sha.len() != 64 || !is_lower_hex(sha) {
            return Err(err("server-backup.corrupt", "媒体资产摘要非法"));
        }
        out.insert(sha.to_string());
        if let Some(variants) = row.get("variants").and_then(Value::as_array) {
            for variant in variants {
                let variant_sha = variant
                    .get("sha256")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err("server-backup.corrupt", "媒体变体缺少摘要"))?;
                if variant_sha.len() != 64 || !is_lower_hex(variant_sha) {
                    return Err(err("server-backup.corrupt", "媒体变体摘要非法"));
                }
                out.insert(variant_sha.to_string());
            }
        }
    }
    Ok(out)
}

fn media_closure_digest(files: &BTreeMap<String, (u64, String)>) -> String {
    let mut hasher = Sha256::new();
    for (relpath, (bytes, sha)) in files {
        hasher.update(relpath.as_bytes());
        hasher.update(b"\n");
        hasher.update(bytes.to_string().as_bytes());
        hasher.update(b"\n");
        hasher.update(sha.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn scan_media_files(media_root: &Path) -> Result<BTreeMap<String, (u64, String)>, PlatformError> {
    let mut out = BTreeMap::new();
    if !media_root.exists() {
        return Ok(out);
    }
    fn walk(
        media_root: &Path,
        dir: &Path,
        out: &mut BTreeMap<String, (u64, String)>,
    ) -> Result<(), PlatformError> {
        let entries =
            fs::read_dir(dir).map_err(|_| err(BACKUP_CLOSURE_CODE, "读取备份媒体目录失败"))?;
        for entry in entries {
            let entry = entry.map_err(|_| err(BACKUP_CLOSURE_CODE, "读取备份媒体目录失败"))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|_| err(BACKUP_CLOSURE_CODE, "读取备份媒体条目失败"))?;
            if meta.file_type().is_symlink() {
                return Err(err(BACKUP_CLOSURE_CODE, "备份媒体目录不得包含符号链接"));
            }
            if meta.is_dir() {
                walk(media_root, &path, out)?;
                continue;
            }
            if !meta.is_file() {
                return Err(err(BACKUP_CLOSURE_CODE, "备份媒体目录包含非普通文件"));
            }
            let rel = path
                .strip_prefix(media_root)
                .map_err(|_| err(BACKUP_CLOSURE_CODE, "备份媒体路径非法"))?
                .components()
                .map(|part| part.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            let parts: Vec<&str> = rel.split('/').collect();
            if parts.len() != 3 || parts[0] != "objects" {
                return Err(err(
                    BACKUP_CLOSURE_CODE,
                    "备份媒体文件路径不符合对象寻址结构",
                ));
            }
            let filename = parts[2];
            if filename.len() != 64
                || !is_lower_hex(filename)
                || parts[1].len() != 2
                || !filename.starts_with(parts[1])
            {
                return Err(err(BACKUP_CLOSURE_CODE, "备份媒体文件名校验失败"));
            }
            if out.len() >= 20_000 {
                return Err(err(BACKUP_CLOSURE_CODE, "备份媒体文件数量超过上限"));
            }
            let bytes = read_limited_file(&path, MAX_MEDIA_OBJECT_BYTES + 1, "备份媒体对象")
                .map_err(|_| err(BACKUP_CLOSURE_CODE, "读取备份媒体对象失败"))?;
            if bytes.len() as u64 > MAX_MEDIA_OBJECT_BYTES {
                return Err(err(BACKUP_CLOSURE_CODE, "备份媒体对象超过大小上限"));
            }
            let actual = sha256_hex(&bytes);
            if actual != filename {
                return Err(err(BACKUP_CLOSURE_CODE, "备份媒体对象内容与摘要不一致"));
            }
            out.insert(rel, (bytes.len() as u64, actual));
        }
        Ok(())
    }
    walk(media_root, &media_root.join("objects"), &mut out)?;
    Ok(out)
}

fn write_backup_media_files(
    data_dir: &Path,
    payload: &PlatformPayload,
    dest_media_dir: &Path,
) -> Result<Option<MediaComponent>, PlatformError> {
    if payload.schema_version < 13 {
        return Ok(None);
    }
    let expected = expected_media_shas(payload)?;
    let mut files = BTreeMap::new();
    for sha in &expected {
        let rel = media_object_relpath(sha);
        let source = data_dir.join(MEDIA_DIR).join(&rel);
        let bytes =
            read_limited_file(&source, MAX_MEDIA_OBJECT_BYTES + 1, "媒体对象").map_err(|_| {
                err(
                    "server-backup.media",
                    format!("缺少媒体对象文件或无法读取：{sha}"),
                )
            })?;
        if bytes.len() as u64 > MAX_MEDIA_OBJECT_BYTES {
            return Err(err("server-backup.media", "媒体对象超过大小上限"));
        }
        if sha256_hex(&bytes) != *sha {
            return Err(err(
                "server-backup.media",
                "媒体对象内容与数据库摘要不一致（请先修复媒体库）",
            ));
        }
        let target = dest_media_dir.join(&rel);
        if let Some(parent) = target.parent() {
            create_private_dir(parent)?;
        }
        write_private_bytes(&target, &bytes)?;
        files.insert(rel, (bytes.len() as u64, sha.clone()));
    }
    let bytes = files.values().map(|(size, _)| *size).sum();
    Ok(Some(MediaComponent {
        file: MEDIA_DIR.to_string(),
        files: files.len() as u64,
        bytes,
        sha256: media_closure_digest(&files),
    }))
}

fn verify_media_component(
    backup_dir: &Path,
    manifest: &ServerBackupManifest,
    payload: &PlatformPayload,
) -> Result<(), PlatformError> {
    if payload.schema_version >= 13 {
        let Some(component) = manifest.media.as_ref() else {
            return Err(err(
                "server-backup.corrupt",
                "schema v13 备份清单缺少媒体组件",
            ));
        };
        if component.file != MEDIA_DIR || !manifest.includes.media_files {
            return Err(err("server-backup.corrupt", "媒体组件声明非法"));
        }
        let expected = expected_media_shas(payload)?;
        let actual = scan_media_files(&backup_dir.join(MEDIA_DIR))?;
        let actual_shas: BTreeSet<String> = actual
            .keys()
            .filter_map(|rel| rel.rsplit('/').next().map(str::to_string))
            .collect();
        if actual.len() != expected.len() || actual_shas != expected {
            return Err(err(
                BACKUP_CLOSURE_CODE,
                "备份媒体对象集合与媒体资产表不一致",
            ));
        }
        let bytes: u64 = actual.values().map(|(size, _)| *size).sum();
        if actual.len() as u64 != component.files
            || bytes != component.bytes
            || media_closure_digest(&actual) != component.sha256
        {
            return Err(err(BACKUP_CLOSURE_CODE, "备份媒体闭包摘要与清单不一致"));
        }
    } else if manifest.media.is_some() || manifest.includes.media_files {
        return Err(err(
            "server-backup.corrupt",
            "旧 schema 备份不得携带媒体组件",
        ));
    }
    Ok(())
}

fn copy_backup_media_files(
    backup_dir: &Path,
    payload: &PlatformPayload,
    staging_data: &Path,
) -> Result<(), PlatformError> {
    if payload.schema_version < 13 {
        return Ok(());
    }
    let expected = expected_media_shas(payload)?;
    for sha in expected {
        let rel = media_object_relpath(&sha);
        let source = backup_dir.join(MEDIA_DIR).join(&rel);
        let bytes = read_limited_file(&source, MAX_MEDIA_OBJECT_BYTES + 1, "备份媒体对象")?;
        let target = staging_data.join(MEDIA_DIR).join(&rel);
        if let Some(parent) = target.parent() {
            create_private_dir(parent)?;
        }
        write_private_bytes(&target, &bytes)?;
    }
    Ok(())
}

fn quote_pg_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// 在整实例导出只读快照事务内导出应用数据闭包：每个已安装/保留应用的包快照 +
/// 全部声明集合行（维护作用域、确定性排序）。
async fn export_app_data_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    config: &DatabaseConfig,
    data_dir: &Path,
    schema_version: i32,
) -> Result<Option<AppDataPayload>, PlatformError> {
    if schema_version < 7 {
        return Ok(None);
    }
    let rows = tx
        .query(
            "SELECT app_id, artifact_sha256, manifest_sha256, signature_json, manifest_json, \
                    schema_version \
             FROM hivepost_platform.server_apps ORDER BY app_id ASC",
            &[],
        )
        .await
        .map_err(|error| pg_error(config, "导出应用安装记录失败", error))?;
    let mut apps = Vec::new();
    for row in rows {
        let app_id: String = row.get(0);
        let artifact_sha256: String = row.get(1);
        let manifest_sha256: String = row.get(2);
        let signature_json: String = row.get(3);
        let manifest_json: String = row.get(4);
        let app_schema_version: i32 = row.get(5);
        let manifest = super::apps::manifest::parse_app_manifest_shape(manifest_json.as_bytes())
            .map_err(|_| err("server-backup.corrupt", "应用清单不可解析"))?;
        let schema = app_schema_name(&app_id)
            .map_err(|_| err("server-backup.corrupt", "应用安装记录 app_id 非法"))?;
        let files = super::apps::snapshot::read_snapshot_files(data_dir, &app_id, &artifact_sha256)
            .map_err(|_| err("server-backup.corrupt", "应用包快照缺失或不可读"))?;
        super::apps::package::verify_snapshot_files(
            &manifest,
            &artifact_sha256,
            &manifest_sha256,
            &signature_json,
            &files,
        )
        .map_err(|_| err("server-backup.corrupt", "应用包快照文件或摘要校验失败"))?;
        let mut package_files = BTreeMap::new();
        for (rel, bytes) in files {
            package_files.insert(rel, base64::engine::general_purpose::STANDARD.encode(bytes));
        }
        let mut collections = BTreeMap::new();
        for collection in &manifest.collections {
            let sql = format!(
                "SELECT to_jsonb(t) FROM {}.{} AS t \
                 ORDER BY t.workspace_id ASC, to_jsonb(t)::text ASC",
                quote_pg_ident(&schema),
                quote_pg_ident(&collection.name)
            );
            let collection_rows = tx
                .query(sql.as_str(), &[])
                .await
                .map_err(|error| pg_error(config, "导出应用数据表失败", error))?;
            let values: Vec<Value> = collection_rows
                .into_iter()
                .map(|row| row.get::<_, Value>(0))
                .collect();
            collections.insert(collection.name.clone(), values);
        }
        apps.push(AppDataApp {
            app_id,
            artifact_sha256,
            schema_version: app_schema_version,
            package_files,
            collections,
        });
    }
    Ok(Some(AppDataPayload {
        format: APP_DATA_PAYLOAD_FORMAT.to_string(),
        format_version: APP_DATA_FORMAT_VERSION,
        schema_version,
        apps,
    }))
}

/// 导出平台表（单一只读快照事务）并与当前迁移历史一致性校验；schema v7 起同时导出
/// 应用数据闭包（同快照/维护作用域）。
async fn export_platform(
    config: &DatabaseConfig,
    extras: PlatformExtras,
    data_dir: &Path,
) -> Result<(PlatformPayload, Option<AppDataPayload>), PlatformError> {
    let mut client = connect_verified(config).await?;
    let tx = client
        .transaction()
        .await
        .map_err(|error| pg_error(config, "开启平台导出事务失败", error))?;
    tx.batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(|error| pg_error(config, "设置平台导出快照失败", error))?;
    DbScope::Maintenance
        .apply(&tx)
        .await
        .map_err(|error| pg_error(config, "设置平台导出作用域失败", error))?;
    let schema_version: i32 = tx
        .query_one(
            "SELECT COALESCE(MAX(version), 0)::int FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .map_err(|error| pg_error(config, "读取平台 schema 版本失败", error))?
        .get(0);
    if schema_version > PLATFORM_SCHEMA_VERSION {
        return Err(err(
            "platform.schema-ahead",
            format!(
                "数据库 schema v{schema_version} 高于当前程序支持的 v{PLATFORM_SCHEMA_VERSION}"
            ),
        ));
    }
    if schema_version <= 0 {
        return Err(err(
            "server-backup.corrupt",
            format!("数据库 schema v{schema_version} 非法"),
        ));
    }
    // 允许对旧 schema（v1/v2）执行升级前备份：按该 schema 的表集合导出，
    // 恢复时由 import_platform_payload 重建对应版本 schema，之后由新程序继续迁移。
    let export_tables: &[&str] = backup_tables_for_schema(schema_version);
    let mut tables = BTreeMap::new();
    for table in export_tables {
        let sql = format!(
            "SELECT COALESCE(jsonb_agg(to_jsonb(t)), '[]'::jsonb)::text FROM hivepost_platform.{table} t"
        );
        let raw: String = tx
            .query_one(&sql, &[])
            .await
            .map_err(|error| pg_error(config, "导出平台表失败", error))?
            .get(0);
        let rows: Vec<Value> = serde_json::from_str(&raw)
            .map_err(|_| err("server-backup.corrupt", "平台导出 JSON 序列化非法"))?;
        tables.insert((*table).to_string(), rows);
    }
    let app_data = export_app_data_in_tx(&tx, config, data_dir, schema_version).await?;
    tx.commit()
        .await
        .map_err(|error| pg_error(config, "提交平台导出快照失败", error))?;
    drop(client);
    let payload = PlatformPayload {
        format: PLATFORM_PAYLOAD_FORMAT.to_string(),
        format_version: PLATFORM_FORMAT_VERSION,
        schema_version,
        tables,
        extras,
        workspace_objects: None,
    };
    validate_platform_payload(&payload)?;
    Ok((payload, app_data))
}

/// 创建整实例备份目录（原子落盘：临时目录写完后重命名；目标已存在则拒绝）。
pub async fn create_backup(
    opts: CreateBackupOptions<'_>,
) -> Result<BackupCreateReport, PlatformError> {
    if opts.password.len() < 8 || opts.password.len() > 256 {
        return Err(err(
            "server-backup.config",
            "备份口令必须为 8–256 字符（应与保险柜口令一致）",
        ));
    }
    if opts.out_dir.exists() {
        return Err(err(
            "server-backup.target-exists",
            "备份目标目录已存在，拒绝覆盖已有备份",
        ));
    }
    if opts.out_dir.file_name().is_none() {
        return Err(err("server-backup.config", "备份目标路径非法"));
    }
    let out_parent = opts.out_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_parent)
        .map_err(|e| err("server-backup.io", format!("创建备份父目录失败：{e}")))?;
    let host_key = read_host_key(opts.data_dir, opts.host_platform_key)?;
    let publisher_registry = match opts.publisher_registry {
        Some(path) => {
            let bytes = read_limited_file(path, MAX_REGISTRY_BYTES as u64, "发布者信任根")?;
            let text = String::from_utf8(bytes)
                .map_err(|_| err("server-backup.corrupt", "发布者信任根不是 UTF-8"))?;
            let value: Value = serde_json::from_str(&text)
                .map_err(|_| err("server-backup.corrupt", "发布者信任根不是合法 JSON"))?;
            if !value.is_object() {
                return Err(err("server-backup.corrupt", "发布者信任根必须是 JSON 对象"));
            }
            Some(text)
        }
        None => None,
    };
    let mut includes = BackupIncludes {
        publisher_registry: publisher_registry.is_some(),
        host_platform_key: host_key.is_some(),
        app_data: false,
        app_packages: false,
        media_files: false,
    };
    let extras = PlatformExtras {
        publisher_registry,
        host_platform_key: host_key.clone(),
    };
    let db_config = DatabaseConfig::parse(opts.database_url).map_err(|error| {
        err(
            "server-backup.config",
            format!("数据库连接配置非法：{}", error.message),
        )
    })?;
    let (mut payload, mut app_payload_opt) =
        export_platform(&db_config, extras, opts.data_dir).await?;
    if payload.schema_version >= 7 {
        includes.app_packages = true;
    }

    let created_at_ms = now_ms();
    let temp_dir = unique_sibling(
        out_parent,
        opts.out_dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("backup"),
        "tmp",
    );
    create_private_dir(&temp_dir)?;
    let result = (|| -> Result<ServerBackupManifest, PlatformError> {
        payload.workspace_objects = build_workspace_object_closure(
            opts.data_dir,
            &payload,
            Some(&temp_dir.join(WORKSPACE_OBJECTS_DIR)),
        )?;
        let media_component =
            write_backup_media_files(opts.data_dir, &payload, &temp_dir.join(MEDIA_DIR))?;
        includes.media_files = media_component.is_some();
        validate_platform_payload(&payload)?;
        let app_payload = if payload.schema_version >= 7 {
            let app_payload = app_payload_opt
                .take()
                .ok_or_else(|| err("server-backup.corrupt", "缺少应用数据闭包"))?;
            validate_app_data_payload(&app_payload, &payload)?;
            includes.app_data = !app_payload.apps.is_empty();
            Some(app_payload)
        } else {
            None
        };
        let kernel_path = temp_dir.join(KERNEL_BACKUP_FILE);
        let profile_key = host_key.clone().unwrap_or_else(|| "00".repeat(32));
        let kernel = Kernel::new(
            opts.data_dir.to_path_buf(),
            opts.plugins_dir.to_path_buf(),
            backup_host_profile(&profile_key),
        )
        .map_err(|error| map_kernel_error("打开内核数据目录失败", error))?;
        let kernel = crate::ext::product().configure_kernel(kernel);
        let export: BackupFileExport = kernel
            .backup_export_to_file(opts.password, &kernel_path)
            .map_err(|error| {
                map_kernel_error("导出内核备份失败（保险柜需已初始化且口令正确）", error)
            })?;
        drop(kernel);
        let kernel_bytes = read_limited_file(
            &kernel_path,
            kernel_backup::max_backup_package_bytes() as u64,
            "内核备份",
        )?;
        let kernel_component = KernelComponent {
            file: KERNEL_BACKUP_FILE.to_string(),
            bytes: kernel_bytes.len() as u64,
            sha256: sha256_hex(&kernel_bytes),
            format: export.format,
            format_version: export.format_version,
            closure: export.closure,
            vault_seq: export.vault_seq,
            fact_count: export.fact_count as u64,
            entry_count: export.entry_count as u64,
        };

        let encrypted = encrypt_platform_payload(&payload, opts.password)?;
        let platform_path = temp_dir.join(PLATFORM_BACKUP_FILE);
        write_private_bytes(&platform_path, &encrypted)?;
        let platform_component = PlatformComponent {
            file: PLATFORM_BACKUP_FILE.to_string(),
            bytes: encrypted.len() as u64,
            sha256: sha256_hex(&encrypted),
            schema_version: payload.schema_version,
        };
        let app_data_component = if let Some(app_payload) = app_payload.as_ref() {
            let encrypted_app_data = encrypt_app_data_payload(app_payload, opts.password)?;
            write_private_bytes(&temp_dir.join(APP_DATA_BACKUP_FILE), &encrypted_app_data)?;
            Some(AppDataComponent {
                file: APP_DATA_BACKUP_FILE.to_string(),
                bytes: encrypted_app_data.len() as u64,
                sha256: sha256_hex(&encrypted_app_data),
            })
        } else {
            None
        };
        let manifest = ServerBackupManifest {
            format: SERVER_BACKUP_FORMAT.to_string(),
            format_version: if payload.schema_version >= 9 {
                SERVER_BACKUP_VERSION
            } else if payload.schema_version == 8 {
                SERVER_BACKUP_VERSION_V4
            } else if payload.schema_version == 7 {
                SERVER_BACKUP_VERSION_V3
            } else if payload.schema_version >= 3 {
                SERVER_BACKUP_VERSION_V2
            } else {
                SERVER_BACKUP_VERSION_LEGACY
            },
            created_at_ms,
            kernel: kernel_component,
            platform: platform_component,
            app_data: app_data_component,
            media: media_component,
            includes,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|_| err("server-backup.invalid", "备份清单序列化失败"))?;
        write_private_bytes(&temp_dir.join(MANIFEST_FILE), &manifest_bytes)?;
        Ok(manifest)
    })();
    let manifest = match result {
        Ok(manifest) => manifest,
        Err(error) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(error);
        }
    };
    if let Err(error) = fs::rename(&temp_dir, opts.out_dir) {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(err(
            "server-backup.io",
            format!("提交备份目录失败：{error}"),
        ));
    }
    Ok(BackupCreateReport {
        manifest,
        output_dir: opts.out_dir.display().to_string(),
    })
}

fn read_manifest(backup_dir: &Path) -> Result<ServerBackupManifest, PlatformError> {
    let meta = fs::symlink_metadata(backup_dir)
        .map_err(|_| err("server-backup.invalid", "备份目录不存在或无法读取"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(err("server-backup.invalid", "备份路径必须是目录"));
    }
    let bytes = read_limited_file(
        &backup_dir.join(MANIFEST_FILE),
        MAX_MANIFEST_BYTES,
        "备份清单",
    )?;
    let manifest: ServerBackupManifest = serde_json::from_slice(&bytes)
        .map_err(|_| err("server-backup.corrupt", "备份清单不是合法 JSON 或字段非法"))?;
    if manifest.format != SERVER_BACKUP_FORMAT {
        return Err(err("server-backup.unsupported", "备份格式不受支持"));
    }
    if manifest.format_version > SERVER_BACKUP_VERSION {
        return Err(err(
            "server-backup.version-ahead",
            format!(
                "备份格式版本 v{} 高于当前程序支持的 v{SERVER_BACKUP_VERSION}；请升级程序后再恢复",
                manifest.format_version
            ),
        ));
    }
    if !matches!(
        manifest.format_version,
        SERVER_BACKUP_VERSION_LEGACY
            | SERVER_BACKUP_VERSION_V2
            | SERVER_BACKUP_VERSION_V3
            | SERVER_BACKUP_VERSION_V4
            | SERVER_BACKUP_VERSION
    ) {
        return Err(err("server-backup.unsupported", "备份格式或版本不受支持"));
    }
    if manifest.created_at_ms == 0 {
        return Err(err("server-backup.corrupt", "备份清单时间戳非法"));
    }
    if manifest.kernel.file != KERNEL_BACKUP_FILE || manifest.platform.file != PLATFORM_BACKUP_FILE
    {
        return Err(err("server-backup.corrupt", "备份清单组件路径非法"));
    }
    if manifest.platform.schema_version <= 0 {
        return Err(err("server-backup.corrupt", "备份清单平台 schema 版本非法"));
    }
    if manifest.platform.schema_version > PLATFORM_SCHEMA_VERSION {
        return Err(err(
            "platform.schema-ahead",
            format!(
                "备份平台 schema v{} 高于当前程序支持的 v{PLATFORM_SCHEMA_VERSION}；请升级程序后再恢复",
                manifest.platform.schema_version
            ),
        ));
    }
    match manifest.format_version {
        SERVER_BACKUP_VERSION => {
            if manifest.platform.schema_version < 9 {
                return Err(err(
                    "server-backup.corrupt",
                    "v5 备份清单必须对应平台 schema v9 或更高（当前 v10）",
                ));
            }
        }
        SERVER_BACKUP_VERSION_V4 => {
            if manifest.platform.schema_version != 8 {
                return Err(err(
                    "server-backup.corrupt",
                    "v4 备份清单必须对应平台 schema v8",
                ));
            }
        }
        SERVER_BACKUP_VERSION_V3 => {
            if manifest.platform.schema_version != 7 {
                return Err(err(
                    "server-backup.corrupt",
                    "v3 备份清单必须对应平台 schema v7",
                ));
            }
        }
        SERVER_BACKUP_VERSION_V2 => {
            if !(3..=6).contains(&manifest.platform.schema_version) {
                return Err(err(
                    "server-backup.corrupt",
                    "v2 备份清单必须对应平台 schema v3–v6",
                ));
            }
        }
        SERVER_BACKUP_VERSION_LEGACY => {
            if manifest.platform.schema_version > 2 {
                return Err(err(
                    "server-backup.corrupt",
                    "v1 备份清单必须对应平台 schema v1–v2",
                ));
            }
        }
        _ => unreachable!("format version validated above"),
    }
    if manifest.format_version >= SERVER_BACKUP_VERSION_V3 {
        let Some(app_data) = manifest.app_data.as_ref() else {
            return Err(err(
                "server-backup.corrupt",
                "v3/v4/v5 备份清单缺少应用数据组件",
            ));
        };
        if app_data.file != APP_DATA_BACKUP_FILE {
            return Err(err("server-backup.corrupt", "应用数据组件路径非法"));
        }
        if !manifest.includes.app_packages {
            return Err(err(
                "server-backup.corrupt",
                "v3/v4/v5 备份清单必须声明应用包快照包含项",
            ));
        }
    } else {
        if manifest.app_data.is_some() {
            return Err(err(
                "server-backup.corrupt",
                "旧格式备份清单不得携带应用数据组件",
            ));
        }
        if manifest.includes.app_data || manifest.includes.app_packages {
            return Err(err(
                "server-backup.corrupt",
                "旧格式备份清单不得声明应用数据包含项",
            ));
        }
    }
    if manifest.platform.schema_version >= 13 {
        let Some(media) = manifest.media.as_ref() else {
            return Err(err(
                "server-backup.corrupt",
                "schema v13 备份清单缺少媒体组件",
            ));
        };
        if media.file != MEDIA_DIR || !manifest.includes.media_files {
            return Err(err("server-backup.corrupt", "媒体组件声明非法"));
        }
    } else if manifest.media.is_some() || manifest.includes.media_files {
        return Err(err(
            "server-backup.corrupt",
            "旧 schema 备份清单不得携带媒体组件",
        ));
    }
    Ok(manifest)
}

fn load_and_verify_package(
    backup_dir: &Path,
    password: &str,
) -> Result<DecryptedBackup, PlatformError> {
    let manifest = read_manifest(backup_dir)?;
    let kernel_bytes = read_limited_file(
        &backup_dir.join(KERNEL_BACKUP_FILE),
        kernel_backup::max_backup_package_bytes() as u64,
        "内核备份",
    )?;
    if kernel_bytes.len() as u64 != manifest.kernel.bytes
        || sha256_hex(&kernel_bytes) != manifest.kernel.sha256
    {
        return Err(err(
            "server-backup.checksum",
            "内核备份字节数或 SHA-256 与清单不一致",
        ));
    }
    let platform_bytes = read_limited_file(
        &backup_dir.join(PLATFORM_BACKUP_FILE),
        MAX_PLATFORM_FILE_BYTES,
        "平台备份",
    )?;
    if platform_bytes.len() as u64 != manifest.platform.bytes
        || sha256_hex(&platform_bytes) != manifest.platform.sha256
    {
        return Err(err(
            "server-backup.checksum",
            "平台备份字节数或 SHA-256 与清单不一致",
        ));
    }
    let payload = decrypt_platform_payload(&platform_bytes, password)?;
    validate_platform_payload(&payload)?;
    if payload.schema_version != manifest.platform.schema_version {
        return Err(err(
            "server-backup.corrupt",
            "平台备份 schema 版本与清单不一致",
        ));
    }
    if manifest.format_version >= SERVER_BACKUP_VERSION_V2 {
        if payload.schema_version < 3 || payload.workspace_objects.is_none() {
            return Err(err(
                "server-backup.corrupt",
                "v2/v3 备份清单必须携带 schema v3+ 工作区对象闭包",
            ));
        }
    } else if payload.workspace_objects.is_some() {
        return Err(err(
            "server-backup.corrupt",
            "v1 备份清单不得携带工作区对象闭包",
        ));
    }
    let mut app_has_data = false;
    let mut app_payload_opt: Option<AppDataPayload> = None;
    if manifest.format_version >= SERVER_BACKUP_VERSION_V3 {
        let app_component = manifest
            .app_data
            .as_ref()
            .ok_or_else(|| err("server-backup.corrupt", "v3/v4 备份清单缺少应用数据组件"))?;
        let app_bytes = read_limited_file(
            &backup_dir.join(APP_DATA_BACKUP_FILE),
            MAX_APP_DATA_FILE_BYTES,
            "应用数据备份",
        )?;
        if app_bytes.len() as u64 != app_component.bytes
            || sha256_hex(&app_bytes) != app_component.sha256
        {
            return Err(err(
                "server-backup.checksum",
                "应用数据备份字节数或 SHA-256 与清单不一致",
            ));
        }
        let app_payload = decrypt_app_data_payload(&app_bytes, password)?;
        validate_app_data_payload(&app_payload, &payload)?;
        app_has_data = !app_payload.apps.is_empty();
        app_payload_opt = Some(app_payload);
    }
    verify_media_component(backup_dir, &manifest, &payload)?;
    if payload.extras.publisher_registry.is_some() != manifest.includes.publisher_registry
        || payload.extras.host_platform_key.is_some() != manifest.includes.host_platform_key
        || app_has_data != manifest.includes.app_data
    {
        return Err(err(
            "server-backup.corrupt",
            "备份包含项声明与实际载荷不一致",
        ));
    }
    let inspect: BackupFileSummary = kernel_backup::inspect_backup_package_with_domains(
        &kernel_bytes,
        &crate::ext::product().backup_domains(),
    )
    .map_err(|error| map_kernel_error("内核备份结构校验失败", error))?;
    if inspect.sha256 != manifest.kernel.sha256
        || inspect.format != manifest.kernel.format
        || inspect.format_version != manifest.kernel.format_version
        || inspect.vault_seq != manifest.kernel.vault_seq
        || inspect.closure != manifest.kernel.closure
        || inspect.entry_count as u64 != manifest.kernel.entry_count
    {
        return Err(err("server-backup.corrupt", "内核备份元数据与清单不一致"));
    }
    Ok(DecryptedBackup {
        manifest,
        payload,
        kernel_bytes,
        app_data: app_payload_opt,
    })
}

fn verify_kernel_restore(
    kernel_bytes: &[u8],
    password: &str,
) -> Result<(BackupRestore, BackupFileSummary), PlatformError> {
    let summary = kernel_backup::inspect_backup_package_with_domains(
        kernel_bytes,
        &crate::ext::product().backup_domains(),
    )
    .map_err(|error| map_kernel_error("内核备份结构校验失败", error))?;
    let parent = std::env::temp_dir();
    let root = unique_sibling(&parent, "hivepost-backup-verify", "tmp");
    create_private_dir(&root)?;
    let target = root.join("data");
    let inputs = BackupUnlockInputs {
        password: Some(password),
        ..Default::default()
    };
    let restored = kernel_backup::restore_backup(kernel_bytes, &target, &inputs);
    let _ = fs::remove_dir_all(&root);
    let restored = restored
        .map_err(|error| map_kernel_error("内核备份完整校验失败（口令错误或内容被篡改）", error))?;
    Ok((restored, summary))
}

fn check_restore_module_support(
    payload: &PlatformPayload,
    app_data: Option<&AppDataPayload>,
) -> Result<(), PlatformError> {
    let Some(app_data) = app_data else {
        return Ok(());
    };
    if app_data.apps.is_empty() {
        return Ok(());
    }
    let runtime = crate::first_party_apps::builtin_registry();
    let server_rows = payload_table(payload, "server_apps")?;
    for app in &app_data.apps {
        let row = server_rows
            .iter()
            .find(|row| row.get("app_id").and_then(Value::as_str) == Some(app.app_id.as_str()))
            .ok_or_else(|| err("server-backup.corrupt", "应用数据缺少对应安装记录"))?;
        let manifest_json = row_string(row, "manifest_json", "应用安装行")?;
        let manifest = parse_app_manifest(manifest_json.as_bytes()).map_err(|error| {
            if error.code == "app.compat" {
                err("server-backup.unsupported", "备份应用清单与当前平台不兼容")
            } else {
                err("server-backup.corrupt", "应用清单不可用")
            }
        })?;
        runtime.validate_module(&manifest).map_err(|_| {
            err(
                "server-backup.unsupported",
                "当前程序未编入备份应用所需模块或版本",
            )
        })?;
    }
    Ok(())
}

fn write_app_snapshots_to_dir(
    app_data: Option<&AppDataPayload>,
    target_data: &Path,
    conflict_code: &'static str,
) -> Result<Vec<PathBuf>, PlatformError> {
    let Some(app_data) = app_data else {
        return Ok(Vec::new());
    };
    let mut created_dirs = Vec::new();
    for app in &app_data.apps {
        let mut files = BTreeMap::new();
        for (rel, encoded) in &app.package_files {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| err("server-backup.corrupt", "应用快照 base64 非法"))?;
            files.insert(rel.clone(), bytes);
        }
        match super::apps::snapshot::write_snapshot_files(
            target_data,
            &app.app_id,
            &app.artifact_sha256,
            &files,
            conflict_code,
        ) {
            Ok((path, true)) => created_dirs.push(path),
            Ok((_, false)) => {}
            Err(error) => {
                for dir in &created_dirs {
                    let _ = fs::remove_dir_all(dir);
                }
                return Err(if error.code == conflict_code {
                    error
                } else {
                    err("server-backup.io", "写入应用包快照失败")
                });
            }
        }
    }
    Ok(created_dirs)
}

fn cleanup_snapshot_dirs(dirs: &[PathBuf]) {
    for dir in dirs {
        let _ = fs::remove_dir_all(dir);
    }
}

/// 离线校验备份：清单/摘要、平台密文解密与迁移历史、工作区对象闭包、内核 HPEXP001 完整恢复校验（临时目录）。
pub fn verify_backup(
    backup_dir: &Path,
    password: &str,
) -> Result<BackupVerificationReport, PlatformError> {
    let decrypted = load_and_verify_package(backup_dir, password)?;
    let workspace_objects = verify_workspace_object_closure(backup_dir, &decrypted.payload, None)?;
    let (restored, summary) = verify_kernel_restore(&decrypted.kernel_bytes, password)?;
    if restored.fact_count as u64 != decrypted.manifest.kernel.fact_count {
        return Err(err("server-backup.corrupt", "内核备份事实数与清单不一致"));
    }
    let tables = decrypted
        .payload
        .tables
        .iter()
        .map(|(name, rows)| (name.clone(), rows.len()))
        .collect();
    let app_data = app_data_summary(decrypted.app_data.as_ref());
    Ok(BackupVerificationReport {
        format: decrypted.manifest.format.clone(),
        format_version: decrypted.manifest.format_version,
        created_at_ms: decrypted.manifest.created_at_ms,
        kernel: VerifiedKernelReport {
            bytes: decrypted.manifest.kernel.bytes,
            sha256: decrypted.manifest.kernel.sha256.clone(),
            format: summary.format,
            format_version: summary.format_version,
            closure: summary.closure,
            vault_seq: restored.vault_seq,
            fact_count: restored.fact_count,
            entry_count: summary.entry_count,
            restored_files: restored.restored_files.len(),
        },
        platform: VerifiedPlatformReport {
            bytes: decrypted.manifest.platform.bytes,
            sha256: decrypted.manifest.platform.sha256.clone(),
            schema_version: decrypted.manifest.platform.schema_version,
            tables,
            includes: decrypted.manifest.includes.clone(),
        },
        workspace_objects,
        app_data,
        media: media_report(decrypted.manifest.media.as_ref()),
    })
}

fn copy_backup_workspace_objects(
    backup_dir: &Path,
    payload: &PlatformPayload,
    staging_data: &Path,
) -> Result<(), PlatformError> {
    let Some(_closure) = payload.workspace_objects.as_ref() else {
        return Ok(());
    };
    let (expected, _) = collect_expected_workspace_objects(payload, None)?;
    let actual = scan_workspace_object_files(&backup_dir.join(WORKSPACE_OBJECTS_DIR))?;
    for relpath in expected.keys() {
        let source = actual
            .get(relpath)
            .ok_or_else(|| err(BACKUP_CLOSURE_CODE, "备份缺少被索引的工作区对象密文"))?;
        let bytes = read_limited_file(source, MAX_OBJECT_FILE_BYTES as u64 + 1, "工作区对象密文")
            .map_err(|_| err(BACKUP_CLOSURE_CODE, "读取工作区对象密文失败"))?;
        write_private_bytes(&staging_data.join(relpath), &bytes)?;
    }
    Ok(())
}

fn ensure_empty_or_missing_dir(path: &Path) -> Result<bool, PlatformError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(err(
            "server-backup.io",
            format!("检查目标数据目录失败：{error}"),
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err(
                    "server-backup.target-not-empty",
                    "恢复目标数据路径必须是空目录或尚未存在",
                ));
            }
            if fs::read_dir(path)
                .map_err(|e| err("server-backup.io", format!("读取目标数据目录失败：{e}")))?
                .next()
                .is_some()
            {
                return Err(err(
                    "server-backup.target-not-empty",
                    "恢复目标数据目录不是空目录",
                ));
            }
            Ok(true)
        }
    }
}

async fn import_platform_payload(
    client: &mut Client,
    payload: &PlatformPayload,
    app_data: Option<&AppDataPayload>,
    config: &DatabaseConfig,
) -> Result<(), PlatformError> {
    let tx = client
        .transaction()
        .await
        .map_err(|error| pg_error(config, "开启平台恢复事务失败", error))?;
    let outcome = import_platform_payload_in_tx(&tx, payload, app_data, config).await;
    match outcome {
        Ok(()) => tx
            .commit()
            .await
            .map_err(|error| pg_error(config, "提交平台恢复事务失败", error)),
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

/// 在已有事务内导入平台表与应用数据（调用方负责提交/回滚）。
async fn import_platform_payload_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    payload: &PlatformPayload,
    app_data: Option<&AppDataPayload>,
    config: &DatabaseConfig,
) -> Result<(), PlatformError> {
    let schema_version = payload.schema_version;
    tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
        .await
        .map_err(|error| pg_error(config, "获取平台恢复锁失败", error))?;
    DbScope::Maintenance
        .apply(tx)
        .await
        .map_err(|error| pg_error(config, "设置平台恢复作用域失败", error))?;
    tx.batch_execute(MIGRATION_METADATA_SQL)
        .await
        .map_err(|error| pg_error(config, "重建平台 schema 元数据失败", error))?;
    for migration in &PLATFORM_MIGRATIONS[..schema_version as usize] {
        tx.batch_execute(migration.sql)
            .await
            .map_err(|error| pg_error(config, "执行平台 schema 迁移失败", error))?;
    }
    tx.batch_execute("TRUNCATE TABLE hivepost_platform.roles CASCADE")
        .await
        .map_err(|error| pg_error(config, "清理迁移种子角色失败", error))?;
    if schema_version >= 12 {
        tx.batch_execute("TRUNCATE TABLE hivepost_platform.content_types CASCADE")
            .await
            .map_err(|error| pg_error(config, "清理迁移种子内容类型失败", error))?;
    }
    let allowed_tables = backup_tables_for_schema(schema_version);
    for table in INSERT_ORDER {
        if !allowed_tables.contains(table) {
            continue;
        }
        let Some(rows) = payload.tables.get(*table) else {
            return Err(err(
                "server-backup.corrupt",
                format!("平台备份缺少表 {table}"),
            ));
        };
        for row in rows {
            let sql = if *table == "audit_events" {
                "INSERT INTO hivepost_platform.audit_events OVERRIDING SYSTEM VALUE \
                     SELECT * FROM jsonb_populate_record(NULL::hivepost_platform.audit_events, $1::jsonb)"
                        .to_string()
            } else {
                format!(
                        "INSERT INTO hivepost_platform.{table} SELECT * FROM jsonb_populate_record(NULL::hivepost_platform.{table}, $1::jsonb)"
                    )
            };
            tx.execute(&sql, &[row])
                .await
                .map_err(|error| pg_error(config, "导入平台表数据失败", error))?;
        }
    }
    if let Some(app_data) = app_data {
        if !app_data.apps.is_empty() {
            let server_rows = payload_table(payload, "server_apps")?;
            let migration_rows = payload_table(payload, "server_app_migrations")?;
            for app in &app_data.apps {
                let schema = app_schema_name(&app.app_id)
                    .map_err(|_| err("server-backup.corrupt", "应用 id 非法"))?;
                let existing_schema: bool = tx
                    .query_one("SELECT to_regnamespace($1) IS NOT NULL", &[&schema])
                    .await
                    .map_err(|error| pg_error(config, "检查应用 schema 失败", error))?
                    .get(0);
                if existing_schema {
                    return Err(err(
                        "server-backup.target-not-empty",
                        "目标数据库已存在同名应用 schema",
                    ));
                }
                let server_row = server_rows
                    .iter()
                    .find(|row| {
                        row.get("app_id").and_then(Value::as_str) == Some(app.app_id.as_str())
                    })
                    .ok_or_else(|| err("server-backup.corrupt", "应用数据缺少对应安装记录"))?;
                let manifest_json = row_string(server_row, "manifest_json", "应用安装行")?;
                let manifest = parse_app_manifest_shape(manifest_json.as_bytes())
                    .map_err(|_| err("server-backup.corrupt", "应用清单不可解析"))?;
                let collections: Vec<String> = manifest
                    .collections
                    .iter()
                    .map(|collection| collection.name.clone())
                    .collect();
                tx.batch_execute(&format!("CREATE SCHEMA {}", quote_pg_ident(&schema)))
                    .await
                    .map_err(|error| pg_error(config, "创建应用 schema 失败", error))?;
                let mut app_migrations: Vec<&Value> = migration_rows
                    .iter()
                    .filter(|row| {
                        row.get("app_id").and_then(Value::as_str) == Some(app.app_id.as_str())
                    })
                    .collect();
                app_migrations
                    .sort_by_key(|row| row.get("version").and_then(Value::as_i64).unwrap_or(0));
                for migration in app_migrations {
                    let sql_text = migration
                        .get("sql_text")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err("server-backup.corrupt", "应用迁移记录缺少 sql_text"))?;
                    super::apps::migrator::validate_app_migration_sql(
                        sql_text,
                        &schema,
                        &collections,
                    )
                    .map_err(|_| err("server-backup.corrupt", "应用迁移 SQL 未通过安全校验"))?;
                    tx.batch_execute(sql_text)
                        .await
                        .map_err(|error| pg_error(config, "重放应用迁移失败", error))?;
                }
                super::apps::migrator::apply_app_rls_policies(tx, &schema, &collections)
                    .await
                    .map_err(|_| err("app.migration", "应用表 RLS 策略创建失败"))?;
                super::apps::migrator::validate_app_schema_for_manifest(tx, &schema, &manifest)
                    .await
                    .map_err(|_| err("app.migration", "应用 schema 结构或 RLS 校验失败"))?;
                for collection in &manifest.collections {
                    let rows = app
                        .collections
                        .get(&collection.name)
                        .ok_or_else(|| err("server-backup.corrupt", "应用数据集合缺失"))?;
                    let insert_sql = format!(
                            "INSERT INTO {}.{} SELECT * FROM jsonb_populate_record(NULL::{}.{}, $1::jsonb)",
                            quote_pg_ident(&schema),
                            quote_pg_ident(&collection.name),
                            quote_pg_ident(&schema),
                            quote_pg_ident(&collection.name)
                        );
                    for row in rows {
                        tx.execute(insert_sql.as_str(), &[row])
                            .await
                            .map_err(|error| pg_error(config, "恢复应用数据行失败", error))?;
                    }
                }
            }
        }
    }
    tx.query_one(
        "SELECT setval(pg_get_serial_sequence('hivepost_platform.audit_events', 'id'), \
             COALESCE((SELECT MAX(id) FROM hivepost_platform.audit_events), 0) + 1, false)",
        &[],
    )
    .await
    .map_err(|error| pg_error(config, "恢复审计序列表失败", error))?;
    Ok(())
}

/* -------------------- 宿主内部回滚点数据库快照（升级回滚用，不面向用户备份） -------------------- */

const ROLLBACK_DB_FORMAT: &str = "hivepost-rollback-db";
const ROLLBACK_DB_FORMAT_VERSION: u32 = 1;

/// 回滚点数据库快照摘要（表行数 + schema 版本）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PlatformSnapshotSummary {
    pub schema_version: i32,
    pub tables: BTreeMap<String, usize>,
    pub rows: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RollbackDbSnapshot {
    format: String,
    format_version: u32,
    payload: PlatformPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_data: Option<AppDataPayload>,
}

impl RollbackDbSnapshot {
    fn summary(&self) -> PlatformSnapshotSummary {
        PlatformSnapshotSummary {
            schema_version: self.payload.schema_version,
            tables: self
                .payload
                .tables
                .iter()
                .map(|(name, rows)| (name.clone(), rows.len()))
                .collect(),
            rows: self
                .payload
                .tables
                .values()
                .map(|rows| rows.len() as u64)
                .sum(),
        }
    }
}

/// 回滚点数据库逻辑快照导出（复用整实例备份的平台表 + 应用数据闭包导出；不含扩展密钥）。
/// 返回明文 JSON 字节与摘要；压缩/加密由回滚点模块负责。
pub(crate) async fn export_platform_snapshot(
    database_url: &str,
    data_dir: &Path,
) -> Result<(Vec<u8>, PlatformSnapshotSummary), PlatformError> {
    let config = DatabaseConfig::parse(database_url).map_err(|error| {
        err(
            "rollback.config",
            format!("数据库连接配置非法：{}", error.message),
        )
    })?;
    let (payload, app_data) = export_platform(&config, PlatformExtras::default(), data_dir).await?;
    validate_platform_payload(&payload)?;
    let snapshot = RollbackDbSnapshot {
        format: ROLLBACK_DB_FORMAT.to_string(),
        format_version: ROLLBACK_DB_FORMAT_VERSION,
        payload,
        app_data,
    };
    let summary = snapshot.summary();
    let bytes = serde_json::to_vec(&snapshot)
        .map_err(|_| err("rollback.corrupt", "序列化数据库快照失败"))?;
    Ok((bytes, summary))
}

fn parse_rollback_snapshot(snapshot_bytes: &[u8]) -> Result<RollbackDbSnapshot, PlatformError> {
    let snapshot: RollbackDbSnapshot = serde_json::from_slice(snapshot_bytes)
        .map_err(|_| err("rollback.corrupt", "数据库快照结构非法或含未知字段"))?;
    if snapshot.format != ROLLBACK_DB_FORMAT
        || snapshot.format_version != ROLLBACK_DB_FORMAT_VERSION
    {
        return Err(err("rollback.corrupt", "数据库快照格式或版本不受支持"));
    }
    validate_platform_payload(&snapshot.payload)?;
    check_restore_module_support(&snapshot.payload, snapshot.app_data.as_ref())?;
    Ok(snapshot)
}

/// 只校验数据库快照结构（不解密、不连库），供回滚点校验端点先行判定。
pub(crate) fn validate_platform_snapshot(
    snapshot_bytes: &[u8],
) -> Result<PlatformSnapshotSummary, PlatformError> {
    parse_rollback_snapshot(snapshot_bytes).map(|snapshot| snapshot.summary())
}

/// 回滚点数据库恢复：校验快照 → 单事务删除当前平台 schema 与全部应用 schema →
/// 按快照重建并导入数据；任一步失败整事务回滚，不会留下半恢复的数据库。
pub(crate) async fn restore_platform_snapshot(
    database_url: &str,
    snapshot_bytes: &[u8],
) -> Result<PlatformSnapshotSummary, PlatformError> {
    let snapshot = parse_rollback_snapshot(snapshot_bytes)?;
    let config = DatabaseConfig::parse(database_url).map_err(|error| {
        err(
            "rollback.config",
            format!("数据库连接配置非法：{}", error.message),
        )
    })?;
    let mut client = connect_verified(&config).await?;
    let tx = client
        .transaction()
        .await
        .map_err(|error| pg_error(&config, "开启平台回滚事务失败", error))?;
    let outcome: Result<(), PlatformError> = async {
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
            .await
            .map_err(|error| pg_error(&config, "获取平台回滚锁失败", error))?;
        DbScope::Maintenance
            .apply(&tx)
            .await
            .map_err(|error| pg_error(&config, "设置平台回滚作用域失败", error))?;
        tx.batch_execute("DROP SCHEMA IF EXISTS hivepost_platform CASCADE")
            .await
            .map_err(|error| pg_error(&config, "清理平台 schema 失败", error))?;
        let app_schemas: Vec<String> = tx
            .query(
                "SELECT nspname::text FROM pg_namespace WHERE nspname LIKE 'hivepost_app_%'",
                &[],
            )
            .await
            .map_err(|error| pg_error(&config, "读取应用 schema 列表失败", error))?
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        for schema in app_schemas {
            if !schema
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(err("rollback.db", "应用 schema 名称非法"));
            }
            tx.batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {} CASCADE",
                quote_pg_ident(&schema)
            ))
            .await
            .map_err(|error| pg_error(&config, "清理应用 schema 失败", error))?;
        }
        import_platform_payload_in_tx(&tx, &snapshot.payload, snapshot.app_data.as_ref(), &config)
            .await
    }
    .await;
    match outcome {
        Ok(()) => tx
            .commit()
            .await
            .map_err(|error| pg_error(&config, "提交平台回滚事务失败", error))?,
        Err(error) => {
            let _ = tx.rollback().await;
            return Err(error);
        }
    }
    Ok(snapshot.summary())
}

async fn drop_platform_schema(client: &Client, config: &DatabaseConfig) {
    let _ = client
        .batch_execute("DROP SCHEMA IF EXISTS hivepost_platform CASCADE")
        .await;
    let _ = config;
}

/// 干净主机恢复：校验并解密 → 内核恢复到暂存目录并验证 → 目标数据目录与 PG 必须为空 →
/// 单事务重建平台 schema 并导入数据 → 原子移动暂存目录。失败不污染目标。
pub async fn restore_backup(
    opts: RestoreBackupOptions<'_>,
) -> Result<RestoreReport, PlatformError> {
    if opts.password.is_empty() {
        return Err(err("server-backup.config", "恢复口令不能为空"));
    }
    let decrypted = load_and_verify_package(opts.backup_dir, opts.password)?;
    check_restore_module_support(&decrypted.payload, decrypted.app_data.as_ref())?;
    let workspace_objects =
        verify_workspace_object_closure(opts.backup_dir, &decrypted.payload, None)?;
    if opts.publisher_registry_out.is_some()
        && decrypted.payload.extras.publisher_registry.is_none()
    {
        return Err(err(
            "server-backup.missing-registry",
            "备份不含发布者信任根，无法恢复到指定路径",
        ));
    }
    if let Some(out) = opts.publisher_registry_out {
        if out.exists() {
            return Err(err(
                "server-backup.target-exists",
                "发布者信任根恢复目标已存在，拒绝覆盖",
            ));
        }
    }
    if opts.data_dir.as_os_str().is_empty() || opts.data_dir.file_name().is_none() {
        return Err(err("server-backup.config", "恢复目标数据目录非法"));
    }
    let data_dir_existed = ensure_empty_or_missing_dir(opts.data_dir)?;
    let config = DatabaseConfig::parse(opts.database_url).map_err(|error| {
        err(
            "server-backup.config",
            format!("数据库连接配置非法：{}", error.message),
        )
    })?;
    let mut client = connect_verified(&config).await?;
    let schema_exists: bool = client
        .query_one(
            "SELECT to_regnamespace('hivepost_platform') IS NOT NULL",
            &[],
        )
        .await
        .map_err(|error| pg_error(&config, "检查目标数据库状态失败", error))?
        .get(0);
    if schema_exists {
        return Err(err(
            "server-backup.target-not-empty",
            "目标数据库已存在 hivepost_platform schema，恢复要求全新空库",
        ));
    }

    let data_parent = opts
        .data_dir
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(data_parent)
        .map_err(|e| err("server-backup.io", format!("创建恢复目标父目录失败：{e}")))?;
    let data_name = opts
        .data_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("data");
    let staging_root = unique_sibling(data_parent, data_name, "restore");
    create_private_dir(&staging_root)?;
    let staging_data = staging_root.join("data");
    let host_key_for_profile = decrypted
        .payload
        .extras
        .host_platform_key
        .clone()
        .or_else(|| opts.host_platform_key.map(str::to_string))
        .map(|raw| normalize_hex_key(&raw))
        .transpose()?
        .unwrap_or_else(|| "00".repeat(32));
    let kernel_package = opts.backup_dir.join(KERNEL_BACKUP_FILE);

    let kernel_result = (|| -> Result<(BackupRestore, BackupFileSummary), PlatformError> {
        let kernel = Kernel::new(
            staging_data.clone(),
            opts.plugins_dir.to_path_buf(),
            backup_host_profile(&host_key_for_profile),
        )
        .map_err(|error| map_kernel_error("准备恢复内核失败", error))?;
        let mut kernel = crate::ext::product().configure_kernel(kernel);
        let inputs = BackupUnlockInputs {
            password: Some(opts.password),
            ..Default::default()
        };
        let outcome = kernel
            .backup_restore_from_file(&kernel_package, &inputs)
            .map_err(|error| map_kernel_error("内核备份恢复失败", error))?;
        drop(kernel);
        let summary = kernel_backup::inspect_backup_package_with_domains(
            &decrypted.kernel_bytes,
            &crate::ext::product().backup_domains(),
        )
        .map_err(|error| map_kernel_error("内核备份结构校验失败", error))?;
        if outcome.fact_count as u64 != decrypted.manifest.kernel.fact_count
            || outcome.vault_seq != decrypted.manifest.kernel.vault_seq
        {
            return Err(err("server-backup.corrupt", "内核恢复结果与清单不一致"));
        }
        Ok((
            BackupRestore {
                format: outcome.format,
                vault_seq: outcome.vault_seq,
                fact_count: outcome.fact_count,
                restored_files: outcome.restored_files,
                bytes: outcome.bytes,
            },
            summary,
        ))
    })();
    let (restored_kernel, kernel_summary) = match kernel_result {
        Ok(value) => value,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging_root);
            return Err(error);
        }
    };

    if let Err(error) =
        copy_backup_workspace_objects(opts.backup_dir, &decrypted.payload, &staging_data)
    {
        let _ = fs::remove_dir_all(&staging_root);
        return Err(error);
    }

    if let Err(error) = copy_backup_media_files(opts.backup_dir, &decrypted.payload, &staging_data)
    {
        let _ = fs::remove_dir_all(&staging_root);
        return Err(error);
    }

    if let Err(error) = write_app_snapshots_to_dir(
        decrypted.app_data.as_ref(),
        &staging_data,
        "server-backup.corrupt",
    ) {
        let _ = fs::remove_dir_all(&staging_root);
        return Err(error);
    }

    if let Some(key) = decrypted.payload.extras.host_platform_key.as_deref() {
        let key_path = staging_data.join("host").join("platform-hsm.key");
        if let Err(error) = create_private_dir(staging_data.join("host").as_path())
            .and_then(|_| write_private_bytes(&key_path, format!("{key}\n").as_bytes()))
        {
            let _ = fs::remove_dir_all(&staging_root);
            return Err(error);
        }
    }

    if let Err(error) = import_platform_payload(
        &mut client,
        &decrypted.payload,
        decrypted.app_data.as_ref(),
        &config,
    )
    .await
    {
        let _ = fs::remove_dir_all(&staging_root);
        return Err(error);
    }
    // 恢复保持导入备份自身的 schema 版本（旧 v1/v2 备份保留其 schema，不在此处续迁）；
    // 后续新程序启动时按版本化迁移继续升级到当前 schema（ADR 0109 §8.1）。

    let mut moved = false;
    let move_result = (|| -> Result<(), PlatformError> {
        if data_dir_existed {
            fs::remove_dir(opts.data_dir)
                .map_err(|e| err("server-backup.io", format!("清理空目标目录失败：{e}")))?;
        }
        fs::rename(&staging_data, opts.data_dir)
            .map_err(|e| err("server-backup.io", format!("提交恢复数据目录失败：{e}")))?;
        moved = true;
        if let (Some(out), Some(registry)) = (
            opts.publisher_registry_out,
            decrypted.payload.extras.publisher_registry.as_deref(),
        ) {
            write_private_bytes(out, registry.as_bytes())?;
        }
        Ok(())
    })();
    if let Err(error) = move_result {
        if moved {
            let _ = fs::remove_dir_all(opts.data_dir);
        }
        drop_platform_schema(&client, &config).await;
        let _ = fs::remove_dir_all(&staging_root);
        return Err(error);
    }
    let _ = fs::remove_dir_all(&staging_root);

    let tables = decrypted
        .payload
        .tables
        .iter()
        .map(|(name, rows)| (name.clone(), rows.len()))
        .collect();
    Ok(RestoreReport {
        format: decrypted.manifest.format.clone(),
        format_version: decrypted.manifest.format_version,
        created_at_ms: decrypted.manifest.created_at_ms,
        kernel: VerifiedKernelReport {
            bytes: decrypted.manifest.kernel.bytes,
            sha256: decrypted.manifest.kernel.sha256.clone(),
            format: kernel_summary.format,
            format_version: kernel_summary.format_version,
            closure: kernel_summary.closure,
            vault_seq: restored_kernel.vault_seq,
            fact_count: restored_kernel.fact_count,
            entry_count: kernel_summary.entry_count,
            restored_files: restored_kernel.restored_files.len(),
        },
        platform: VerifiedPlatformReport {
            bytes: decrypted.manifest.platform.bytes,
            sha256: decrypted.manifest.platform.sha256.clone(),
            schema_version: decrypted.payload.schema_version,
            tables,
            includes: decrypted.manifest.includes.clone(),
        },
        workspace_objects,
        app_data: app_data_summary(decrypted.app_data.as_ref()),
        media: media_report(decrypted.manifest.media.as_ref()),
        data_dir: opts.data_dir.display().to_string(),
        publisher_registry_restored: opts.publisher_registry_out.is_some(),
        host_platform_key_restored: decrypted.payload.extras.host_platform_key.is_some(),
    })
}

/// 站点目录模式原地恢复参数（已安装站点：`<site>/config/hivepost.json` + `<site>/data` +
/// `<site>/plugins` + `<site>/backups`）。要求先停服；`config/`、`themes/`、`plugins/`、`apps/`、
/// `backups/`、`logs/` 保留，只替换 `data/` 与数据库里的平台/应用 schema。
pub struct SiteRestoreOptions<'a> {
    pub backup_dir: &'a Path,
    pub site_dir: &'a Path,
    /// 覆盖站点配置里的 `databaseUrl`；`None` 时从 `<site>/config/hivepost.json` 读取。
    pub database_url: Option<&'a str>,
    pub password: &'a str,
    pub publisher_registry: Option<&'a Path>,
    pub publisher_registry_out: Option<&'a Path>,
    pub host_platform_key: Option<&'a str>,
    /// 跳过恢复前安全备份（不推荐：失败时无法自动回滚数据库）。
    pub skip_pre_restore_backup: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteRestoreReport {
    pub format: String,
    pub format_version: u32,
    pub created_at_ms: u64,
    pub schema_version: i32,
    pub fact_count: usize,
    pub restored_files: usize,
    pub tables: BTreeMap<String, usize>,
    pub data_dir: String,
    /// 恢复前自动创建的安全备份目录名（`backups/` 下）；跳过时为 `None`。
    pub safety_backup: Option<String>,
    /// 恢复前的旧数据目录已清理。
    pub previous_data_removed: bool,
    /// 已清除控制台写入的恢复计划。
    pub restore_plan_cleared: bool,
}

/// 清理恢复目标库里的平台 schema 与全部应用 schema（仅 `hivepost_platform` 与 `hivepost_app_*`）。
/// 设置 `lock_timeout`：站点仍在运行时尽快失败并提示先停服。
async fn drop_restore_target_schemas(database_url: &str) -> Result<(), PlatformError> {
    let config = DatabaseConfig::parse(database_url).map_err(|error| {
        err(
            "server-backup.config",
            format!("数据库连接配置非法：{}", error.message),
        )
    })?;
    let client = connect_verified(&config).await?;
    client
        .batch_execute("SET lock_timeout = '5s'")
        .await
        .map_err(|error| pg_error(&config, "设置数据库锁超时失败", error))?;
    let rows = client
        .query(
            "SELECT nspname FROM pg_namespace \
             WHERE nspname = 'hivepost_platform' OR nspname LIKE 'hivepost\\_app\\_%'",
            &[],
        )
        .await
        .map_err(|error| pg_error(&config, "查询待清理的旧 schema 失败", error))?;
    for row in rows {
        let schema: String = row.get(0);
        if schema != "hivepost_platform" && !schema.starts_with("hivepost_app_") {
            continue;
        }
        client
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {} CASCADE",
                quote_pg_ident(&schema)
            ))
            .await
            .map_err(|error| {
                pg_error(
                    &config,
                    &format!("清理旧 schema {schema} 失败（站点是否仍在运行？请先停止服务）"),
                    error,
                )
            })?;
    }
    Ok(())
}

/// 恢复失败后的自动回滚：优先从恢复前安全备份恢复数据库与 data/；没有安全备份时只放回原
/// 数据目录并明确说明数据库可能需要人工恢复。
async fn rollback_site_restore(
    data_dir: &Path,
    pre_restore_data: &Path,
    safety_dir: Option<&Path>,
    database_url: &str,
    plugins_dir: &Path,
    password: &str,
    host_platform_key: Option<&str>,
) -> Result<(), String> {
    if data_dir.exists() {
        let _ = fs::remove_dir_all(data_dir);
    }
    if let Some(safety_dir) = safety_dir {
        let rollback: Result<(), PlatformError> = async {
            drop_restore_target_schemas(database_url).await?;
            restore_backup(RestoreBackupOptions {
                backup_dir: safety_dir,
                data_dir,
                plugins_dir,
                database_url,
                password,
                publisher_registry_out: None,
                host_platform_key,
            })
            .await
            .map(|_| ())
        }
        .await;
        match rollback {
            Ok(()) => {
                let _ = fs::remove_dir_all(pre_restore_data);
                return Ok(());
            }
            Err(error) => {
                // 安全备份回滚也失败：把原数据目录放回原位，保留安全备份与备份源供人工处理。
                let _ = fs::rename(pre_restore_data, data_dir);
                return Err(format!(
                    "从恢复前安全备份自动回滚失败（{}：{}）；原数据目录已保留在 {}，安全备份保留在 {}，数据库可能需要人工恢复",
                    error.code,
                    error.message,
                    pre_restore_data.display(),
                    safety_dir.display()
                ));
            }
        }
    }
    match fs::rename(pre_restore_data, data_dir) {
        Ok(()) => Err(format!(
            "未创建恢复前安全备份（跳过安全备份），原数据目录已放回 {}，但数据库 schema 可能已被清空，请从其他备份人工恢复",
            data_dir.display()
        )),
        Err(error) => Err(format!(
            "原数据目录放回失败：{error}；原数据保留在 {}",
            pre_restore_data.display()
        )),
    }
}

/// 站点目录原地恢复（覆盖升级式的整站恢复）：
/// 1. 只读完整校验备份（口令错误/备份损坏时不动任何现有数据）；
/// 2. 用同一口令创建恢复前安全备份（`backups/pre-restore-<ms>`，可用 `skip_pre_restore_backup` 跳过）；
/// 3. 移开 `<site>/data`，清理目标库的平台/应用 schema，复用 [`restore_backup`] 导入备份；
/// 4. 成功后清理旧数据目录与恢复计划；失败时从安全备份自动回滚。
///
/// 恢复的是备份里的 `data/` 与数据库内容；`config/hivepost.json`、`themes/`、`plugins/`、`apps/`、
/// `backups/`、`logs/` 保持不动。恢复后站点版本/数据库 schema 版本跟随备份，下次启动由
/// `site_upgrade` 与平台迁移自动续迁（备份比当前程序新时按既有规则 fail-closed）。
pub async fn restore_site_backup(
    opts: SiteRestoreOptions<'_>,
) -> Result<SiteRestoreReport, PlatformError> {
    if opts.password.is_empty() {
        return Err(err("server-backup.config", "恢复口令不能为空"));
    }
    let site_dir = opts.site_dir;
    let data_dir = site_dir.join("data");
    if !site_dir.is_dir() {
        return Err(err(
            "server-backup.config",
            format!("站点目录不存在：{}", site_dir.display()),
        ));
    }
    if !data_dir.is_dir() {
        return Err(err(
            "server-backup.config",
            format!(
                "站点数据目录不存在（站点未安装或不是站点目录）：{}",
                data_dir.display()
            ),
        ));
    }
    let backup_dir = opts.backup_dir;
    if !backup_dir
        .join(super::site_backup::BACKUP_MANIFEST_FILE)
        .is_file()
    {
        return Err(err(
            "server-backup.config",
            "恢复源不是合法备份目录（缺少 manifest.json）",
        ));
    }
    if let (Ok(canonical_backup), Ok(canonical_data)) =
        (fs::canonicalize(backup_dir), fs::canonicalize(&data_dir))
    {
        if canonical_backup.starts_with(&canonical_data) {
            return Err(err(
                "server-backup.config",
                "恢复源不能位于站点 data/ 目录内（会被恢复过程替换）",
            ));
        }
    }
    let database_url = match opts
        .database_url
        .map(str::trim)
        .filter(|url| !url.is_empty())
    {
        Some(url) => url.to_string(),
        None => {
            let layout = hivepost_host::site::SiteLayout::new(site_dir.to_path_buf());
            let config = hivepost_host::site::SiteConfig::load(&layout)
                .map_err(|error| {
                    err(
                        "server-backup.config",
                        format!("读取站点配置失败：{error}"),
                    )
                })?
                .ok_or_else(|| {
                    err(
                        "server-backup.config",
                        "站点尚未安装（缺少 config/hivepost.json）：请用 --database-url 指定数据库连接串",
                    )
                })?;
            config.database_url.trim().to_string()
        }
    };
    if database_url.is_empty() {
        return Err(err("server-backup.config", "数据库连接串为空"));
    }
    let plugins_dir = if site_dir.join("plugins").is_dir() {
        site_dir.join("plugins")
    } else {
        crate::ext::default_plugin_sources()
    };

    // 1) 只读校验：口令错误/备份损坏在触碰任何现有数据前失败。
    verify_backup(backup_dir, opts.password)?;

    // 2) 恢复前安全备份（同口令：需与当前站点保险柜口令一致）。
    let stamp = now_ms();
    let safety_backup: Option<String> = if opts.skip_pre_restore_backup {
        None
    } else {
        let backups_dir = site_dir.join("backups");
        let mut name = format!("pre-restore-{stamp}");
        let mut attempt = 0u32;
        while backups_dir.join(&name).exists() {
            attempt += 1;
            if attempt > 100 {
                return Err(err(
                    "server-backup.io",
                    "无法分配恢复前安全备份目录名，请稍后重试",
                ));
            }
            name = format!("pre-restore-{stamp}-{attempt}");
        }
        let out_dir = backups_dir.join(&name);
        create_backup(CreateBackupOptions {
            data_dir: &data_dir,
            plugins_dir: &plugins_dir,
            publisher_registry: opts.publisher_registry,
            database_url: &database_url,
            password: opts.password,
            out_dir: &out_dir,
            host_platform_key: opts.host_platform_key,
        })
        .await
        .map_err(|error| {
            err(
                error.code,
                format!(
                    "恢复前安全备份失败（现有数据未改动；确认当前站点保险柜口令与恢复口令一致，或用 --skip-pre-restore-backup 跳过）：{}",
                    error.message
                ),
            )
        })?;
        Some(name)
    };

    // 3) 移开现有数据目录（同目录改名，失败即中止且未触碰数据库）。
    let mut pre_restore_data = site_dir.join(format!("data.pre-restore-{stamp}"));
    let mut attempt = 0u32;
    while pre_restore_data.exists() {
        attempt += 1;
        if attempt > 100 {
            return Err(err(
                "server-backup.io",
                "无法分配恢复暂存数据目录名，请稍后重试",
            ));
        }
        pre_restore_data = site_dir.join(format!("data.pre-restore-{stamp}-{attempt}"));
    }
    fs::rename(&data_dir, &pre_restore_data).map_err(|error| {
        err(
            "server-backup.io",
            format!("移开现有数据目录失败（请先停止站点服务并确认文件未被占用）：{error}"),
        )
    })?;

    // 4) 清空目标库 schema 并导入备份；失败则自动回滚。
    let attempt_result: Result<RestoreReport, PlatformError> = async {
        drop_restore_target_schemas(&database_url).await?;
        restore_backup(RestoreBackupOptions {
            backup_dir,
            data_dir: &data_dir,
            plugins_dir: &plugins_dir,
            database_url: &database_url,
            password: opts.password,
            publisher_registry_out: opts.publisher_registry_out,
            host_platform_key: opts.host_platform_key,
        })
        .await
    }
    .await;

    match attempt_result {
        Ok(report) => {
            let _ = fs::remove_dir_all(&pre_restore_data);
            let restore_plan_cleared = super::site_backup::clear_restore_plan(&data_dir);
            Ok(SiteRestoreReport {
                format: report.format,
                format_version: report.format_version,
                created_at_ms: report.created_at_ms,
                schema_version: report.platform.schema_version,
                fact_count: report.kernel.fact_count,
                restored_files: report.kernel.restored_files,
                tables: report.platform.tables,
                data_dir: report.data_dir,
                safety_backup,
                previous_data_removed: true,
                restore_plan_cleared,
            })
        }
        Err(error) => {
            let safety_dir = safety_backup
                .as_ref()
                .map(|name| site_dir.join("backups").join(name));
            let rollback = rollback_site_restore(
                &data_dir,
                &pre_restore_data,
                safety_dir.as_deref(),
                &database_url,
                &plugins_dir,
                opts.password,
                opts.host_platform_key,
            )
            .await;
            let detail = match &rollback {
                Ok(()) => format!(
                    "已从恢复前安全备份自动回滚，站点保持恢复前状态（安全备份：backups/{}）",
                    safety_backup.as_deref().unwrap_or("pre-restore-*")
                ),
                Err(message) => message.clone(),
            };
            Err(err(
                "server-backup.site-restore",
                format!(
                    "站点恢复失败（{}：{}）；{}",
                    error.code, error.message, detail
                ),
            ))
        }
    }
}

fn row_i64(row: &Value, field: &str, context: &str) -> Result<i64, PlatformError> {
    row.get(field).and_then(Value::as_i64).ok_or_else(|| {
        err(
            "server-backup.corrupt",
            format!("{context}缺少或非法字段 {field}"),
        )
    })
}

fn payload_table<'a>(
    payload: &'a PlatformPayload,
    table: &str,
) -> Result<&'a [Value], PlatformError> {
    payload
        .tables
        .get(table)
        .map(Vec::as_slice)
        .ok_or_else(|| err("server-backup.corrupt", format!("平台备份缺少表 {table}")))
}

fn rows_for_workspace(
    payload: &PlatformPayload,
    table: &str,
    workspace_id: &str,
) -> Result<Vec<Value>, PlatformError> {
    let mut rows = Vec::new();
    for row in payload_table(payload, table)? {
        if row.get("workspace_id").and_then(Value::as_str) == Some(workspace_id) {
            rows.push(row.clone());
        }
    }
    Ok(rows)
}

fn workspace_role_valid(role: &str) -> bool {
    matches!(
        role,
        "workspace_owner" | "workspace_admin" | "workspace_editor" | "workspace_viewer"
    )
}

/// 单工作区恢复的目录链跃迁校验：标准 `verify_directory_chain` 之外，额外接受
/// `steady -> pending (reason=recovery)` 恢复准入目录（风险 3a）：须由恢复新设备签名、
/// 该签名者不在前序目录中而在新目录中为 active Owner/Admin 设备，版本/前序哈希/epoch
/// 严格连续、rotation 发起设备与签名设备一致且 targetEpoch=keyEpoch+1。
fn verify_restore_directory_chain(
    previous: Option<&hivepost_core::workspace_vault::WorkspaceDirectory>,
    candidate: &hivepost_core::workspace_vault::WorkspaceDirectory,
) -> Result<(), ()> {
    let recovery_transition = previous.is_some_and(|previous| {
        previous.rotation_state == "steady"
            && candidate.rotation_state == "pending"
            && candidate
                .rotation
                .as_ref()
                .is_some_and(|rotation| rotation.reason == "recovery")
    });
    if !recovery_transition {
        return verify_directory_chain(previous, candidate).map_err(|_| ());
    }
    let previous = previous.expect("recovery transition has previous directory");
    candidate.verify_signature().map_err(|_| ())?;
    let previous_sha = previous.directory_sha256().map_err(|_| ())?;
    let rotation = candidate.rotation.as_ref().ok_or(())?;
    if candidate.workspace_id != previous.workspace_id
        || candidate.version != previous.version.saturating_add(1)
        || candidate.previous_sha256.as_deref() != Some(previous_sha.as_str())
        || candidate.key_epoch != previous.key_epoch
        || candidate.signer_device_id != rotation.initiated_by_device_id
        || rotation.target_epoch != candidate.key_epoch.saturating_add(1)
    {
        return Err(());
    }
    if previous.device_entry(&candidate.signer_device_id).is_some() {
        return Err(());
    }
    let Some((signer_member, _)) = candidate.device_entry(&candidate.signer_device_id) else {
        return Err(());
    };
    if !matches!(
        signer_member.role.as_str(),
        "workspace_owner" | "workspace_admin"
    ) {
        return Err(());
    }
    Ok(())
}

struct SingleWorkspaceAppPlan {
    app_id: String,
    artifact_sha256: String,
    manifest: super::apps::manifest::AppManifest,
    server_app_row: Value,
    migrations: Vec<Value>,
    rows: Vec<(String, Vec<Value>)>,
    package_files: BTreeMap<String, Vec<u8>>,
}

struct SingleWorkspacePlan {
    workspace_id: String,
    schema_version: i32,
    workspace_row: Value,
    accounts: Vec<Value>,
    account_roots: Vec<Value>,
    account_devices: Vec<Value>,
    child_tables: Vec<(&'static str, Vec<Value>)>,
    workspace_apps: Vec<Value>,
    apps: Vec<SingleWorkspaceAppPlan>,
    audit_events: Vec<Value>,
    schema_migrations: Vec<Value>,
}

fn plan_single_workspace_restore(
    payload: &PlatformPayload,
    app_data: Option<&AppDataPayload>,
    workspace_id: &str,
) -> Result<SingleWorkspacePlan, PlatformError> {
    if payload.schema_version != PLATFORM_SCHEMA_VERSION {
        return Err(err(
            "server-backup.unsupported",
            "单工作区恢复要求备份与当前程序的平台 schema 版本一致",
        ));
    }
    if !is_safe_workspace_id(workspace_id) {
        return Err(err(
            "server-backup.workspace-not-found",
            "备份中不存在指定工作区",
        ));
    }
    let workspace_row = payload_table(payload, "workspaces")?
        .iter()
        .find(|row| row.get("id").and_then(Value::as_str) == Some(workspace_id))
        .cloned()
        .ok_or_else(|| {
            err(
                "server-backup.workspace-not-found",
                "备份中不存在指定工作区",
            )
        })?;
    if row_string(&workspace_row, "vault_mode", "工作区行")? != "workspace_e2ee" {
        return Err(err(
            "server-backup.unsupported",
            "单工作区恢复仅支持 workspace_e2ee 工作区",
        ));
    }
    if row_string(&workspace_row, "status", "工作区行")? == "deleted" {
        return Err(err(
            "server-backup.corrupt",
            "已删除工作区墓碑不支持单工作区恢复",
        ));
    }
    let directory_version = row_i64(&workspace_row, "directory_version", "工作区行")?;
    if directory_version <= 0 {
        return Err(err(
            "server-backup.corrupt",
            "工作区尚未初始化目录，不能单工作区恢复",
        ));
    }
    let cached_directory_sha = row_string(&workspace_row, "directory_sha256", "工作区行")?;
    if cached_directory_sha.len() != 64 || !is_lower_hex(cached_directory_sha) {
        return Err(err("server-backup.corrupt", "工作区目录 head 摘要形状非法"));
    }
    let key_epoch = row_i64(&workspace_row, "key_epoch", "工作区行")?;
    if key_epoch < 1 {
        return Err(err("server-backup.corrupt", "工作区 key_epoch 非法"));
    }
    let rotation_state = row_string(&workspace_row, "rotation_state", "工作区行")?;
    if !matches!(rotation_state, "steady" | "pending") {
        return Err(err("server-backup.corrupt", "工作区轮换状态非法"));
    }

    let mut directory_rows = rows_for_workspace(payload, "workspace_directories", workspace_id)?;
    directory_rows.sort_by_key(|row| row.get("version").and_then(Value::as_i64).unwrap_or(0));
    if directory_rows.is_empty() {
        return Err(err("server-backup.corrupt", "工作区目录链为空"));
    }
    let mut directories = Vec::with_capacity(directory_rows.len());
    let mut previous: Option<hivepost_core::workspace_vault::WorkspaceDirectory> = None;
    for (index, row) in directory_rows.iter().enumerate() {
        let expected_version = (index as i64) + 1;
        if row_i64(row, "version", "目录行")? != expected_version {
            return Err(err("server-backup.corrupt", "工作区目录版本不连续"));
        }
        let document_json = row_string(row, "document_json", "目录行")?;
        let stored_sha = row_string(row, "directory_sha256", "目录行")?;
        if sha256_hex(document_json.as_bytes()) != stored_sha {
            return Err(err(
                "server-backup.corrupt",
                "工作区目录哈希与存储内容不一致",
            ));
        }
        let parsed = parse_workspace_directory(document_json.as_bytes())
            .map_err(|_| err("server-backup.corrupt", "工作区目录结构或签名形状非法"))?;
        if parsed
            .canonical_json()
            .map_err(|_| err("server-backup.corrupt", "工作区目录规范字节计算失败"))?
            != document_json.as_bytes()
        {
            return Err(err("server-backup.corrupt", "工作区目录不是规范 JSON 字节"));
        }
        if parsed.workspace_id != workspace_id
            || parsed.version != expected_version as u64
            || parsed.previous_sha256.as_deref()
                != row.get("previous_sha256").and_then(Value::as_str)
            || parsed.key_epoch != row_i64(row, "key_epoch", "目录行")? as u64
            || parsed.rotation_state != row_string(row, "rotation_state", "目录行")?
            || parsed.signer_device_id != row_string(row, "signer_device_id", "目录行")?
            || parsed.signature != row_string(row, "signature", "目录行")?
            || parsed
                .directory_sha256()
                .map_err(|_| err("server-backup.corrupt", "工作区目录摘要计算失败"))?
                != stored_sha
        {
            return Err(err("server-backup.corrupt", "工作区目录字段与存储行不一致"));
        }
        verify_restore_directory_chain(previous.as_ref(), &parsed)
            .map_err(|_| err("server-backup.corrupt", "工作区目录链签名或版本链校验失败"))?;
        previous = Some(parsed.clone());
        directories.push(parsed);
    }
    let head = directories
        .last()
        .ok_or_else(|| err("server-backup.corrupt", "工作区目录链为空"))?;
    if head.version as i64 != directory_version
        || head
            .directory_sha256()
            .map_err(|_| err("server-backup.corrupt", "工作区目录摘要计算失败"))?
            != cached_directory_sha
        || head.key_epoch as i64 != key_epoch
        || head.rotation_state != rotation_state
    {
        return Err(err(
            "server-backup.corrupt",
            "工作区目录 head 缓存与目录链不一致",
        ));
    }

    let epoch_rows = rows_for_workspace(payload, "workspace_key_epochs", workspace_id)?;
    let mut epochs: BTreeMap<i64, String> = BTreeMap::new();
    for row in &epoch_rows {
        let epoch = row_i64(row, "epoch", "密钥 epoch 行")?;
        let state = row_string(row, "state", "密钥 epoch 行")?;
        let version = row_i64(row, "directory_version", "密钥 epoch 行")?;
        if epoch < 1
            || version < 1
            || version > directory_version
            || !matches!(state, "pending" | "active" | "retired")
        {
            return Err(err("server-backup.corrupt", "工作区密钥 epoch 行非法"));
        }
        if epochs.insert(epoch, state.to_string()).is_some() {
            return Err(err("server-backup.corrupt", "工作区密钥 epoch 重复"));
        }
    }
    let max_epoch = key_epoch + i64::from(rotation_state == "pending");
    if !(1..=max_epoch).all(|epoch| epochs.contains_key(&epoch)) {
        return Err(err("server-backup.corrupt", "工作区密钥 epoch 不连续"));
    }
    let active_epochs: Vec<i64> = epochs
        .iter()
        .filter(|(_, state)| state.as_str() == "active")
        .map(|(epoch, _)| *epoch)
        .collect();
    if active_epochs != vec![key_epoch] {
        return Err(err(
            "server-backup.corrupt",
            "工作区活动 epoch 与工作区行不一致",
        ));
    }
    let pending_epochs: Vec<i64> = epochs
        .iter()
        .filter(|(_, state)| state.as_str() == "pending")
        .map(|(epoch, _)| *epoch)
        .collect();
    if rotation_state == "pending" {
        if pending_epochs != vec![key_epoch + 1] {
            return Err(err(
                "server-backup.corrupt",
                "工作区轮换 pending epoch 与目录状态不一致",
            ));
        }
    } else if !pending_epochs.is_empty() {
        return Err(err(
            "server-backup.corrupt",
            "steady 工作区不得存在 pending epoch",
        ));
    }

    let devices_all: BTreeMap<String, Value> = payload_table(payload, "account_devices")?
        .iter()
        .filter_map(|row| {
            row.get("device_id")
                .and_then(Value::as_str)
                .map(|id| (id.to_string(), row.clone()))
        })
        .collect();
    let accounts_all: BTreeMap<String, Value> = payload_table(payload, "accounts")?
        .iter()
        .filter_map(|row| {
            row.get("id")
                .and_then(Value::as_str)
                .map(|id| (id.to_string(), row.clone()))
        })
        .collect();

    let mut account_ids: BTreeSet<String> = BTreeSet::new();
    let mut device_ids: BTreeSet<String> = BTreeSet::new();
    if let Some(updated_by) = workspace_row.get("updated_by").and_then(Value::as_str) {
        account_ids.insert(updated_by.to_string());
    }
    let memberships = rows_for_workspace(payload, "workspace_memberships", workspace_id)?;
    let mut active_members = BTreeMap::new();
    for row in &memberships {
        let account_id = row_string(row, "account_id", "成员关系行")?;
        let role = row_string(row, "role_id", "成员关系行")?;
        if !workspace_role_valid(role) {
            return Err(err("server-backup.corrupt", "成员关系角色非法"));
        }
        account_ids.insert(account_id.to_string());
        for extra in ["granted_by", "removed_by"] {
            if let Some(account) = row.get(extra).and_then(Value::as_str) {
                account_ids.insert(account.to_string());
            }
        }
        if row_string(row, "status", "成员关系行")? == "active" {
            active_members.insert(account_id.to_string(), role.to_string());
        }
    }
    let directory_members: BTreeMap<String, String> = head
        .members
        .iter()
        .map(|member| (member.account_id.clone(), member.role.clone()))
        .collect();
    if active_members != directory_members {
        return Err(err(
            "server-backup.corrupt",
            "工作区成员关系与目录 head 成员不一致",
        ));
    }
    for member in &head.members {
        account_ids.insert(member.account_id.clone());
        for device in &member.devices {
            device_ids.insert(device.device_id.clone());
        }
    }

    let invitations = rows_for_workspace(payload, "workspace_invitations", workspace_id)?;
    for row in &invitations {
        for field in ["invitee_account_id", "invited_by"] {
            account_ids.insert(row_string(row, field, "邀请行")?.to_string());
        }
        if !workspace_role_valid(row_string(row, "role_id", "邀请行")?) {
            return Err(err("server-backup.corrupt", "邀请行角色非法"));
        }
        if let Some(device) = row.get("approved_by_device_id").and_then(Value::as_str) {
            device_ids.insert(device.to_string());
        }
    }

    let envelope_rows = rows_for_workspace(payload, "workspace_key_envelopes", workspace_id)?;
    let mut head_epoch_envelopes = 0usize;
    for row in &envelope_rows {
        let envelope_json = row_string(row, "envelope_json", "密钥信封行")?;
        if sha256_hex(envelope_json.as_bytes()) != row_string(row, "envelope_sha256", "密钥信封行")?
        {
            return Err(err("server-backup.corrupt", "密钥信封摘要与存储内容不一致"));
        }
        let envelope = parse_workspace_key_envelope(envelope_json.as_bytes())
            .map_err(|_| err("server-backup.corrupt", "密钥信封结构非法"))?;
        if envelope.workspace_id != workspace_id
            || envelope.envelope_id != row_string(row, "envelope_id", "密钥信封行")?
            || envelope.key_epoch != row_i64(row, "key_epoch", "密钥信封行")? as u64
            || envelope.member_id != row_string(row, "recipient_account_id", "密钥信封行")?
            || envelope.device_id != row_string(row, "recipient_device_id", "密钥信封行")?
            || envelope.recipient_key_agreement_public_key
                != row_string(row, "recipient_kex_public_key", "密钥信封行")?
            || envelope.sender_device_id != row_string(row, "sender_device_id", "密钥信封行")?
        {
            return Err(err("server-backup.corrupt", "密钥信封行与信封内容不一致"));
        }
        let sender = devices_all.get(&envelope.sender_device_id).ok_or_else(|| {
            err(
                "server-backup.corrupt",
                "密钥信封发送设备不在备份设备集合中",
            )
        })?;
        let sender_pub = row_string(sender, "sig_public_key", "设备行")?;
        envelope
            .verify_signature(sender_pub)
            .map_err(|_| err("server-backup.corrupt", "密钥信封签名校验失败"))?;
        let recipient = devices_all.get(&envelope.device_id).ok_or_else(|| {
            err(
                "server-backup.corrupt",
                "密钥信封收件设备不在备份设备集合中",
            )
        })?;
        if row_string(recipient, "account_id", "设备行")? != envelope.member_id
            || row_string(recipient, "kex_public_key", "设备行")?
                != envelope.recipient_key_agreement_public_key
        {
            return Err(err(
                "server-backup.corrupt",
                "密钥信封收件人与设备归属不一致",
            ));
        }
        let consistent = directories.iter().any(|directory| {
            let epoch_ok = directory.key_epoch == envelope.key_epoch
                || (directory.rotation_state == "pending"
                    && directory
                        .rotation
                        .as_ref()
                        .is_some_and(|rotation| rotation.target_epoch == envelope.key_epoch));
            if !epoch_ok {
                return false;
            }
            let recipient_ok = directory.members.iter().any(|member| {
                member.account_id == envelope.member_id
                    && member.devices.iter().any(|device| {
                        device.device_id == envelope.device_id
                            && device.kex_public_key == envelope.recipient_key_agreement_public_key
                    })
            });
            let sender_ok = directory.members.iter().any(|member| {
                matches!(member.role.as_str(), "workspace_owner" | "workspace_admin")
                    && member
                        .devices
                        .iter()
                        .any(|device| device.device_id == envelope.sender_device_id)
            });
            recipient_ok && sender_ok
        });
        // 恢复准入保留的历史 epoch 信封：由恢复新设备在 claim 时重封并上传，而新设备
        // 仅在 recovery pending 目录中入列（该目录 keyEpoch 仍为恢复前活动 epoch）。
        // 历史 epoch ≤ 目录 keyEpoch 时，允许由该目录的恢复新设备（签名/发起/发送者
        // 一致且在新目录中为 Owner/Admin）作为发送者与收件人完成一致性校验。
        let recovery_consistent = directories.iter().any(|directory| {
            if directory.rotation_state != "pending" {
                return false;
            }
            let Some(rotation) = directory.rotation.as_ref() else {
                return false;
            };
            if rotation.reason != "recovery"
                || envelope.key_epoch > directory.key_epoch
                || directory.signer_device_id != rotation.initiated_by_device_id
                || envelope.sender_device_id != rotation.initiated_by_device_id
            {
                return false;
            }
            let recipient_ok = directory.members.iter().any(|member| {
                member.account_id == envelope.member_id
                    && member.devices.iter().any(|device| {
                        device.device_id == envelope.device_id
                            && device.kex_public_key == envelope.recipient_key_agreement_public_key
                    })
            });
            let sender_ok = directory.members.iter().any(|member| {
                matches!(member.role.as_str(), "workspace_owner" | "workspace_admin")
                    && member
                        .devices
                        .iter()
                        .any(|device| device.device_id == envelope.sender_device_id)
            });
            recipient_ok && sender_ok
        });
        if !consistent && !recovery_consistent {
            return Err(err(
                "server-backup.corrupt",
                "密钥信封收件人或发送者与签名目录不一致",
            ));
        }
        if envelope.key_epoch == head.key_epoch {
            head_epoch_envelopes += 1;
        }
        account_ids.insert(envelope.member_id.clone());
        device_ids.insert(envelope.device_id.clone());
        device_ids.insert(envelope.sender_device_id.clone());
    }
    if head_epoch_envelopes == 0 {
        return Err(err(
            "server-backup.corrupt",
            "工作区缺少当前活动 epoch 的密钥信封",
        ));
    }
    for row in &directory_rows {
        device_ids.insert(row_string(row, "signer_device_id", "目录行")?.to_string());
    }

    let package_rows = rows_for_workspace(payload, "workspace_recovery_packages", workspace_id)?;
    let mut package_versions = BTreeSet::new();
    for row in &package_rows {
        let package_json = row_string(row, "package_json", "恢复包行")?;
        if sha256_hex(package_json.as_bytes()) != row_string(row, "package_sha256", "恢复包行")?
        {
            return Err(err("server-backup.corrupt", "恢复包摘要与存储内容不一致"));
        }
        let package = parse_workspace_recovery_package(package_json.as_bytes())
            .map_err(|_| err("server-backup.corrupt", "恢复包结构非法"))?;
        if package.workspace_id != workspace_id
            || package.recovery_version != row_i64(row, "recovery_version", "恢复包行")? as u64
            || package.updated_by_device_id != row_string(row, "updated_by_device_id", "恢复包行")?
        {
            return Err(err("server-backup.corrupt", "恢复包行与恢复包内容不一致"));
        }
        if !devices_all.contains_key(&package.updated_by_device_id) {
            return Err(err(
                "server-backup.corrupt",
                "恢复包更新设备不在备份设备集合中",
            ));
        }
        if !package_versions.insert(package.recovery_version) {
            return Err(err("server-backup.corrupt", "恢复包版本重复"));
        }
        device_ids.insert(package.updated_by_device_id);
    }
    if package_rows.is_empty() {
        return Err(err("server-backup.corrupt", "工作区缺少恢复包"));
    }
    let max_package_version = *package_versions
        .iter()
        .max()
        .ok_or_else(|| err("server-backup.corrupt", "工作区缺少恢复包"))?;
    if !(1..=max_package_version).all(|version| package_versions.contains(&version)) {
        return Err(err("server-backup.corrupt", "恢复包版本不连续"));
    }

    let object_rows = rows_for_workspace(payload, "workspace_objects", workspace_id)?;
    let (expected_objects, _) = collect_expected_workspace_objects(payload, Some(workspace_id))?;
    if expected_objects.len() != object_rows.len() {
        return Err(err("server-backup.corrupt", "工作区对象行与闭包索引不一致"));
    }
    let mut object_keys = BTreeSet::new();
    for row in &object_rows {
        let object_key = row_string(row, "object_key", "对象行")?;
        if !object_keys.insert(object_key.to_string()) {
            return Err(err("server-backup.corrupt", "工作区对象键重复"));
        }
        let object_epoch = row_i64(row, "key_epoch", "对象行")?;
        if object_epoch < 1 || object_epoch > key_epoch {
            return Err(err(
                "server-backup.corrupt",
                "工作区对象 key_epoch 超出已建立 epoch 范围",
            ));
        }
        if let Some(device) = row.get("created_by_device_id").and_then(Value::as_str) {
            device_ids.insert(device.to_string());
        }
    }
    let ref_rows = rows_for_workspace(payload, "workspace_object_refs", workspace_id)?;
    for row in &ref_rows {
        let from_key = row_string(row, "from_key", "对象引用行")?;
        let to_key = row_string(row, "to_key", "对象引用行")?;
        if !object_keys.contains(from_key) || !object_keys.contains(to_key) {
            return Err(err(
                "server-backup.corrupt",
                "对象引用指向不存在的工作区对象",
            ));
        }
        if !matches!(
            row_string(row, "relation", "对象引用行")?,
            "version_body" | "asset" | "evidence" | "parent" | "dependency"
        ) {
            return Err(err("server-backup.corrupt", "对象引用关系非法"));
        }
    }

    let plugins = rows_for_workspace(payload, "workspace_plugins", workspace_id)?;
    for row in &plugins {
        if let Some(account) = row.get("updated_by").and_then(Value::as_str) {
            account_ids.insert(account.to_string());
        }
    }
    let recovery_claims = rows_for_workspace(payload, "workspace_recovery_claims", workspace_id)?;
    for row in &recovery_claims {
        let claim_id = row_string(row, "claim_id", "恢复准入行")?;
        if claim_id.is_empty() || claim_id.len() > 128 {
            return Err(err("server-backup.corrupt", "恢复准入行 claim_id 非法"));
        }
        let claim_account = row_string(row, "account_id", "恢复准入行")?;
        let claim_device = row_string(row, "device_id", "恢复准入行")?;
        let previous_sha = row_string(row, "previous_directory_sha256", "恢复准入行")?;
        let directory_sha = row_string(row, "directory_sha256", "恢复准入行")?;
        let request_sha = row_string(row, "request_sha256", "恢复准入行")?;
        if [&previous_sha, &directory_sha, &request_sha]
            .iter()
            .any(|value| value.len() != 64 || !is_lower_hex(value))
        {
            return Err(err("server-backup.corrupt", "恢复准入行摘要形状非法"));
        }
        let claim_directory_version = row_i64(row, "directory_version", "恢复准入行")?;
        let claim_key_epoch = row_i64(row, "key_epoch", "恢复准入行")?;
        let claim_target_epoch = row_i64(row, "rotation_target_epoch", "恢复准入行")?;
        let claim_recovery_version = row_i64(row, "recovery_version", "恢复准入行")?;
        if claim_directory_version < 1
            || claim_key_epoch < 1
            || claim_target_epoch != claim_key_epoch + 1
            || claim_recovery_version < 1
        {
            return Err(err(
                "server-backup.corrupt",
                "恢复准入行版本/epoch 字段非法",
            ));
        }
        let result_json = row_string(row, "result_json", "恢复准入行")?;
        if result_json.len() > 65_536
            || serde_json::from_str::<Value>(result_json)
                .map(|value| !value.is_object())
                .unwrap_or(true)
        {
            return Err(err("server-backup.corrupt", "恢复准入结果 JSON 非法或超限"));
        }
        let device = devices_all
            .get(claim_device)
            .ok_or_else(|| err("server-backup.corrupt", "恢复准入行设备不在备份设备集合中"))?;
        if row_string(device, "account_id", "设备行")? != claim_account {
            return Err(err(
                "server-backup.corrupt",
                "恢复准入行设备归属与账号不一致",
            ));
        }
        account_ids.insert(claim_account.to_string());
        device_ids.insert(claim_device.to_string());
    }
    let quotas = rows_for_workspace(payload, "workspace_quotas", workspace_id)?;

    // 应用数据闭包：仅目标工作区的 workspace_apps 行、相关应用元数据/迁移/数据行与包快照。
    let workspace_apps = rows_for_workspace(payload, "workspace_apps", workspace_id)?;
    let app_data_payload = app_data.ok_or_else(|| {
        err(
            "server-backup.unsupported",
            "schema v9 单工作区恢复要求应用数据组件",
        )
    })?;
    let server_apps_rows = payload_table(payload, "server_apps")?;
    let app_migration_rows = payload_table(payload, "server_app_migrations")?;
    let runtime = crate::first_party_apps::builtin_registry();
    let mut app_plans: Vec<SingleWorkspaceAppPlan> = Vec::new();
    for row in &workspace_apps {
        let app_id = row_string(row, "app_id", "工作区应用行")?;
        let status = row_string(row, "status", "工作区应用行")?;
        if !matches!(
            status,
            "enabled" | "disabled" | "needs-reconsent" | "retained"
        ) {
            return Err(err("server-backup.corrupt", "工作区应用状态非法"));
        }
        if app_plans.iter().any(|plan| plan.app_id == app_id) {
            return Err(err("server-backup.corrupt", "工作区应用行重复"));
        }
        let server_app_row = server_apps_rows
            .iter()
            .find(|item| item.get("app_id").and_then(Value::as_str) == Some(app_id))
            .cloned()
            .ok_or_else(|| err("server-backup.corrupt", "工作区应用行指向未安装的应用"))?;
        let artifact_sha256 =
            row_string(&server_app_row, "artifact_sha256", "应用安装行")?.to_string();
        let manifest_json = row_string(&server_app_row, "manifest_json", "应用安装行")?;
        let manifest = parse_app_manifest(manifest_json.as_bytes()).map_err(|error| {
            if error.code == "app.compat" {
                err("app.compat", "工作区应用与当前平台不兼容")
            } else {
                err("server-backup.corrupt", "工作区应用清单不可解析")
            }
        })?;
        if manifest.id != app_id {
            return Err(err("server-backup.corrupt", "工作区应用清单 id 不一致"));
        }
        runtime
            .validate_module(&manifest)
            .map_err(|_| err("app.compat", "当前程序未编入工作区应用所需模块或版本"))?;
        let app_entry = app_data_payload
            .apps
            .iter()
            .find(|item| item.app_id == app_id)
            .ok_or_else(|| err("server-backup.corrupt", "应用数据闭包缺少工作区引用的应用"))?;
        if app_entry.artifact_sha256 != artifact_sha256 {
            return Err(err(
                "server-backup.corrupt",
                "应用数据 artifactSha256 与工作区应用不一致",
            ));
        }
        let row_schema_version = server_app_row
            .get("schema_version")
            .and_then(Value::as_i64)
            .ok_or_else(|| err("server-backup.corrupt", "应用安装行缺少 schema_version"))?;
        if app_entry.schema_version as i64 != row_schema_version {
            return Err(err(
                "server-backup.corrupt",
                "应用数据 schemaVersion 与安装记录不一致",
            ));
        }
        let mut migrations: Vec<Value> = app_migration_rows
            .iter()
            .filter(|item| item.get("app_id").and_then(Value::as_str) == Some(app_id))
            .cloned()
            .collect();
        migrations.sort_by_key(|item| item.get("version").and_then(Value::as_i64).unwrap_or(0));
        if migrations.len() != row_schema_version.max(0) as usize {
            return Err(err(
                "server-backup.corrupt",
                "应用迁移历史与 schema 版本不一致",
            ));
        }
        let mut rows_plan = Vec::new();
        for collection in &manifest.collections {
            let rows = app_entry
                .collections
                .get(&collection.name)
                .ok_or_else(|| err("server-backup.corrupt", "应用数据集合缺失"))?;
            let target_rows: Vec<Value> = rows
                .iter()
                .filter(|row| row.get("workspace_id").and_then(Value::as_str) == Some(workspace_id))
                .cloned()
                .collect();
            rows_plan.push((collection.name.clone(), target_rows));
        }
        let mut package_files = BTreeMap::new();
        for (rel, encoded) in &app_entry.package_files {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| err("server-backup.corrupt", "应用快照 base64 非法"))?;
            package_files.insert(rel.clone(), bytes);
        }
        app_plans.push(SingleWorkspaceAppPlan {
            app_id: app_id.to_string(),
            artifact_sha256,
            manifest,
            server_app_row,
            migrations,
            rows: rows_plan,
            package_files,
        });
    }

    for device_id in &device_ids {
        let device = devices_all.get(device_id).ok_or_else(|| {
            err(
                "server-backup.corrupt",
                "工作区依赖设备不在备份账号设备集合中",
            )
        })?;
        account_ids.insert(row_string(device, "account_id", "设备行")?.to_string());
    }
    for account_id in &account_ids {
        if !accounts_all.contains_key(account_id) {
            return Err(err(
                "server-backup.corrupt",
                "工作区依赖账号不在备份账号集合中",
            ));
        }
    }
    let mut selected_devices: Vec<Value> = payload_table(payload, "account_devices")?
        .iter()
        .filter(|row| {
            row.get("account_id")
                .and_then(Value::as_str)
                .is_some_and(|account_id| account_ids.contains(account_id))
                || row
                    .get("device_id")
                    .and_then(Value::as_str)
                    .is_some_and(|device_id| device_ids.contains(device_id))
        })
        .cloned()
        .collect();
    selected_devices.sort_by(|left, right| {
        left.get("device_id")
            .and_then(Value::as_str)
            .cmp(&right.get("device_id").and_then(Value::as_str))
    });
    let selected_accounts: Vec<Value> = account_ids
        .iter()
        .map(|account_id| accounts_all[account_id].clone())
        .collect();
    let mut selected_roots: Vec<Value> = payload_table(payload, "account_roots")?
        .iter()
        .filter(|row| {
            row.get("account_id")
                .and_then(Value::as_str)
                .is_some_and(|account_id| account_ids.contains(account_id))
        })
        .cloned()
        .collect();
    selected_roots.sort_by(|left, right| {
        left.get("account_id")
            .and_then(Value::as_str)
            .cmp(&right.get("account_id").and_then(Value::as_str))
    });

    let mut audit_events: Vec<Value> = payload_table(payload, "audit_events")?
        .iter()
        .filter(|row| {
            row.get("workspace_id").and_then(Value::as_str) == Some(workspace_id)
                && row.get("scope").and_then(Value::as_str) == Some("workspace")
        })
        .cloned()
        .collect();
    audit_events.sort_by_key(|row| row.get("id").and_then(Value::as_i64).unwrap_or(0));

    let child_tables = vec![
        ("workspace_memberships", memberships),
        ("workspace_invitations", invitations),
        ("workspace_directories", directory_rows),
        ("workspace_key_epochs", epoch_rows),
        ("workspace_key_envelopes", envelope_rows),
        ("workspace_recovery_packages", package_rows),
        ("workspace_objects", object_rows),
        ("workspace_object_refs", ref_rows),
        ("workspace_quotas", quotas),
        ("workspace_plugins", plugins),
        ("workspace_recovery_claims", recovery_claims),
    ];
    Ok(SingleWorkspacePlan {
        workspace_id: workspace_id.to_string(),
        schema_version: payload.schema_version,
        workspace_row,
        accounts: selected_accounts,
        account_roots: selected_roots,
        account_devices: selected_devices,
        child_tables,
        workspace_apps,
        apps: app_plans,
        audit_events,
        schema_migrations: payload_table(payload, "schema_migrations")?.to_vec(),
    })
}

fn cleanup_failed_workspace_restore(
    stage_cleanup: &Path,
    moved_final_ws_dir: Option<&Path>,
    created_workspaces_parent: Option<&Path>,
) {
    if let Some(final_dir) = moved_final_ws_dir {
        let _ = fs::remove_dir_all(final_dir);
    }
    let _ = fs::remove_dir_all(stage_cleanup);
    if let Some(parent) = created_workspaces_parent {
        let _ = fs::remove_dir(parent);
    }
}

async fn ensure_importable_row(
    tx: &tokio_postgres::Transaction<'_>,
    table: &str,
    key_column: &str,
    row: &Value,
    key_value: &str,
    config: &DatabaseConfig,
) -> Result<(), PlatformError> {
    let existing: Option<Value> = tx
        .query_opt(
            &format!(
                "SELECT to_jsonb(t) FROM hivepost_platform.{table} t WHERE t.{key_column} = $1"
            ),
            &[&key_value],
        )
        .await
        .map_err(|error| pg_error(config, "检查目标实例已有数据失败", error))?
        .map(|result| result.get(0));
    if let Some(existing) = existing {
        if &existing != row {
            return Err(err(
                "server-backup.target-not-empty",
                format!("目标实例已存在主键相同但内容不同的 {table} 行，拒绝覆盖"),
            ));
        }
        return Ok(());
    }
    let sql = format!(
        "INSERT INTO hivepost_platform.{table} SELECT * FROM jsonb_populate_record(NULL::hivepost_platform.{table}, $1::jsonb)"
    );
    tx.execute(&sql, &[row])
        .await
        .map_err(|error| pg_error(config, "导入平台表数据失败", error))?;
    Ok(())
}

async fn insert_workspace_row(
    tx: &tokio_postgres::Transaction<'_>,
    table: &str,
    row: &Value,
    config: &DatabaseConfig,
) -> Result<(), PlatformError> {
    let sql = format!(
        "INSERT INTO hivepost_platform.{table} SELECT * FROM jsonb_populate_record(NULL::hivepost_platform.{table}, $1::jsonb)"
    );
    tx.execute(&sql, &[row])
        .await
        .map_err(|error| pg_error(config, "导入平台表数据失败", error))?;
    Ok(())
}

async fn verify_existing_schema_history(
    tx: &tokio_postgres::Transaction<'_>,
    payload_schema_version: i32,
    config: &DatabaseConfig,
) -> Result<(), PlatformError> {
    let rows = tx
        .query(
            "SELECT version, name, checksum FROM hivepost_platform.schema_migrations ORDER BY version ASC",
            &[],
        )
        .await
        .map_err(|error| pg_error(config, "读取目标库迁移历史失败", error))?;
    if rows.len() != payload_schema_version as usize {
        return Err(err(
            "server-backup.unsupported",
            "目标库平台 schema 版本与单工作区恢复备份不一致",
        ));
    }
    for (index, row) in rows.iter().enumerate() {
        let expected_version = index as i32 + 1;
        let version: i32 = row.get(0);
        let name: String = row.get(1);
        let checksum: String = row.get(2);
        let Some(migration) = PLATFORM_MIGRATIONS
            .iter()
            .find(|migration| migration.version == expected_version)
        else {
            return Err(err(
                "server-backup.migration-history",
                "目标库包含当前程序不认识的迁移版本",
            ));
        };
        if version != expected_version
            || name != migration.name
            || checksum != checksum_hex(migration.sql)
        {
            return Err(err(
                "server-backup.migration-history",
                "目标库迁移名称或校验和与当前程序不一致",
            ));
        }
    }
    Ok(())
}

fn write_plan_snapshots(
    apps: &[SingleWorkspaceAppPlan],
    target_data: &Path,
    conflict_code: &'static str,
) -> Result<Vec<PathBuf>, PlatformError> {
    let mut created = Vec::new();
    for app in apps {
        match super::apps::snapshot::write_snapshot_files(
            target_data,
            &app.app_id,
            &app.artifact_sha256,
            &app.package_files,
            conflict_code,
        ) {
            Ok((path, true)) => created.push(path),
            Ok((_, false)) => {}
            Err(error) => {
                cleanup_snapshot_dirs(&created);
                return Err(if error.code == conflict_code {
                    error
                } else {
                    err("server-backup.io", "写入应用包快照失败")
                });
            }
        }
    }
    Ok(created)
}

/// 单工作区恢复（ADR 0101 §9 / BKP-04）：从整实例备份只恢复指定 `workspace_e2ee` 工作区。
///
/// - 只导入该工作区行、其依赖的账号/根/设备（不导入会话、实例管理员授权或其他工作区）；
/// - 导入该工作区的 `workspace_*` 子表与 `audit_events`，以及经校验的密文对象文件闭包；
/// - 校验目录链头签名、成员关系、epoch/信封闭包与收件人一致性、恢复包与对象引用闭包；
/// - 目标可为空库/空数据目录，或同版本已有实例但目标 `workspace_id` 未被占用；
/// - 任一失败整体回滚（PG 事务 + 暂存目录），不修改其他工作区。
pub async fn restore_workspace_backup(
    opts: RestoreWorkspaceOptions<'_>,
) -> Result<RestoreWorkspaceReport, PlatformError> {
    if opts.password.is_empty() {
        return Err(err("server-backup.config", "恢复口令不能为空"));
    }
    if opts.data_dir.as_os_str().is_empty() || opts.data_dir.file_name().is_none() {
        return Err(err("server-backup.config", "恢复目标数据目录非法"));
    }
    let decrypted = load_and_verify_package(opts.backup_dir, opts.password)?;
    if decrypted.payload.schema_version != PLATFORM_SCHEMA_VERSION
        || decrypted.manifest.format_version != SERVER_BACKUP_VERSION
    {
        return Err(err(
            "server-backup.unsupported",
            format!(
                "单工作区恢复要求备份与当前程序的平台 schema 版本一致（schema v{} / formatVersion=5）；旧备份请改走整实例恢复",
                PLATFORM_SCHEMA_VERSION
            ),
        ));
    }
    if decrypted.payload.workspace_objects.is_none() {
        return Err(err(
            BACKUP_CLOSURE_CODE,
            "备份不含工作区对象文件闭包（旧版 v1 备份仅支持整实例恢复）",
        ));
    }
    let closure_report = verify_workspace_object_closure(
        opts.backup_dir,
        &decrypted.payload,
        Some(opts.workspace_id),
    )?
    .ok_or_else(|| err(BACKUP_CLOSURE_CODE, "备份不含工作区对象文件闭包"))?;
    let workspace_closure = closure_report
        .workspaces
        .get(opts.workspace_id)
        .cloned()
        .ok_or_else(|| {
            err(
                "server-backup.workspace-not-found",
                "备份中不存在指定工作区的对象闭包",
            )
        })?;
    let plan = plan_single_workspace_restore(
        &decrypted.payload,
        decrypted.app_data.as_ref(),
        opts.workspace_id,
    )?;

    let data_state = match fs::symlink_metadata(opts.data_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(err("server-backup.io", "检查恢复目标数据目录失败")),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err(
                    "server-backup.target-not-empty",
                    "恢复目标数据路径必须是已存在的数据目录或空目录/尚未存在",
                ));
            }
            let empty = fs::read_dir(opts.data_dir)
                .map_err(|_| err("server-backup.io", "读取目标数据目录失败"))?
                .next()
                .is_none();
            Some(empty)
        }
    };
    let data_dir_existed_empty = data_state == Some(true);
    let target_existing = data_state == Some(false);
    let workspaces_parent = opts.data_dir.join("workspaces");
    let final_ws_dir = workspaces_parent.join(opts.workspace_id);
    if target_existing {
        match fs::symlink_metadata(&workspaces_parent) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(err("server-backup.io", "检查目标对象目录失败")),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(err(
                        "server-backup.target-not-empty",
                        "目标对象目录必须是普通目录",
                    ));
                }
            }
        }
        match fs::symlink_metadata(&final_ws_dir) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(err("server-backup.io", "检查目标工作区目录失败")),
            Ok(_) => {
                return Err(err(
                    "server-backup.target-not-empty",
                    "目标工作区 id 已被占用，拒绝覆盖",
                ))
            }
        }
    }

    let parent = opts
        .data_dir
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| {
        err(
            "server-backup.io",
            format!("创建恢复目标父目录失败：{error}"),
        )
    })?;
    let data_name = opts
        .data_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("data");
    let (stage_cleanup, stage_ws_dir, stage_data_to_commit, created_workspaces_parent) =
        if target_existing {
            let mut created_workspaces_parent = None;
            if !workspaces_parent.exists() {
                create_private_dir(&workspaces_parent)?;
                created_workspaces_parent = Some(workspaces_parent.clone());
            }
            let stage_dir = unique_sibling(&workspaces_parent, opts.workspace_id, "tmp");
            if let Err(error) = create_private_dir(&stage_dir) {
                if let Some(created) = created_workspaces_parent.as_ref() {
                    let _ = fs::remove_dir(created);
                }
                return Err(error);
            }
            (
                stage_dir.clone(),
                stage_dir,
                None,
                created_workspaces_parent,
            )
        } else {
            let stage_root = unique_sibling(parent, data_name, "restore-workspace");
            create_private_dir(&stage_root)?;
            let stage_data = stage_root.join("data");
            let stage_ws_dir = stage_data.join("workspaces").join(opts.workspace_id);
            let result = (|| -> Result<(), PlatformError> {
                create_private_dir(&stage_data)?;
                create_private_dir(&stage_data.join("workspaces"))?;
                create_private_dir(&stage_ws_dir)
            })();
            if let Err(error) = result {
                cleanup_failed_workspace_restore(&stage_root, None, None);
                return Err(error);
            }
            (stage_root, stage_ws_dir, Some(stage_data), None)
        };

    // 复制经闭包校验的工作区密文对象到暂存目录。
    let copy_result = (|| -> Result<(), PlatformError> {
        let (expected, _) =
            collect_expected_workspace_objects(&decrypted.payload, Some(opts.workspace_id))?;
        let actual = scan_workspace_object_files(&opts.backup_dir.join(WORKSPACE_OBJECTS_DIR))?;
        let prefix = format!("workspaces/{}/", opts.workspace_id);
        for relpath in expected.keys() {
            let suffix = relpath
                .strip_prefix(&prefix)
                .ok_or_else(|| err(BACKUP_CLOSURE_CODE, "工作区对象闭包路径前缀非法"))?;
            let source = actual
                .get(relpath)
                .ok_or_else(|| err(BACKUP_CLOSURE_CODE, "备份缺少被索引的工作区对象密文"))?;
            let bytes =
                read_limited_file(source, MAX_OBJECT_FILE_BYTES as u64 + 1, "工作区对象密文")
                    .map_err(|_| err(BACKUP_CLOSURE_CODE, "读取工作区对象密文失败"))?;
            write_private_bytes(&stage_ws_dir.join(suffix), &bytes)?;
        }
        Ok(())
    })();
    if let Err(error) = copy_result {
        let created = created_workspaces_parent.as_deref();
        cleanup_failed_workspace_restore(&stage_cleanup, None, created);
        return Err(error);
    }

    let config = DatabaseConfig::parse(opts.database_url).map_err(|error| {
        err(
            "server-backup.config",
            format!("数据库连接配置非法：{}", error.message),
        )
    })?;
    let mut client = match connect_verified(&config).await {
        Ok(client) => client,
        Err(error) => {
            let created = created_workspaces_parent.as_deref();
            cleanup_failed_workspace_restore(&stage_cleanup, None, created);
            return Err(error);
        }
    };
    let tx = match client.transaction().await {
        Ok(tx) => tx,
        Err(error) => {
            let created = created_workspaces_parent.as_deref();
            cleanup_failed_workspace_restore(&stage_cleanup, None, created);
            return Err(pg_error(&config, "开启单工作区恢复事务失败", error));
        }
    };
    type RestoreCounts = (BTreeMap<String, usize>, usize, usize);
    let outcome: Result<RestoreCounts, PlatformError> = async {
        DbScope::Maintenance
            .apply(&tx)
            .await
            .map_err(|error| pg_error(&config, "设置单工作区恢复作用域失败", error))?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
            .await
            .map_err(|error| pg_error(&config, "获取平台恢复锁失败", error))?;
        let schema_exists: bool = tx
            .query_one(
                "SELECT to_regnamespace('hivepost_platform') IS NOT NULL",
                &[],
            )
            .await
            .map_err(|error| pg_error(&config, "检查目标数据库状态失败", error))?
            .get(0);
        if schema_exists {
            verify_existing_schema_history(&tx, plan.schema_version, &config).await?;
        } else {
            tx.batch_execute(MIGRATION_METADATA_SQL)
                .await
                .map_err(|error| pg_error(&config, "重建平台 schema 元数据失败", error))?;
            for migration in &PLATFORM_MIGRATIONS[..plan.schema_version as usize] {
                tx.batch_execute(migration.sql)
                    .await
                    .map_err(|error| pg_error(&config, "执行平台 schema 迁移失败", error))?;
            }
            for row in &plan.schema_migrations {
                insert_workspace_row(&tx, "schema_migrations", row, &config).await?;
            }
        }

        let workspace_exists: Option<String> = tx
            .query_opt(
                "SELECT id FROM hivepost_platform.workspaces WHERE id = $1 FOR UPDATE",
                &[&plan.workspace_id],
            )
            .await
            .map_err(|error| pg_error(&config, "检查目标工作区是否已存在失败", error))?
            .map(|row| row.get(0));
        if workspace_exists.is_some() {
            return Err(err(
                "server-backup.target-not-empty",
                "目标实例已存在该 workspaceId，拒绝覆盖",
            ));
        }
        let slug = row_string(&plan.workspace_row, "slug", "工作区行")?;
        let slug_conflict: Option<String> = tx
            .query_opt(
                "SELECT id FROM hivepost_platform.workspaces WHERE lower(slug) = lower($1)",
                &[&slug],
            )
            .await
            .map_err(|error| pg_error(&config, "检查目标工作区别名冲突失败", error))?
            .map(|row| row.get(0));
        if slug_conflict.is_some() {
            return Err(err(
                "server-backup.target-not-empty",
                "目标实例已存在同 slug 的工作区，拒绝覆盖",
            ));
        }

        // 应用元数据/schema/迁移/数据行（仅目标工作区；空库或同版本已有实例）。
        for app in &plan.apps {
            let schema = app_schema_name(&app.app_id)
                .map_err(|_| err("server-backup.corrupt", "应用 id 非法"))?;
            let existing_row: Option<Value> = tx
                .query_opt(
                    "SELECT to_jsonb(t) FROM hivepost_platform.server_apps t WHERE t.app_id = $1",
                    &[&app.app_id],
                )
                .await
                .map_err(|error| pg_error(&config, "检查目标应用安装记录失败", error))?
                .map(|row| row.get(0));
            if let Some(existing) = existing_row {
                if existing != app.server_app_row {
                    return Err(err(
                        "server-backup.target-not-empty",
                        "目标实例已存在同 id 但内容不同的应用安装记录，拒绝覆盖",
                    ));
                }
                let existing_migrations: Vec<Value> = tx
                    .query(
                        "SELECT to_jsonb(t) FROM hivepost_platform.server_app_migrations t \
                         WHERE t.app_id = $1 ORDER BY t.version ASC",
                        &[&app.app_id],
                    )
                    .await
                    .map_err(|error| pg_error(&config, "检查目标应用迁移历史失败", error))?
                    .into_iter()
                    .map(|row| row.get(0))
                    .collect();
                if existing_migrations != app.migrations {
                    return Err(err(
                        "server-backup.target-not-empty",
                        "目标实例应用迁移历史与备份不一致，拒绝覆盖",
                    ));
                }
                let schema_exists: bool = tx
                    .query_one("SELECT to_regnamespace($1) IS NOT NULL", &[&schema])
                    .await
                    .map_err(|error| pg_error(&config, "检查目标应用 schema 失败", error))?
                    .get(0);
                if !schema_exists {
                    return Err(err(
                        "server-backup.target-not-empty",
                        "目标实例缺少已安装应用的 schema",
                    ));
                }
                super::apps::migrator::validate_app_schema_for_manifest(
                    &tx,
                    &schema,
                    &app.manifest,
                )
                .await
                .map_err(|_| {
                    err(
                        "server-backup.target-not-empty",
                        "目标实例应用 schema 不兼容或已损坏",
                    )
                })?;
            } else {
                let schema_exists: bool = tx
                    .query_one("SELECT to_regnamespace($1) IS NOT NULL", &[&schema])
                    .await
                    .map_err(|error| pg_error(&config, "检查目标应用 schema 失败", error))?
                    .get(0);
                if schema_exists {
                    return Err(err(
                        "server-backup.target-not-empty",
                        "目标数据库已存在同名应用 schema 但无安装记录",
                    ));
                }
                insert_workspace_row(&tx, "server_apps", &app.server_app_row, &config).await?;
                for migration in &app.migrations {
                    insert_workspace_row(&tx, "server_app_migrations", migration, &config).await?;
                }
                tx.batch_execute(&format!("CREATE SCHEMA {}", quote_pg_ident(&schema)))
                    .await
                    .map_err(|error| pg_error(&config, "创建目标应用 schema 失败", error))?;
                let collections: Vec<String> = app
                    .manifest
                    .collections
                    .iter()
                    .map(|collection| collection.name.clone())
                    .collect();
                for migration in &app.migrations {
                    let sql_text = migration
                        .get("sql_text")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            err("server-backup.corrupt", "应用迁移记录缺少 sql_text")
                        })?;
                    super::apps::migrator::validate_app_migration_sql(
                        sql_text,
                        &schema,
                        &collections,
                    )
                    .map_err(|_| {
                        err("server-backup.corrupt", "应用迁移 SQL 未通过安全校验")
                    })?;
                    tx.batch_execute(sql_text)
                        .await
                        .map_err(|error| pg_error(&config, "重放应用迁移失败", error))?;
                }
                super::apps::migrator::apply_app_rls_policies(&tx, &schema, &collections)
                    .await
                    .map_err(|_| err("app.migration", "应用表 RLS 策略创建失败"))?;
                super::apps::migrator::validate_app_schema_for_manifest(
                    &tx,
                    &schema,
                    &app.manifest,
                )
                .await
                .map_err(|_| err("app.migration", "应用 schema 结构或 RLS 校验失败"))?;
            }
            for (collection, rows) in &app.rows {
                let insert_sql = format!(
                    "INSERT INTO {}.{} SELECT * FROM jsonb_populate_record(NULL::{}.{}, $1::jsonb)",
                    quote_pg_ident(&schema),
                    quote_pg_ident(collection),
                    quote_pg_ident(&schema),
                    quote_pg_ident(collection)
                );
                for row in rows {
                    tx.execute(insert_sql.as_str(), &[row])
                        .await
                        .map_err(|error| pg_error(&config, "恢复目标工作区应用数据行失败", error))?;
                }
            }
        }

        for row in &plan.accounts {
            let account_id = row_string(row, "id", "账号行")?;
            let existing: Option<Value> = tx
                .query_opt(
                    "SELECT to_jsonb(t) FROM hivepost_platform.accounts t WHERE t.id = $1",
                    &[&account_id],
                )
                .await
                .map_err(|error| pg_error(&config, "检查目标账号失败", error))?
                .map(|result| result.get(0));
            if let Some(existing) = existing {
                if &existing != row {
                    return Err(err(
                        "server-backup.target-not-empty",
                        "目标实例已存在同 id 但内容不同的账号，拒绝覆盖",
                    ));
                }
                continue;
            }
            let username = row_string(row, "username", "账号行")?;
            let name_conflict: Option<String> = tx
                .query_opt(
                    "SELECT id FROM hivepost_platform.accounts
                     WHERE lower(username) = lower($1) AND id <> $2",
                    &[&username, &account_id],
                )
                .await
                .map_err(|error| pg_error(&config, "检查目标账号用户名冲突失败", error))?
                .map(|result| result.get(0));
            if name_conflict.is_some() {
                return Err(err(
                    "server-backup.target-not-empty",
                    "目标实例已存在同名账号，拒绝覆盖",
                ));
            }
            ensure_importable_row(&tx, "accounts", "id", row, account_id, &config).await?;
        }
        for row in &plan.account_roots {
            let account_id = row_string(row, "account_id", "账号根行")?;
            ensure_importable_row(
                &tx,
                "account_roots",
                "account_id",
                row,
                account_id,
                &config,
            )
            .await?;
        }
        for row in &plan.account_devices {
            let device_id = row_string(row, "device_id", "设备行")?;
            let existing: Option<Value> = tx
                .query_opt(
                    "SELECT to_jsonb(t) FROM hivepost_platform.account_devices t WHERE t.device_id = $1",
                    &[&device_id],
                )
                .await
                .map_err(|error| pg_error(&config, "检查目标设备失败", error))?
                .map(|result| result.get(0));
            if let Some(existing) = existing {
                if &existing != row {
                    return Err(err(
                        "server-backup.target-not-empty",
                        "目标实例已存在同 id 但内容不同的设备，拒绝覆盖",
                    ));
                }
                continue;
            }
            let account_id = row_string(row, "account_id", "设备行")?;
            let sig_public_key = row_string(row, "sig_public_key", "设备行")?;
            let device_conflict: Option<String> = tx
                .query_opt(
                    "SELECT device_id FROM hivepost_platform.account_devices
                     WHERE account_id = $1 AND sig_public_key = $2 AND device_id <> $3",
                    &[&account_id, &sig_public_key, &device_id],
                )
                .await
                .map_err(|error| pg_error(&config, "检查目标设备公钥冲突失败", error))?
                .map(|result| result.get(0));
            if device_conflict.is_some() {
                return Err(err(
                    "server-backup.target-not-empty",
                    "目标实例已存在同账号同公钥设备，拒绝覆盖",
                ));
            }
            ensure_importable_row(
                &tx,
                "account_devices",
                "device_id",
                row,
                device_id,
                &config,
            )
            .await?;
        }
        // 单工作区恢复到空库时迁移 8 早于账号导入执行，不会插入 instance_settings；
        // 恢复出账号后补齐既有多工作区默认档（不覆盖既有实例设置，不指向恢复的工作区）。
        if !plan.accounts.is_empty() {
            tx.execute(
                "INSERT INTO hivepost_platform.instance_settings
                 (id, install_profile, default_workspace_id, agent_workbench_selected)
                 SELECT 1, 'team', NULL, FALSE
                 WHERE NOT EXISTS (SELECT 1 FROM hivepost_platform.instance_settings)",
                &[],
            )
            .await
            .map_err(|error| pg_error(&config, "写入默认实例设置失败", error))?;
        }

        let mut table_counts = BTreeMap::new();
        insert_workspace_row(&tx, "workspaces", &plan.workspace_row, &config).await?;
        table_counts.insert("workspaces".to_string(), 1usize);
        table_counts.insert("accounts".to_string(), plan.accounts.len());
        table_counts.insert("account_roots".to_string(), plan.account_roots.len());
        table_counts.insert("account_devices".to_string(), plan.account_devices.len());
        table_counts.insert("server_apps".to_string(), plan.apps.len());
        table_counts.insert(
            "server_app_migrations".to_string(),
            plan.apps.iter().map(|app| app.migrations.len()).sum(),
        );
        for (table, rows) in &plan.child_tables {
            for row in rows {
                insert_workspace_row(&tx, table, row, &config).await?;
            }
            table_counts.insert((*table).to_string(), rows.len());
        }
        for row in &plan.workspace_apps {
            insert_workspace_row(&tx, "workspace_apps", row, &config).await?;
        }
        table_counts.insert("workspace_apps".to_string(), plan.workspace_apps.len());
        for row in &plan.audit_events {
            tx.execute(
                "INSERT INTO hivepost_platform.audit_events
                 (scope, workspace_id, actor_type, actor_id, action, outcome,
                  request_id, target_type, target_id, detail, created_at)
                 SELECT scope, workspace_id, actor_type, actor_id, action, outcome,
                        request_id, target_type, target_id, detail, created_at
                 FROM jsonb_populate_record(NULL::hivepost_platform.audit_events, $1::jsonb)",
                &[row],
            )
            .await
            .map_err(|error| pg_error(&config, "导入工作区审计事件失败", error))?;
        }
        table_counts.insert("audit_events".to_string(), plan.audit_events.len());
        Ok((table_counts, plan.accounts.len(), plan.account_devices.len()))
    }
    .await;

    let (table_counts, accounts_restored, devices_restored) = match outcome {
        Ok(counts) => counts,
        Err(error) => {
            let _ = tx.rollback().await;
            let created = created_workspaces_parent.as_deref();
            cleanup_failed_workspace_restore(&stage_cleanup, None, created);
            return Err(error);
        }
    };
    let apps_restored = plan.apps.len();
    let snapshot_target: &Path = match stage_data_to_commit.as_ref() {
        Some(stage_data) => stage_data,
        None => opts.data_dir,
    };
    let snapshot_conflict_code = if target_existing {
        "server-backup.target-not-empty"
    } else {
        "server-backup.corrupt"
    };
    let created_snapshot_dirs =
        match write_plan_snapshots(&plan.apps, snapshot_target, snapshot_conflict_code) {
            Ok(dirs) => dirs,
            Err(error) => {
                let _ = tx.rollback().await;
                let created = created_workspaces_parent.as_deref();
                cleanup_failed_workspace_restore(&stage_cleanup, None, created);
                return Err(error);
            }
        };

    let mut moved_final_ws_dir: Option<PathBuf> = None;
    let move_result = (|| -> Result<(), PlatformError> {
        if let Some(stage_data) = stage_data_to_commit.as_ref() {
            if data_dir_existed_empty {
                fs::remove_dir(opts.data_dir).map_err(|error| {
                    err("server-backup.io", format!("清理空目标目录失败：{error}"))
                })?;
            }
            fs::rename(stage_data, opts.data_dir).map_err(|error| {
                err(
                    "server-backup.io",
                    format!("提交单工作区恢复数据目录失败：{error}"),
                )
            })?;
        } else {
            fs::rename(&stage_ws_dir, &final_ws_dir).map_err(|error| {
                err(
                    "server-backup.io",
                    format!("提交单工作区对象目录失败：{error}"),
                )
            })?;
            moved_final_ws_dir = Some(final_ws_dir.clone());
        }
        Ok(())
    })();
    if let Err(error) = move_result {
        let _ = tx.rollback().await;
        let created = created_workspaces_parent.as_deref();
        cleanup_snapshot_dirs(&created_snapshot_dirs);
        cleanup_failed_workspace_restore(&stage_cleanup, moved_final_ws_dir.as_deref(), created);
        return Err(error);
    }
    if let Err(error) = tx.commit().await {
        cleanup_snapshot_dirs(&created_snapshot_dirs);
        if target_existing {
            cleanup_failed_workspace_restore(
                &stage_cleanup,
                Some(&final_ws_dir),
                created_workspaces_parent.as_deref(),
            );
        } else {
            let _ = fs::remove_dir_all(opts.data_dir);
            let _ = fs::remove_dir_all(&stage_cleanup);
        }
        return Err(pg_error(&config, "提交单工作区恢复事务失败", error));
    }
    let _ = fs::remove_dir_all(&stage_cleanup);

    Ok(RestoreWorkspaceReport {
        format: decrypted.manifest.format,
        format_version: decrypted.manifest.format_version,
        created_at_ms: decrypted.manifest.created_at_ms,
        workspace_id: plan.workspace_id,
        schema_version: plan.schema_version,
        tables: table_counts,
        accounts_restored,
        devices_restored,
        apps_restored,
        workspace_objects: workspace_closure,
        data_dir: opts.data_dir.display().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_payload_encryption_roundtrip_and_wrong_password_fails_closed() {
        let payload = PlatformPayload {
            format: PLATFORM_PAYLOAD_FORMAT.to_string(),
            format_version: PLATFORM_FORMAT_VERSION,
            schema_version: PLATFORM_SCHEMA_VERSION,
            tables: BACKUP_TABLES_V15
                .iter()
                .map(|table| {
                    let rows = if *table == "schema_migrations" {
                        PLATFORM_MIGRATIONS
                            .iter()
                            .map(|migration| {
                                serde_json::json!({
                                    "version": migration.version,
                                    "name": migration.name,
                                    "checksum": checksum_hex(migration.sql)
                                })
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };
                    ((*table).to_string(), rows)
                })
                .collect(),
            extras: PlatformExtras::default(),
            workspace_objects: None,
        };
        let encrypted = encrypt_platform_payload(&payload, "synthetic-backup-pass").unwrap();
        let decrypted = decrypt_platform_payload(&encrypted, "synthetic-backup-pass").unwrap();
        assert_eq!(decrypted.schema_version, payload.schema_version);
        validate_platform_payload(&decrypted).unwrap();
        let error = decrypt_platform_payload(&encrypted, "wrong-backup-pass").unwrap_err();
        assert_eq!(error.code, "server-backup.password");
        let mut tampered = encrypted.clone();
        let last = tampered.len() - 3;
        tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
        assert!(decrypt_platform_payload(&tampered, "synthetic-backup-pass").is_err());
    }

    #[test]
    fn encrypted_platform_file_never_contains_plaintext_secret_markers() {
        let payload = PlatformPayload {
            format: PLATFORM_PAYLOAD_FORMAT.to_string(),
            format_version: PLATFORM_FORMAT_VERSION,
            schema_version: PLATFORM_SCHEMA_VERSION,
            tables: BACKUP_TABLES_V15
                .iter()
                .map(|table| ((*table).to_string(), Vec::new()))
                .collect(),
            extras: PlatformExtras::default(),
            workspace_objects: None,
        };
        let encrypted = encrypt_platform_payload(&payload, "synthetic-backup-pass").unwrap();
        let text = String::from_utf8_lossy(&encrypted);
        assert!(!text.contains("synthetic-backup-pass"));
        assert!(!text.contains(PLATFORM_PAYLOAD_FORMAT));
    }

    #[test]
    fn legacy_v1_v2_and_v3_manifest_versions_are_dispatched_without_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = |version: u32, schema_version: u32| {
            let mut value = serde_json::json!({
                "format": SERVER_BACKUP_FORMAT,
                "formatVersion": version,
                "createdAtMs": 1_760_000_000_000u64,
                "kernel": {
                    "file": KERNEL_BACKUP_FILE,
                    "bytes": 1,
                    "sha256": "0".repeat(64),
                    "format": "hivepost-backup",
                    "formatVersion": 1,
                    "closure": null,
                    "vaultSeq": 0,
                    "factCount": 0,
                    "entryCount": 0
                },
                "platform": {
                    "file": PLATFORM_BACKUP_FILE,
                    "bytes": 1,
                    "sha256": "0".repeat(64),
                    "schemaVersion": schema_version
                },
                "includes": {
                    "publisherRegistry": false,
                    "hostPlatformKey": false
                }
            });
            if version >= SERVER_BACKUP_VERSION_V3 {
                value["appData"] = serde_json::json!({
                    "file": APP_DATA_BACKUP_FILE,
                    "bytes": 1,
                    "sha256": "0".repeat(64)
                });
                value["includes"]["appPackages"] = serde_json::json!(true);
            }
            value
        };
        for (version, schema_version) in [
            (SERVER_BACKUP_VERSION_LEGACY, 2),
            (SERVER_BACKUP_VERSION_V2, 6),
            (SERVER_BACKUP_VERSION_V3, 7),
            (SERVER_BACKUP_VERSION_V4, 8),
            (SERVER_BACKUP_VERSION, 9),
        ] {
            fs::write(
                dir.path().join(MANIFEST_FILE),
                serde_json::to_vec(&manifest(version, schema_version)).unwrap(),
            )
            .unwrap();
            assert_eq!(read_manifest(dir.path()).unwrap().format_version, version);
        }
        // 版本与 schema 错配必须拒绝：v3 只对应 schema 7、v4 只对应 schema 8、v5 只对应 schema 9。
        fs::write(
            dir.path().join(MANIFEST_FILE),
            serde_json::to_vec(&manifest(SERVER_BACKUP_VERSION, 8)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_manifest(dir.path()).unwrap_err().code,
            "server-backup.corrupt"
        );
        fs::write(
            dir.path().join(MANIFEST_FILE),
            serde_json::to_vec(&manifest(SERVER_BACKUP_VERSION_V4, 9)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_manifest(dir.path()).unwrap_err().code,
            "server-backup.corrupt"
        );
        fs::write(
            dir.path().join(MANIFEST_FILE),
            serde_json::to_vec(&manifest(SERVER_BACKUP_VERSION_V3, 8)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_manifest(dir.path()).unwrap_err().code,
            "server-backup.corrupt"
        );
        // 未来格式版本（含旧 v7/v8 程序不认识的 v5 之后版本）fail-closed：明确版本超前。
        fs::write(
            dir.path().join(MANIFEST_FILE),
            serde_json::to_vec(&manifest(99, 9)).unwrap(),
        )
        .unwrap();
        let ahead = read_manifest(dir.path()).unwrap_err();
        assert_eq!(ahead.code, "server-backup.version-ahead");
        assert!(ahead.message.contains("v99"), "{}", ahead.message);
        assert!(ahead.message.contains("升级程序"), "{}", ahead.message);
        // 未来平台 schema 同样给出精确版本与升级提示。
        fs::write(
            dir.path().join(MANIFEST_FILE),
            serde_json::to_vec(&manifest(
                SERVER_BACKUP_VERSION,
                (PLATFORM_SCHEMA_VERSION + 1) as u32,
            ))
            .unwrap(),
        )
        .unwrap();
        let schema_ahead = read_manifest(dir.path()).unwrap_err();
        assert_eq!(schema_ahead.code, "platform.schema-ahead");
        assert!(
            schema_ahead
                .message
                .contains(&format!("v{}", PLATFORM_SCHEMA_VERSION + 1)),
            "{}",
            schema_ahead.message
        );
        assert!(
            schema_ahead.message.contains("升级程序"),
            "{}",
            schema_ahead.message
        );
        // schema 版本非法（0）按损坏处理。
        fs::write(
            dir.path().join(MANIFEST_FILE),
            serde_json::to_vec(&manifest(SERVER_BACKUP_VERSION, 0)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_manifest(dir.path()).unwrap_err().code,
            "server-backup.corrupt"
        );
    }

    #[test]
    fn app_data_payload_encryption_roundtrip_and_placeholder_bounds_fail_closed() {
        let payload = AppDataPayload {
            format: APP_DATA_PAYLOAD_FORMAT.to_string(),
            format_version: APP_DATA_FORMAT_VERSION,
            schema_version: PLATFORM_SCHEMA_VERSION,
            apps: Vec::new(),
        };
        let platform = payload_with_schema(PLATFORM_SCHEMA_VERSION, BACKUP_TABLES_V15);
        validate_app_data_payload(&payload, &platform).unwrap();
        let encrypted = encrypt_app_data_payload(&payload, "synthetic-backup-pass").unwrap();
        let text = String::from_utf8_lossy(&encrypted);
        assert!(!text.contains("synthetic-backup-pass"));
        assert!(!text.contains(APP_DATA_PAYLOAD_FORMAT));
        let decrypted = decrypt_app_data_payload(&encrypted, "synthetic-backup-pass").unwrap();
        assert_eq!(decrypted.schema_version, payload.schema_version);
        assert!(decrypted.apps.is_empty());
        assert_eq!(
            decrypt_app_data_payload(&encrypted, "wrong-backup-pass")
                .unwrap_err()
                .code,
            "server-backup.password"
        );
        let non_empty = AppDataPayload {
            apps: vec![AppDataApp {
                app_id: "app-demo-probe".to_string(),
                artifact_sha256: "a".repeat(64),
                schema_version: 1,
                package_files: BTreeMap::new(),
                collections: BTreeMap::new(),
            }],
            ..payload.clone()
        };
        assert_eq!(
            validate_app_data_payload(&non_empty, &platform)
                .unwrap_err()
                .code,
            "app.signature-invalid"
        );
    }

    fn payload_with_schema(schema_version: i32, tables: &[&str]) -> PlatformPayload {
        let mut table_map = BTreeMap::new();
        for table in tables {
            let rows = if *table == "schema_migrations" {
                PLATFORM_MIGRATIONS
                    .iter()
                    .take(schema_version as usize)
                    .map(|migration| {
                        serde_json::json!({
                            "version": migration.version,
                            "name": migration.name,
                            "checksum": checksum_hex(migration.sql)
                        })
                    })
                    .collect()
            } else {
                Vec::new()
            };
            table_map.insert((*table).to_string(), rows);
        }
        PlatformPayload {
            format: PLATFORM_PAYLOAD_FORMAT.to_string(),
            format_version: PLATFORM_FORMAT_VERSION,
            schema_version,
            tables: table_map,
            extras: PlatformExtras::default(),
            workspace_objects: None,
        }
    }

    fn test_directory(
        workspace_id: &str,
        version: u64,
        previous_sha256: Option<String>,
        key_epoch: u64,
        rotation_state: &str,
        rotation: Option<hivepost_core::workspace_vault::RotationInfo>,
        devices: &[(&str, &hivepost_core::workspace_vault::DeviceKeys)],
        signer: (&str, &hivepost_core::workspace_vault::DeviceKeys),
    ) -> hivepost_core::workspace_vault::WorkspaceDirectory {
        let member = hivepost_core::workspace_vault::DirectoryMember {
            member_id: "acc_restore_owner".to_string(),
            account_id: "acc_restore_owner".to_string(),
            role: "workspace_owner".to_string(),
            status: "active".to_string(),
            devices: devices
                .iter()
                .map(
                    |(device_id, keys)| hivepost_core::workspace_vault::DirectoryDevice {
                        device_id: (*device_id).to_string(),
                        sig_public_key: keys.sig_public_key_hex(),
                        kex_public_key: keys.kex_public_key_hex(),
                        credential_sha256: "a".repeat(64),
                    },
                )
                .collect(),
        };
        let mut directory = hivepost_core::workspace_vault::WorkspaceDirectory {
            format: hivepost_core::workspace_vault::WORKSPACE_DIRECTORY_FORMAT.to_string(),
            schema: hivepost_core::workspace_vault::SCHEMA_V1,
            workspace_id: workspace_id.to_string(),
            version,
            previous_sha256,
            key_epoch,
            rotation_state: rotation_state.to_string(),
            rotation,
            members: vec![member],
            issued_at_ms: 1_760_000_000_000,
            signer_device_id: signer.0.to_string(),
            signature: String::new(),
        };
        directory.sign(&signer.1.sig_secret_hex()).unwrap();
        directory
    }

    #[test]
    fn single_workspace_restore_accepts_recovery_pending_directory_chain() {
        use hivepost_core::workspace_vault::{DeviceKeys, RotationInfo};
        let old = DeviceKeys::generate();
        let new = DeviceKeys::generate();
        let old_id = format!("dv_{}", "1".repeat(32));
        let new_id = format!("dv_{}", "2".repeat(32));
        let ws = "ws_restore_recovery";
        let steady = test_directory(
            ws,
            1,
            None,
            1,
            "steady",
            None,
            &[(old_id.as_str(), &old)],
            (old_id.as_str(), &old),
        );
        let steady_sha = steady.directory_sha256().unwrap();
        let pending = test_directory(
            ws,
            2,
            Some(steady_sha.clone()),
            1,
            "pending",
            Some(RotationInfo {
                target_epoch: 2,
                initiated_by_device_id: new_id.as_str().to_string(),
                reason: "recovery".to_string(),
            }),
            &[(old_id.as_str(), &old), (new_id.as_str(), &new)],
            (new_id.as_str(), &new),
        );
        let pending_sha = pending.directory_sha256().unwrap();
        let completed = test_directory(
            ws,
            3,
            Some(pending_sha.clone()),
            2,
            "steady",
            None,
            &[(new_id.as_str(), &new)],
            (new_id.as_str(), &new),
        );
        // 标准链校验拒绝 recovery pending（证明需要恢复专用规则）。
        assert!(verify_directory_chain(Some(&steady), &pending).is_err());
        // 恢复专用链校验：steady→pending(recovery)→steady 接受。
        assert!(verify_restore_directory_chain(None, &steady).is_ok());
        assert!(verify_restore_directory_chain(Some(&steady), &pending).is_ok());
        assert!(verify_restore_directory_chain(Some(&pending), &completed).is_ok());

        // 前序哈希错误必须拒绝。
        let bad_prev = test_directory(
            ws,
            2,
            Some("0".repeat(64)),
            1,
            "pending",
            Some(RotationInfo {
                target_epoch: 2,
                initiated_by_device_id: new_id.as_str().to_string(),
                reason: "recovery".to_string(),
            }),
            &[(old_id.as_str(), &old), (new_id.as_str(), &new)],
            (new_id.as_str(), &new),
        );
        assert!(verify_restore_directory_chain(Some(&steady), &bad_prev).is_err());

        // keyEpoch 未保持旧活动 epoch 必须拒绝（pending 目录自身形状合法：target=keyEpoch+1）。
        let bad_epoch = test_directory(
            ws,
            2,
            Some(steady_sha.clone()),
            2,
            "pending",
            Some(RotationInfo {
                target_epoch: 3,
                initiated_by_device_id: new_id.as_str().to_string(),
                reason: "recovery".to_string(),
            }),
            &[(old_id.as_str(), &old), (new_id.as_str(), &new)],
            (new_id.as_str(), &new),
        );
        assert!(verify_restore_directory_chain(Some(&steady), &bad_epoch).is_err());

        // 签名者必须是 rotation 发起设备且不在前序目录中。
        let bad_initiator = test_directory(
            ws,
            2,
            Some(steady_sha.clone()),
            1,
            "pending",
            Some(RotationInfo {
                target_epoch: 2,
                initiated_by_device_id: old_id.as_str().to_string(),
                reason: "recovery".to_string(),
            }),
            &[(old_id.as_str(), &old), (new_id.as_str(), &new)],
            (new_id.as_str(), &new),
        );
        assert!(verify_restore_directory_chain(Some(&steady), &bad_initiator).is_err());
        let old_signer_pending = test_directory(
            ws,
            2,
            Some(steady_sha.clone()),
            1,
            "pending",
            Some(RotationInfo {
                target_epoch: 2,
                initiated_by_device_id: old_id.as_str().to_string(),
                reason: "recovery".to_string(),
            }),
            &[(old_id.as_str(), &old), (new_id.as_str(), &new)],
            (old_id.as_str(), &old),
        );
        assert!(verify_restore_directory_chain(Some(&steady), &old_signer_pending).is_err());

        // 普通轮换 pending（非 recovery）仍走标准链校验，不得由旧设备签名绕过。
        let normal_pending = test_directory(
            ws,
            2,
            Some(steady_sha),
            1,
            "pending",
            Some(RotationInfo {
                target_epoch: 2,
                initiated_by_device_id: new_id.as_str().to_string(),
                reason: "explicit_rotate".to_string(),
            }),
            &[(old_id.as_str(), &old), (new_id.as_str(), &new)],
            (new_id.as_str(), &new),
        );
        assert!(verify_directory_chain(Some(&steady), &normal_pending).is_err());
        assert!(verify_restore_directory_chain(Some(&steady), &normal_pending).is_err());

        // 签名被篡改/非规范链（回滚）必须拒绝。
        let mut tampered = pending.clone();
        tampered.signature = "0".repeat(128);
        assert!(verify_restore_directory_chain(Some(&steady), &tampered).is_err());
        assert!(verify_restore_directory_chain(Some(&pending), &steady).is_err());
    }

    #[test]
    fn backup_schema_v3_v4_v5_v6_v7_v8_table_dispatch_and_single_workspace_boundary() {
        assert_eq!(backup_tables_for_schema(2), BACKUP_TABLES_V2);
        assert_eq!(backup_tables_for_schema(3), BACKUP_TABLES_V3);
        assert_eq!(backup_tables_for_schema(4), BACKUP_TABLES);
        assert_eq!(backup_tables_for_schema(5), BACKUP_TABLES);
        assert_eq!(backup_tables_for_schema(6), BACKUP_TABLES);
        assert_eq!(backup_tables_for_schema(7), BACKUP_TABLES_V7);
        assert_eq!(backup_tables_for_schema(8), BACKUP_TABLES_V8);
        assert_eq!(backup_tables_for_schema(9), BACKUP_TABLES_V8);
        assert_eq!(backup_tables_for_schema(10), BACKUP_TABLES_V8);
        assert_eq!(backup_tables_for_schema(11), BACKUP_TABLES_V8);
        assert_eq!(backup_tables_for_schema(12), BACKUP_TABLES_V12);
        assert_eq!(backup_tables_for_schema(13), BACKUP_TABLES_V13);
        assert_eq!(backup_tables_for_schema(14), BACKUP_TABLES_V13);
        assert_eq!(backup_tables_for_schema(15), BACKUP_TABLES_V15);
        assert_eq!(backup_tables_for_schema(16), BACKUP_TABLES_V16);
        assert_eq!(backup_tables_for_schema(17), BACKUP_TABLES_V17);
        assert_eq!(BACKUP_TABLES_V16.len(), 31);
        assert_eq!(BACKUP_TABLES_V17.len(), 31);
        assert!(!BACKUP_TABLES_V17.contains(&"tenant_domain_requests"));
        // v3 旧备份：19 表集合可读取/校验（不含 workspace_recovery_claims）。
        assert!(!BACKUP_TABLES_V3.contains(&"workspace_recovery_claims"));
        assert!(BACKUP_TABLES.contains(&"workspace_recovery_claims"));
        assert_eq!(BACKUP_TABLES_V7.len(), 23);
        for table in ["server_apps", "server_app_migrations", "workspace_apps"] {
            assert!(BACKUP_TABLES_V7.contains(&table));
            assert!(!BACKUP_TABLES.contains(&table));
        }
        assert!(!BACKUP_TABLES_V7.contains(&"server_app_operations"));
        // v8 备份：25 表 = v7 + instance_settings + account_totp；排除临时运维表与 server_app_operations。
        assert_eq!(BACKUP_TABLES_V8.len(), 25);
        for table in ["instance_settings", "account_totp"] {
            assert!(BACKUP_TABLES_V8.contains(&table));
            assert!(!BACKUP_TABLES_V7.contains(&table));
        }
        for excluded in [
            "server_app_operations",
            "login_throttle",
            "login_challenges",
        ] {
            assert!(!BACKUP_TABLES_V8.contains(&excluded));
        }
        // v12 备份：29 表 = v8 + 类型化内容 4 表。
        assert_eq!(BACKUP_TABLES_V12.len(), 29);
        for table in [
            "content_types",
            "content_entries",
            "content_terms",
            "content_entry_terms",
        ] {
            assert!(BACKUP_TABLES_V12.contains(&table));
            assert!(!BACKUP_TABLES_V8.contains(&table));
        }
        // v13/v14 备份：30 表 = v12 + media_assets（v14 只加账号公开资料列）。
        assert_eq!(BACKUP_TABLES_V13.len(), 30);
        assert!(BACKUP_TABLES_V13.contains(&"media_assets"));
        assert!(!BACKUP_TABLES_V12.contains(&"media_assets"));
        // v15 备份：31 表 = v13 + agent_conversations。
        assert_eq!(BACKUP_TABLES_V15.len(), 31);
        assert!(BACKUP_TABLES_V15.contains(&"agent_conversations"));
        assert!(!BACKUP_TABLES_V13.contains(&"agent_conversations"));
        let v3_payload = payload_with_schema(3, BACKUP_TABLES_V3);
        validate_platform_payload(&v3_payload).unwrap();
        // v4–v6 备份：20 表集合（含 workspace_recovery_claims；v5 仅 RLS 策略、v6 仅实例级临时运维表，均无新备份表）。
        let v4_payload = payload_with_schema(4, BACKUP_TABLES);
        validate_platform_payload(&v4_payload).unwrap();
        let v5_payload = payload_with_schema(5, BACKUP_TABLES);
        validate_platform_payload(&v5_payload).unwrap();
        let v6_payload = payload_with_schema(6, BACKUP_TABLES);
        validate_platform_payload(&v6_payload).unwrap();
        // v7 备份：23 表集合（含服务端应用包平台表；排除 server_app_operations）。
        let v7_payload = payload_with_schema(7, BACKUP_TABLES_V7);
        validate_platform_payload(&v7_payload).unwrap();
        // v8/v9 备份：25 表集合（v9 仅扩展 workspace vault_mode 约束，不增表）。
        let v8_payload = payload_with_schema(8, BACKUP_TABLES_V8);
        validate_platform_payload(&v8_payload).unwrap();
        let v9_payload = payload_with_schema(9, BACKUP_TABLES_V8);
        validate_platform_payload(&v9_payload).unwrap();
        // v10/v11 备份：仍为 25 表集合（v10 仅给 accounts 追加 email 列，v11 仅新增临时令牌表，不增备份表）。
        let v10_payload = payload_with_schema(10, BACKUP_TABLES_V8);
        validate_platform_payload(&v10_payload).unwrap();
        let v11_payload = payload_with_schema(11, BACKUP_TABLES_V8);
        validate_platform_payload(&v11_payload).unwrap();
        // v12 备份：29 表集合（新增类型化内容 4 表）。
        let v12_payload = payload_with_schema(12, BACKUP_TABLES_V12);
        validate_platform_payload(&v12_payload).unwrap();
        // v13/v14 备份：30 表集合（v14 只加账号公开资料列，不增表）。
        let v13_payload = payload_with_schema(13, BACKUP_TABLES_V13);
        validate_platform_payload(&v13_payload).unwrap();
        let v14_payload = payload_with_schema(14, BACKUP_TABLES_V13);
        validate_platform_payload(&v14_payload).unwrap();
        // v15 备份：31 表集合（新增 agent_conversations 归属表）。
        let v15_payload = payload_with_schema(PLATFORM_SCHEMA_VERSION, BACKUP_TABLES_V15);
        validate_platform_payload(&v15_payload).unwrap();
        // 表集合与 schema 版本错配必须 corrupt，不得静默忽略新表/缺表。
        let v4_missing_claims = payload_with_schema(4, BACKUP_TABLES_V3);
        assert_eq!(
            validate_platform_payload(&v4_missing_claims)
                .unwrap_err()
                .code,
            "server-backup.corrupt"
        );
        let v3_extra_claims = payload_with_schema(3, BACKUP_TABLES);
        assert_eq!(
            validate_platform_payload(&v3_extra_claims)
                .unwrap_err()
                .code,
            "server-backup.corrupt"
        );
        let v6_missing_apps = payload_with_schema(6, BACKUP_TABLES_V7);
        assert_eq!(
            validate_platform_payload(&v6_missing_apps)
                .unwrap_err()
                .code,
            "server-backup.corrupt"
        );
        let v7_missing_apps = payload_with_schema(7, BACKUP_TABLES);
        assert_eq!(
            validate_platform_payload(&v7_missing_apps)
                .unwrap_err()
                .code,
            "server-backup.corrupt"
        );
        let v8_missing_new_tables = payload_with_schema(8, BACKUP_TABLES_V7);
        assert_eq!(
            validate_platform_payload(&v8_missing_new_tables)
                .unwrap_err()
                .code,
            "server-backup.corrupt"
        );
        let v7_extra_new_tables = payload_with_schema(7, BACKUP_TABLES_V8);
        assert_eq!(
            validate_platform_payload(&v7_extra_new_tables)
                .unwrap_err()
                .code,
            "server-backup.corrupt"
        );
        // 更高 schema 备份：platform.schema-ahead 拒绝。
        let future = payload_with_schema(PLATFORM_SCHEMA_VERSION + 1, BACKUP_TABLES_V15);
        assert_eq!(
            validate_platform_payload(&future).unwrap_err().code,
            "platform.schema-ahead"
        );
        // 单工作区恢复要求与当前程序同 schema（v10）：旧 v3–v9 备份以 server-backup.unsupported 拒绝。
        for old_payload in [
            &v3_payload,
            &v4_payload,
            &v5_payload,
            &v6_payload,
            &v7_payload,
            &v8_payload,
            &v9_payload,
        ] {
            let err = match plan_single_workspace_restore(old_payload, None, "ws_any") {
                Ok(_) => panic!("旧 schema 备份单工作区恢复必须被拒绝"),
                Err(error) => error,
            };
            assert_eq!(err.code, "server-backup.unsupported");
            assert!(err.message.contains("schema"));
        }
    }

    #[test]
    fn restore_module_support_rejects_unknown_module() {
        let manifest_json = |app_id: &str, version: &str| {
            serde_json::json!({
                "format": "hivepost-app",
                "schema": 1,
                "id": app_id,
                "name": "Module Probe",
                "version": version,
                "publisher": { "id": "hivepost", "namespace": "hivepost" },
                "platformVersion": ">=0.3.0 <0.6.0",
                "runtimeClass": "first-party",
                "dataDomains": { "appData": true, "vault": false, "publicMedia": false },
                "collections": [{
                    "name": "items",
                    "domain": "app-data",
                    "containsPersonalData": false,
                    "exportable": true,
                    "retention": { "policy": "workspace-policy" }
                }],
                "capabilities": [{
                    "id": "db.query",
                    "why": "module probe",
                    "scope": "workspace",
                    "params": {
                        "collections": ["items"],
                        "operations": ["list", "get", "insert", "update", "delete", "count"]
                    }
                }],
                "roles": [{
                    "id": "reader",
                    "name": "Reader",
                    "baseRole": "viewer",
                    "permissions": ["items.read"]
                }],
                "routes": [{
                    "method": "GET",
                    "path": "/items",
                    "permission": "items.read"
                }],
                "publicRoutes": [],
                "entry": { "runtimeModule": app_id, "migrations": "migrations/" },
                "migrations": [{
                    "version": 1,
                    "name": "init",
                    "file": "migrations/0001_init.sql",
                    "sha256": "0".repeat(64),
                    "destructive": false
                }],
                "lifecycle": {
                    "tenantProvision": false,
                    "exportHook": true,
                    "deleteHook": true,
                    "uninstallRetention": "preserve-until-owner-delete"
                },
                "limits": {
                    "maxRowsPerWorkspace": 100,
                    "maxRequestBytes": 4096,
                    "maxExportBytes": 65536
                }
            })
            .to_string()
        };
        {
            let app_id = "app-unknown-module";
            let version = "1.0.0";
            let mut platform = payload_with_schema(8, BACKUP_TABLES_V8);
            platform
                .tables
                .get_mut("server_apps")
                .unwrap()
                .push(serde_json::json!({
                    "app_id": app_id,
                    "manifest_json": manifest_json(app_id, version)
                }));
            let app_data = AppDataPayload {
                format: APP_DATA_PAYLOAD_FORMAT.to_string(),
                format_version: APP_DATA_FORMAT_VERSION,
                schema_version: 8,
                apps: vec![AppDataApp {
                    app_id: app_id.to_string(),
                    artifact_sha256: "a".repeat(64),
                    schema_version: 1,
                    package_files: BTreeMap::new(),
                    collections: BTreeMap::new(),
                }],
            };
            let error = check_restore_module_support(&platform, Some(&app_data)).unwrap_err();
            assert_eq!(error.code, "server-backup.unsupported");
        }
    }
}
