//! 工作区 E2EE 平台仓储层与状态机（ADR 0101 §3–§7，S1 切片 2A）。
//!
//! 本模块只做真实 PostgreSQL 上的仓储与纯服务逻辑：不含 HTTP 路由/鉴权接入、
//! CLI/桌面 UI、设备请求签名绑定策略（切片 2B/3）；备份对象文件闭包与单工作区恢复
//! （切片 4）由 `backup.rs` 实现。
//!
//! 关键约束：
//! - 所有工作区表查询必须带 `workspace_id` 作用域，跨工作区/未知 id 返回通用 `workspace.forbidden`；
//! - 签名目录/信封/恢复包/对象容器复用 `hivepost_core::workspace_vault` 的格式与纯校验；
//! - `cipher_sha256` 一律由服务端对实际容器字节（`containerDigest`）计算，不接受客户端声明；
//! - 服务端/审计/日志不持有或记录 WK、设备私钥、恢复码、明文正文或信封密文正文；
//! - 工作区删除保留脱敏墓碑行（不物理删 `workspaces`，审计外键保留），保留期内不恢复内容读取。

use super::db::{begin_scoped_tx, DbScope, PlatformDb};
use hivepost_core::workspace_vault::{
    canonicalize_value, container_digest, domain_separated_hash_hex, parse_workspace_directory,
    parse_workspace_key_envelope, parse_workspace_recovery_package, validate_object_key,
    validate_workspace_object_for_write, verify_directory_chain, verify_envelope_for_directory,
    DeviceCredential, WorkspaceDirectory, WorkspaceKeyEnvelope, WorkspaceRecoveryClaim,
    WorkspaceRecoveryPackage, MAX_DIRECTORY_BYTES, MAX_ENVELOPE_BYTES, MAX_RECOVERY_PACKAGE_BYTES,
};
use hivepost_core::KernelError;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_postgres::{Client, Row, Transaction};

/// 工作区配额上限（ADR 0110 §5.6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceQuotaLimits {
    pub max_bytes: i64,
    pub max_objects: i64,
    pub max_members: i64,
    pub max_plugins: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceQuotaUsage {
    pub objects: i64,
    pub bytes: i64,
    pub members: i64,
    pub plugins: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceQuotaView {
    pub workspace_id: String,
    pub limits: WorkspaceQuotaLimits,
    pub usage: WorkspaceQuotaUsage,
}

pub const WORKSPACE_DELETE_RETENTION_DAYS_DEFAULT: u32 = 7;
pub const WORKSPACE_DELETE_RETENTION_DAYS_MAX: u32 = 365;
pub const DEFAULT_QUOTA_MAX_BYTES: i64 = 64 * 1024 * 1024 * 1024;
pub const DEFAULT_QUOTA_MAX_OBJECTS: i64 = 200_000;
pub const DEFAULT_QUOTA_MAX_MEMBERS: i32 = 64;
pub const DEFAULT_QUOTA_MAX_PLUGINS: i32 = 64;
pub const MAX_ENVELOPES_PER_WORKSPACE: i64 = 4096;
pub const MAX_OBJECT_METADATA_BYTES: usize = 8 * 1024;
pub const WORKSPACE_DELETE_RETENTION_ENV: &str = "HIVEPOST_WORKSPACE_DELETE_RETENTION_DAYS";

const DELETED_WORKSPACE_NAME: &str = "已删除工作区";
const INVITATION_DEFAULT_TTL_SECS: u64 = 7 * 24 * 60 * 60;
const INVITATION_MAX_TTL_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceError {
    pub code: &'static str,
    pub message: String,
}

impl WorkspaceError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}：{}", self.code, self.message)
    }
}

impl std::error::Error for WorkspaceError {}

fn we(code: &'static str, message: impl Into<String>) -> WorkspaceError {
    WorkspaceError::new(code, message)
}

fn platform_unavailable() -> WorkspaceError {
    we("platform.unavailable", "平台服务暂不可用")
}

fn map_kernel_error(error: KernelError, fallback: &'static str) -> WorkspaceError {
    match error {
        KernelError::Coded { code, message } if code.starts_with("workspace.") => {
            WorkspaceError::new(code, message)
        }
        other => WorkspaceError::new(fallback, other.to_string()),
    }
}

fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut out = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut out);
    hex::encode(out)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn is_lower_hex_exact(value: &str, bytes_len: usize) -> bool {
    value.len() == bytes_len * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn validate_workspace_id_value(value: &str) -> Result<(), WorkspaceError> {
    if !value.starts_with("ws_")
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(we("workspace.forbidden", "工作区 id 非法"));
    }
    Ok(())
}

pub fn validate_workspace_plugin_id(value: &str) -> Result<(), WorkspaceError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed != value
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(we("workspace.plugin", "插件 id 非法"));
    }
    Ok(())
}

fn normalize_workspace_plugin_permissions(raw: &[String]) -> Result<Vec<String>, WorkspaceError> {
    if raw.len() > 64 {
        return Err(we("workspace.plugin", "权限数量超过上限（最多 64 项）"));
    }
    let mut set = BTreeSet::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return Err(we("workspace.plugin", "权限 id 非法"));
        }
        set.insert(trimmed.to_string());
    }
    Ok(set.into_iter().collect())
}

fn parse_workspace_permissions(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn workspace_role_rank(role: &str) -> Option<u8> {
    match role {
        "workspace_owner" => Some(3),
        "workspace_admin" => Some(2),
        "workspace_editor" => Some(1),
        "workspace_viewer" => Some(0),
        _ => None,
    }
}

fn resolve_retention_days(requested: Option<u32>) -> Result<u32, WorkspaceError> {
    let days = match requested {
        Some(days) => days,
        None => match std::env::var(WORKSPACE_DELETE_RETENTION_ENV) {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u32>()
                .map_err(|_| we("workspace.forbidden", "工作区删除保留天数配置非法"))?,
            _ => WORKSPACE_DELETE_RETENTION_DAYS_DEFAULT,
        },
    };
    if days > WORKSPACE_DELETE_RETENTION_DAYS_MAX {
        return Err(we("workspace.forbidden", "工作区删除保留天数超出上限"));
    }
    Ok(days)
}

enum RepoErr {
    Db(tokio_postgres::Error),
    Domain(WorkspaceError),
}

impl From<tokio_postgres::Error> for RepoErr {
    fn from(error: tokio_postgres::Error) -> Self {
        RepoErr::Db(error)
    }
}

fn domain_err<T>(error: WorkspaceError) -> Result<T, RepoErr> {
    Err(RepoErr::Domain(error))
}

// -------------------- 公共请求/视图类型 --------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRootView {
    pub account_id: String,
    pub root_public_key: String,
    pub schema: i32,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceView {
    pub device_id: String,
    pub account_id: String,
    pub sig_public_key: String,
    pub kex_public_key: String,
    pub credential_sha256: String,
    pub label: String,
    pub status: String,
    pub created_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRevocationReport {
    pub device_id: String,
    pub account_id: String,
    pub status: String,
    pub revoked_at_ms: Option<i64>,
    pub already_revoked: bool,
    pub affected_workspaces: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRecord {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub status: String,
    pub vault_mode: String,
    pub key_epoch: u64,
    pub rotation_state: String,
    pub directory_version: u64,
    pub directory_sha256: Option<String>,
    pub deleted_at_ms: Option<i64>,
    pub purge_after_ms: Option<i64>,
    pub content_restricted: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceInitView {
    pub workspace_id: String,
    pub directory_version: u64,
    pub directory_sha256: String,
    pub key_epoch: u64,
    pub envelope_id: String,
    pub recovery_version: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectorySubmitReport {
    pub workspace_id: String,
    pub version: u64,
    pub directory_sha256: String,
    pub key_epoch: u64,
    pub rotation_state: String,
    pub signer_device_id: String,
    pub added_members: Vec<String>,
    pub removed_members: Vec<String>,
    pub rotation_completed: bool,
    pub retired_epoch: Option<u64>,
    pub activated_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeSubmitReport {
    pub workspace_id: String,
    pub envelope_id: String,
    pub recipient_device_id: String,
    pub key_epoch: u64,
    pub envelope_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvitationView {
    pub id: String,
    pub workspace_id: String,
    pub invitee_account_id: String,
    pub role: String,
    pub history_scope: String,
    pub status: String,
    pub invited_by: String,
    pub approved_by_device_id: Option<String>,
    pub invited_key_epoch: u64,
    pub directory_version: Option<u64>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub accepted_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryPackageView {
    pub workspace_id: String,
    pub recovery_version: u64,
    pub package_sha256: String,
    pub updated_by_device_id: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectPutReport {
    pub workspace_id: String,
    pub object_key: String,
    pub object_type: String,
    pub key_epoch: u64,
    pub cipher_sha256: String,
    pub byte_size: i64,
    pub storage_relpath: String,
    pub idempotent: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectDeleteReport {
    pub workspace_id: String,
    pub object_key: String,
    pub deleted_at_ms: i64,
    pub already_deleted: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectRecord {
    pub workspace_id: String,
    pub object_key: String,
    pub object_type: String,
    pub key_epoch: u64,
    pub cipher_sha256: String,
    pub byte_size: i64,
    pub storage_relpath: String,
    pub metadata: Value,
    pub created_at_ms: i64,
    pub deleted_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteWorkspaceReport {
    pub workspace_id: String,
    pub status: String,
    pub retention_days: u32,
    pub deleted_at_ms: i64,
    pub purge_after_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeReport {
    pub workspace_id: String,
    pub purged_objects: i64,
    pub purged_other_rows: i64,
    pub object_files_removed: bool,
    pub purged_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceListView {
    pub workspace_id: String,
    pub slug: String,
    pub name: String,
    pub status: String,
    pub vault_mode: String,
    pub key_epoch: u64,
    pub rotation_state: String,
    pub directory_version: u64,
    pub role: String,
    pub content_restricted: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberView {
    pub account_id: String,
    pub role: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyEpochView {
    pub epoch: u64,
    pub state: String,
    pub directory_version: u64,
    pub started_at_ms: i64,
    pub activated_at_ms: Option<i64>,
    pub retired_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryHeadView {
    pub version: u64,
    pub directory_sha256: String,
    pub key_epoch: u64,
    pub rotation_state: String,
    pub signer_device_id: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDetailView {
    pub workspace: WorkspaceRecord,
    pub role: Option<String>,
    pub metadata_only: bool,
    pub members: Vec<MemberView>,
    pub key_epochs: Vec<KeyEpochView>,
    pub directory_head: Option<DirectoryHeadView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryView {
    pub workspace_id: String,
    pub version: u64,
    pub directory_sha256: String,
    pub directory: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeView {
    pub envelope_id: String,
    pub workspace_id: String,
    pub key_epoch: u64,
    pub recipient_account_id: String,
    pub recipient_device_id: String,
    pub sender_device_id: String,
    pub envelope_sha256: String,
    pub created_at_ms: i64,
    pub envelope: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryPackageFetchView {
    pub workspace_id: String,
    pub recovery_version: u64,
    pub package_sha256: String,
    pub updated_by_device_id: String,
    pub created_at_ms: i64,
    pub package: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryPackageRecoveryView {
    pub workspace_id: String,
    pub recovery_version: u64,
    pub package_sha256: String,
    pub updated_by_device_id: String,
    pub created_at_ms: i64,
    pub package: Value,
    pub directory_version: u64,
    pub directory_sha256: String,
    pub key_epoch: u64,
    pub rotation_state: String,
}

/// 幂等快速路径查询结果：请求语义指纹与首次接受的紧凑结果 JSON。
#[derive(Debug, Clone)]
pub struct RecoveryClaimLookup {
    pub request_sha256: String,
    pub result_json: String,
}

#[derive(Debug, Clone)]
pub struct SubmitRecoveryClaimRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub claim: WorkspaceRecoveryClaim,
    pub directory: WorkspaceDirectory,
    pub envelopes: Vec<WorkspaceKeyEnvelope>,
    pub recovery_package: WorkspaceRecoveryPackage,
    pub request_sha256: String,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct RecoveryClaimSubmitOutcome {
    /// 首次接受结果或事务内幂等命中的既有结果（紧凑 JSON，原样返回）。
    pub result_json: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryClaimResultView {
    accepted: bool,
    workspace_id: String,
    claim_id: String,
    account_id: String,
    device_id: String,
    directory_version: u64,
    directory_sha256: String,
    key_epoch: u64,
    rotation_state: String,
    rotation_target_epoch: u64,
    recovery_version: u64,
    recovery_package_sha256: String,
    retained_epochs: Vec<u64>,
    envelopes_stored: usize,
    notified_accounts: usize,
}

#[derive(Debug, Clone)]
pub struct RevokeInvitationRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub invitation_id: String,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct CreateWorkspaceRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: Option<String>,
    pub slug: String,
    pub name: String,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct CreateOrdinaryWorkspaceRequest {
    pub actor_account_id: String,
    pub workspace_id: Option<String>,
    pub slug: String,
    pub name: String,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct InitializeWorkspaceRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub directory: WorkspaceDirectory,
    pub envelope: WorkspaceKeyEnvelope,
    pub recovery_package: WorkspaceRecoveryPackage,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct SubmitDirectoryRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub directory: WorkspaceDirectory,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct RemoveMemberRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub member_account_id: String,
    pub directory: WorkspaceDirectory,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct SubmitEnvelopeRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub envelope: WorkspaceKeyEnvelope,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct CreateInvitationRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub invitee_account_id: String,
    pub role: String,
    pub history_scope: String,
    pub grant_history: bool,
    pub expires_in_secs: Option<u64>,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct AcceptInvitationRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub invitation_id: String,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct SubmitRecoveryPackageRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub package: WorkspaceRecoveryPackage,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct PutObjectRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub container: Vec<u8>,
    pub metadata: Option<Value>,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct DeleteObjectRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub object_key: String,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct DeleteWorkspaceRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub confirm_name: String,
    pub retention_days: Option<u32>,
    pub request_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspacePluginRecord {
    pub workspace_id: String,
    pub plugin_id: String,
    pub enabled: bool,
    pub granted_permissions: Vec<String>,
    pub updated_by: Option<String>,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspacePluginListView {
    pub workspace_id: String,
    pub role: String,
    pub plugins: Vec<WorkspacePluginRecord>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspacePluginAuthorization {
    pub workspace_id: String,
    pub plugin_id: String,
    pub role: String,
    pub enabled: bool,
    pub granted_permissions: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub enum WorkspacePluginMinRole {
    Viewer,
    Editor,
}

#[derive(Debug, Clone)]
pub struct SetWorkspacePluginRequest {
    pub actor_account_id: String,
    pub actor_device_id: String,
    pub workspace_id: String,
    pub plugin_id: String,
    pub enabled: bool,
    pub granted_permissions: Vec<String>,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct RegisterAccountRootRequest {
    pub account_id: String,
    pub root_public_key: String,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct RegisterDeviceRequest {
    pub actor_account_id: String,
    pub credential: DeviceCredential,
    pub request_id: String,
}

#[derive(Debug, Clone)]
pub struct RevokeDeviceRequest {
    pub actor_account_id: String,
    pub device_id: String,
    pub request_id: String,
}

#[derive(Debug, Clone)]
struct WorkspaceRow {
    id: String,
    slug: String,
    name: String,
    status: String,
    vault_mode: String,
    key_epoch: i64,
    rotation_state: String,
    directory_version: i64,
    directory_sha256: Option<String>,
    deleted_at_ms: Option<i64>,
    purge_after_ms: Option<i64>,
    content_restricted: bool,
    created_at_ms: i64,
    updated_at_ms: i64,
}

impl WorkspaceRow {
    fn to_record(&self) -> WorkspaceRecord {
        WorkspaceRecord {
            id: self.id.clone(),
            slug: self.slug.clone(),
            name: self.name.clone(),
            status: self.status.clone(),
            vault_mode: self.vault_mode.clone(),
            key_epoch: self.key_epoch.max(0) as u64,
            rotation_state: self.rotation_state.clone(),
            directory_version: self.directory_version.max(0) as u64,
            directory_sha256: self.directory_sha256.clone(),
            deleted_at_ms: self.deleted_at_ms,
            purge_after_ms: self.purge_after_ms,
            content_restricted: self.content_restricted,
            created_at_ms: self.created_at_ms,
            updated_at_ms: self.updated_at_ms,
        }
    }
}

#[derive(Debug, Clone)]
struct DeviceRow {
    device_id: String,
    account_id: String,
    sig_public_key: String,
    kex_public_key: String,
    credential_sha256: String,
    label: String,
    status: String,
    created_at_ms: i64,
    revoked_at_ms: Option<i64>,
}

impl DeviceRow {
    fn to_view(&self) -> DeviceView {
        DeviceView {
            device_id: self.device_id.clone(),
            account_id: self.account_id.clone(),
            sig_public_key: self.sig_public_key.clone(),
            kex_public_key: self.kex_public_key.clone(),
            credential_sha256: self.credential_sha256.clone(),
            label: self.label.clone(),
            status: self.status.clone(),
            created_at_ms: self.created_at_ms,
            revoked_at_ms: self.revoked_at_ms,
        }
    }
}

const WORKSPACE_COLUMNS: &str = "id, slug, name, status, vault_mode, key_epoch, rotation_state, \
    directory_version, directory_sha256, \
    (EXTRACT(EPOCH FROM deleted_at) * 1000)::bigint, \
    (EXTRACT(EPOCH FROM purge_after) * 1000)::bigint, \
    content_restricted, \
    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint, \
    (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint";

fn workspace_from_row(row: &Row) -> WorkspaceRow {
    WorkspaceRow {
        id: row.get(0),
        slug: row.get(1),
        name: row.get(2),
        status: row.get(3),
        vault_mode: row.get(4),
        key_epoch: row.get(5),
        rotation_state: row.get(6),
        directory_version: row.get(7),
        directory_sha256: row.get(8),
        deleted_at_ms: row.get(9),
        purge_after_ms: row.get(10),
        content_restricted: row.get(11),
        created_at_ms: row.get(12),
        updated_at_ms: row.get(13),
    }
}

const DEVICE_COLUMNS: &str = "device_id, account_id, sig_public_key, kex_public_key, \
    credential_sha256, label, status, \
    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint, \
    (EXTRACT(EPOCH FROM revoked_at) * 1000)::bigint";

fn device_from_row(row: &Row) -> DeviceRow {
    DeviceRow {
        device_id: row.get(0),
        account_id: row.get(1),
        sig_public_key: row.get(2),
        kex_public_key: row.get(3),
        credential_sha256: row.get(4),
        label: row.get(5),
        status: row.get(6),
        created_at_ms: row.get(7),
        revoked_at_ms: row.get(8),
    }
}

async fn fetch_workspace(
    tx: &Transaction<'_>,
    workspace_id: &str,
    lock: bool,
) -> Result<Option<WorkspaceRow>, tokio_postgres::Error> {
    let sql = if lock {
        format!(
            "SELECT {WORKSPACE_COLUMNS} FROM hivepost_platform.workspaces WHERE id = $1 FOR UPDATE"
        )
    } else {
        format!("SELECT {WORKSPACE_COLUMNS} FROM hivepost_platform.workspaces WHERE id = $1")
    };
    let row = tx.query_opt(&sql, &[&workspace_id]).await?;
    Ok(row.as_ref().map(workspace_from_row))
}

async fn fetch_device(
    tx: &Transaction<'_>,
    device_id: &str,
) -> Result<Option<DeviceRow>, tokio_postgres::Error> {
    let sql = format!(
        "SELECT {DEVICE_COLUMNS} FROM hivepost_platform.account_devices WHERE device_id = $1"
    );
    let row = tx.query_opt(&sql, &[&device_id]).await?;
    Ok(row.as_ref().map(device_from_row))
}

async fn fetch_membership_role(
    tx: &Transaction<'_>,
    workspace_id: &str,
    account_id: &str,
) -> Result<Option<String>, tokio_postgres::Error> {
    let row = tx
        .query_opt(
            "SELECT role_id FROM hivepost_platform.workspace_memberships
             WHERE workspace_id = $1 AND account_id = $2 AND status = 'active'",
            &[&workspace_id, &account_id],
        )
        .await?;
    Ok(row.map(|row| row.get(0)))
}

async fn account_exists(
    tx: &Transaction<'_>,
    account_id: &str,
) -> Result<bool, tokio_postgres::Error> {
    let row = tx
        .query_opt(
            "SELECT 1 FROM hivepost_platform.accounts WHERE id = $1",
            &[&account_id],
        )
        .await?;
    Ok(row.is_some())
}

async fn is_instance_admin(
    tx: &Transaction<'_>,
    account_id: &str,
) -> Result<bool, tokio_postgres::Error> {
    let row = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants
             WHERE account_id = $1 AND role_id = 'instance_admin')",
            &[&account_id],
        )
        .await?;
    Ok(row.get(0))
}

async fn load_head_directory(
    tx: &Transaction<'_>,
    workspace: &WorkspaceRow,
) -> Result<Option<WorkspaceDirectory>, RepoErr> {
    if workspace.directory_version <= 0 {
        return Ok(None);
    }
    let row = tx
        .query_opt(
            "SELECT document_json FROM hivepost_platform.workspace_directories
             WHERE workspace_id = $1 AND version = $2",
            &[&workspace.id, &workspace.directory_version],
        )
        .await?;
    let Some(row) = row else {
        return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
    };
    let document_json: String = row.get(0);
    let directory = parse_workspace_directory(document_json.as_bytes())
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.directory")))?;
    directory
        .verify_signature()
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.directory")))?;
    Ok(Some(directory))
}

#[allow(clippy::too_many_arguments)]
async fn insert_audit(
    tx: &Transaction<'_>,
    scope: &str,
    workspace_id: Option<&str>,
    actor_type: &str,
    actor_id: Option<&str>,
    action: &str,
    outcome: &str,
    request_id: Option<&str>,
    target_type: Option<&str>,
    target_id: Option<&str>,
    detail: Value,
) -> Result<(), tokio_postgres::Error> {
    tx.execute(
        "INSERT INTO hivepost_platform.audit_events
         (scope, workspace_id, actor_type, actor_id, action, outcome, request_id, target_type, target_id, detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        &[
            &scope,
            &workspace_id,
            &actor_type,
            &actor_id,
            &action,
            &outcome,
            &request_id,
            &target_type,
            &target_id,
            &detail,
        ],
    )
    .await?;
    Ok(())
}

fn require_active_workspace(
    workspace: Option<&WorkspaceRow>,
    allow_archived: bool,
) -> Result<&WorkspaceRow, WorkspaceError> {
    let Some(workspace) = workspace else {
        return Err(we("workspace.forbidden", "工作区不存在或无权访问"));
    };
    if workspace.status == "deleted" || workspace.content_restricted {
        return Err(we("workspace.deleted", "工作区已删除或内容访问已受限"));
    }
    if workspace.vault_mode != "workspace_e2ee" {
        return Err(we(
            "workspace.directory",
            "该工作区不是 workspace_e2ee 模式",
        ));
    }
    if workspace.status == "archived" && !allow_archived {
        return Err(we("workspace.forbidden", "已归档工作区只读"));
    }
    if !matches!(workspace.status.as_str(), "active" | "archived") {
        return Err(we("workspace.forbidden", "工作区状态不可用"));
    }
    Ok(workspace)
}

async fn require_actor_device(
    tx: &Transaction<'_>,
    actor_account_id: &str,
    actor_device_id: &str,
    code: &'static str,
) -> Result<DeviceRow, RepoErr> {
    let Some(device) = fetch_device(tx, actor_device_id).await? else {
        return domain_err(we(code, "设备未登记"));
    };
    if device.account_id != actor_account_id {
        return domain_err(we("workspace.forbidden", "设备不属于当前账号"));
    }
    if device.status != "active" {
        return domain_err(we("workspace.device-revoked", "设备已撤销"));
    }
    Ok(device)
}

fn directory_device_member<'a>(
    directory: &'a WorkspaceDirectory,
    device_id: &str,
) -> Option<(
    &'a hivepost_core::workspace_vault::DirectoryMember,
    &'a hivepost_core::workspace_vault::DirectoryDevice,
)> {
    directory.device_entry(device_id)
}

async fn validate_directory_devices_against_db(
    tx: &Transaction<'_>,
    directory: &WorkspaceDirectory,
) -> Result<(), RepoErr> {
    for member in &directory.members {
        let account = tx
            .query_opt(
                "SELECT status FROM hivepost_platform.accounts WHERE id = $1",
                &[&member.account_id],
            )
            .await?;
        match account {
            Some(row) if row.get::<_, String>(0) == "active" => {}
            _ => {
                return domain_err(we("workspace.directory", "目录成员账号不存在或不可用"));
            }
        }
        for device in &member.devices {
            let Some(stored) = fetch_device(tx, &device.device_id).await? else {
                return domain_err(we("workspace.directory", "目录设备未登记"));
            };
            if stored.status != "active" {
                return domain_err(we("workspace.device-revoked", "目录包含已撤销设备"));
            }
            if stored.account_id != member.account_id
                || stored.sig_public_key != device.sig_public_key
                || stored.kex_public_key != device.kex_public_key
                || stored.credential_sha256 != device.credential_sha256
            {
                return domain_err(we(
                    "workspace.directory",
                    "目录设备公钥/凭证摘要与登记记录不一致",
                ));
            }
        }
    }
    Ok(())
}

async fn require_directory_signer_actor(
    tx: &Transaction<'_>,
    directory: &WorkspaceDirectory,
    actor_account_id: &str,
    actor_device_id: &str,
    require_owner_admin: bool,
) -> Result<(), RepoErr> {
    let Some((member, _)) = directory_device_member(directory, actor_device_id) else {
        return domain_err(we("workspace.forbidden", "当前设备不在目录 active 设备中"));
    };
    if member.account_id != actor_account_id {
        return domain_err(we("workspace.forbidden", "当前设备不属于操作账号"));
    }
    if require_owner_admin && !matches!(member.role.as_str(), "workspace_owner" | "workspace_admin")
    {
        return domain_err(we("workspace.directory", "该操作需要 Owner/Admin 设备"));
    }
    let device =
        require_actor_device(tx, actor_account_id, actor_device_id, "workspace.forbidden").await?;
    if device.status != "active" {
        return domain_err(we("workspace.device-revoked", "设备已撤销"));
    }
    Ok(())
}

async fn validate_recovery_package_for_workspace(
    tx: &Transaction<'_>,
    workspace: &WorkspaceRow,
    directory: &WorkspaceDirectory,
    actor_device_id: &str,
    package: &WorkspaceRecoveryPackage,
    expected_epochs: &[u64],
) -> Result<(String, String, i64), RepoErr> {
    if package.workspace_id != workspace.id {
        return domain_err(we(
            "workspace.recovery",
            "恢复包 workspaceId 与工作区不一致",
        ));
    }
    package
        .validate_shape()
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.recovery")))?;
    let package_json = package
        .canonical_json()
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.recovery")))?;
    if package_json.len() > MAX_RECOVERY_PACKAGE_BYTES {
        return domain_err(we("workspace.quota", "恢复包超过 256 KiB 上限"));
    }
    if package.updated_by_device_id != actor_device_id {
        return domain_err(we(
            "workspace.recovery",
            "恢复包 updatedByDeviceId 必须为当前上传设备",
        ));
    }
    let Some((member, device_entry)) = directory_device_member(directory, actor_device_id) else {
        return domain_err(we(
            "workspace.recovery",
            "上传设备不在当前目录 active 设备中",
        ));
    };
    if !matches!(member.role.as_str(), "workspace_owner" | "workspace_admin") {
        return domain_err(we(
            "workspace.recovery",
            "恢复包只能由 Owner/Admin 设备上传",
        ));
    }
    let stored = require_actor_device(
        tx,
        &member.account_id,
        actor_device_id,
        "workspace.recovery",
    )
    .await?;
    if stored.sig_public_key != device_entry.sig_public_key {
        return domain_err(we("workspace.recovery", "恢复包签名设备公钥与目录不一致"));
    }
    package
        .verify_signature(&stored.sig_public_key)
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.recovery")))?;
    if package.key_epochs != expected_epochs {
        return domain_err(we(
            "workspace.recovery",
            "恢复包 keyEpochs 必须覆盖且等于当前保留 epoch 集合",
        ));
    }
    let package_json = String::from_utf8(package_json)
        .map_err(|_| RepoErr::Domain(we("workspace.recovery", "恢复包 JSON 编码非法")))?;
    let package_sha256 = sha256_hex(package_json.as_bytes());
    Ok((
        package_json,
        package_sha256,
        package.recovery_version as i64,
    ))
}

fn ensure_recovery_version_monotonic(
    existing_max: Option<i64>,
    candidate_version: i64,
) -> Result<(), WorkspaceError> {
    match existing_max {
        None if candidate_version >= 1 => Ok(()),
        Some(max) if candidate_version > max => Ok(()),
        _ => Err(we(
            "workspace.recovery",
            "恢复包版本必须单调递增且不可覆盖已有版本",
        )),
    }
}

async fn verify_envelope_against_directory(
    tx: &Transaction<'_>,
    envelope: &WorkspaceKeyEnvelope,
    directory: &WorkspaceDirectory,
    allow_retired_epoch_for_account: Option<&str>,
) -> Result<(), RepoErr> {
    envelope
        .validate_shape()
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope")))?;
    if envelope.workspace_id != directory.workspace_id {
        return domain_err(we(
            "workspace.key-envelope",
            "信封 workspaceId 与目录不一致",
        ));
    }
    let Some((recipient_member, recipient_device)) = directory.device_entry(&envelope.device_id)
    else {
        return domain_err(we(
            "workspace.key-envelope",
            "收件设备不在目录 active 设备中",
        ));
    };
    if recipient_member.account_id != envelope.member_id {
        return domain_err(we(
            "workspace.key-envelope",
            "信封 memberId 与收件成员不一致",
        ));
    }
    if recipient_device.kex_public_key != envelope.recipient_key_agreement_public_key {
        return domain_err(we("workspace.key-envelope", "信封收件公钥与目录设备不一致"));
    }
    let Some((sender_member, sender_device)) = directory.device_entry(&envelope.sender_device_id)
    else {
        return domain_err(we(
            "workspace.key-envelope",
            "发送设备不在目录 active 设备中",
        ));
    };
    if !matches!(
        sender_member.role.as_str(),
        "workspace_owner" | "workspace_admin"
    ) {
        return domain_err(we("workspace.key-envelope", "发送设备不属于 Owner/Admin"));
    }
    let current_or_target = envelope.key_epoch == directory.key_epoch
        || (directory.rotation_state == "pending"
            && directory
                .rotation
                .as_ref()
                .is_some_and(|rotation| envelope.key_epoch == rotation.target_epoch));
    if !current_or_target {
        let retired_epoch = tx
            .query_opt(
                "SELECT 1 FROM hivepost_platform.workspace_key_epochs
                 WHERE workspace_id = $1 AND epoch = $2 AND state = 'retired'",
                &[&directory.workspace_id, &(envelope.key_epoch as i64)],
            )
            .await?;
        let allowed_account = allow_retired_epoch_for_account
            .filter(|account| *account == recipient_member.account_id);
        let pending_full = if let Some(account_id) = allowed_account {
            tx.query_opt(
                "SELECT 1 FROM hivepost_platform.workspace_invitations
                 WHERE workspace_id = $1 AND invitee_account_id = $2
                   AND status = 'pending' AND history_scope = 'full'",
                &[&directory.workspace_id, &account_id],
            )
            .await?
            .is_some()
        } else {
            false
        };
        if retired_epoch.is_none() || !pending_full {
            return domain_err(we(
                "workspace.key-envelope",
                "信封 keyEpoch 不是当前活动/轮换目标 epoch，且无 full 历史授权",
            ));
        }
    }
    envelope
        .verify_signature(&sender_device.sig_public_key)
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope")))?;
    Ok(())
}

const INVITATION_COLUMNS: &str = "id, workspace_id, invitee_account_id, role_id, history_scope, \
    status, invited_by, approved_by_device_id, invited_key_epoch, directory_version, \
    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint, \
    (EXTRACT(EPOCH FROM expires_at) * 1000)::bigint, \
    (EXTRACT(EPOCH FROM accepted_at) * 1000)::bigint";

fn invitation_from_row(row: &Row) -> InvitationView {
    InvitationView {
        id: row.get(0),
        workspace_id: row.get(1),
        invitee_account_id: row.get(2),
        role: row.get(3),
        history_scope: row.get(4),
        status: row.get(5),
        invited_by: row.get(6),
        approved_by_device_id: row.get(7),
        invited_key_epoch: row.get::<_, i64>(8).max(0) as u64,
        directory_version: row.get::<_, Option<i64>>(9).map(|v| v.max(0) as u64),
        created_at_ms: row.get(10),
        expires_at_ms: row.get(11),
        accepted_at_ms: row.get(12),
    }
}

async fn require_active_directory_device(
    tx: &Transaction<'_>,
    directory: &WorkspaceDirectory,
    account_id: &str,
    device_id: &str,
) -> Result<DeviceRow, RepoErr> {
    let Some(device) = fetch_device(tx, device_id).await? else {
        return domain_err(we("workspace.device-revoked", "设备未登记或已撤销"));
    };
    if device.account_id != account_id {
        return domain_err(we("workspace.forbidden", "设备不属于当前账号"));
    }
    if device.status != "active" {
        return domain_err(we("workspace.device-revoked", "设备已撤销"));
    }
    let Some((member, entry)) = directory.device_entry(device_id) else {
        return domain_err(we(
            "workspace.device-revoked",
            "设备不在当前目录 active 设备中",
        ));
    };
    if member.account_id != account_id
        || entry.sig_public_key != device.sig_public_key
        || entry.kex_public_key != device.kex_public_key
        || entry.credential_sha256 != device.credential_sha256
    {
        return domain_err(we("workspace.device-revoked", "设备与当前目录不一致"));
    }
    Ok(device)
}

const DOMAIN_RECOVERY_CLAIM_REQUEST: &str = "hivepost-recovery-claim-request/v1";

fn map_claim_kernel_error(error: KernelError) -> WorkspaceError {
    match error {
        KernelError::Coded { message, .. } => we("workspace.recovery-claim", message),
        other => we("workspace.recovery-claim", other.to_string()),
    }
}

/// 请求语义指纹（ADR 0104 §4.3.1）：JSON 空白/键顺序不影响；任何字段/信封/包/目录变化都会改变。
pub fn recovery_claim_request_sha256(
    claim: &WorkspaceRecoveryClaim,
    directory: &WorkspaceDirectory,
    envelopes: &[WorkspaceKeyEnvelope],
    recovery_package: &WorkspaceRecoveryPackage,
) -> Result<String, KernelError> {
    let claim_sha256 = sha256_hex(&claim.canonical_json()?);
    let directory_sha256 = directory.directory_sha256()?;
    let mut ordered: Vec<(u64, String)> = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        ordered.push((envelope.key_epoch, sha256_hex(&envelope.canonical_json()?)));
    }
    ordered.sort_by_key(|(epoch, _)| *epoch);
    let envelope_shas: Vec<String> = ordered.into_iter().map(|(_, sha)| sha).collect();
    let recovery_package_sha256 = sha256_hex(&recovery_package.canonical_json()?);
    let document = json!({
        "claimSha256": claim_sha256,
        "directorySha256": directory_sha256,
        "envelopeShas": envelope_shas,
        "recoveryPackageSha256": recovery_package_sha256,
    });
    let canonical = canonicalize_value(&document)?;
    Ok(domain_separated_hash_hex(
        DOMAIN_RECOVERY_CLAIM_REQUEST,
        &canonical,
    ))
}

async fn require_active_account_row(tx: &Transaction<'_>, account_id: &str) -> Result<(), RepoErr> {
    let row = tx
        .query_opt(
            "SELECT status FROM hivepost_platform.accounts WHERE id = $1",
            &[&account_id],
        )
        .await?;
    match row {
        Some(row) if row.get::<_, String>(0) == "active" => Ok(()),
        _ => domain_err(we("workspace.recovery-denied", "账号不存在或已停用")),
    }
}

/// 恢复准入触发条件（ADR 0104 §5.1）：head 目录中不得存在任何可用的
/// Owner/Admin active 目录设备（设备 active 且归属/公钥/凭证摘要与目录条目一致）。
/// 已撤销/未登记/公钥不一致设备不阻断；普通成员设备不参与检查。
async fn ensure_recovery_trigger_satisfied(
    tx: &Transaction<'_>,
    directory: &WorkspaceDirectory,
) -> Result<(), RepoErr> {
    for member in &directory.members {
        if member.status != "active" {
            continue;
        }
        if !matches!(member.role.as_str(), "workspace_owner" | "workspace_admin") {
            continue;
        }
        for entry in &member.devices {
            let row = tx
                .query_opt(
                    "SELECT account_id, sig_public_key, kex_public_key, credential_sha256, status
                     FROM hivepost_platform.account_devices WHERE device_id = $1",
                    &[&entry.device_id],
                )
                .await?;
            let Some(row) = row else {
                continue;
            };
            let account_id: String = row.get(0);
            let sig_public_key: String = row.get(1);
            let kex_public_key: String = row.get(2);
            let credential_sha256: String = row.get(3);
            let status: String = row.get(4);
            if status == "active"
                && account_id == member.account_id
                && sig_public_key == entry.sig_public_key
                && kex_public_key == entry.kex_public_key
                && credential_sha256 == entry.credential_sha256
            {
                return domain_err(we(
                    "workspace.recovery-denied",
                    "目录中仍存在可用的 Owner/Admin active 设备，请走既有安全码设备新增流程",
                ));
            }
        }
    }
    Ok(())
}

fn is_unique_violation(error: &tokio_postgres::Error) -> bool {
    error
        .as_db_error()
        .is_some_and(|db| db.code().code() == "23505")
}

// -------------------- 仓储实现 --------------------

pub struct WorkspaceE2eeRepository {
    db: Arc<PlatformDb>,
    data_dir: PathBuf,
}

impl WorkspaceE2eeRepository {
    pub fn new(db: Arc<PlatformDb>, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            db,
            data_dir: data_dir.into(),
        }
    }

    async fn with_tx<T, F>(&self, operation: F) -> Result<T, WorkspaceError>
    where
        F: for<'a> Fn(
            &'a mut Client,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<Result<T, WorkspaceError>, tokio_postgres::Error>>
                    + Send
                    + 'a,
            >,
        >,
    {
        match self.db.run(operation).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(platform_unavailable()),
        }
    }

    /// 设备请求 nonce 共享防重放（ADR 0106 §4.2）：验签通过后独立短事务记录并提交。
    /// 返回 `Ok(())` 表示首次记录/过期接管；窗口内重放返回 `workspace.request-replay`；
    /// 存储故障经 `with_tx` 映射为 `platform.unavailable`（fail-closed，不回退进程内）。
    pub async fn record_device_request_nonce(
        &self,
        device_id: &str,
        nonce: &str,
    ) -> Result<(), WorkspaceError> {
        let device_id = device_id.to_string();
        let nonce = nonce.to_string();
        self.with_tx(move |client| {
            let device_id = device_id.clone();
            let nonce = nonce.clone();
            Box::pin(async move {
                // 两张共享运维表为实例级、不启用工作区 RLS，无需作用域 GUC；TTL 固定 10 分钟。
                let tx = client.transaction().await?;
                tx.execute(
                    "DELETE FROM hivepost_platform.workspace_request_nonces
                     WHERE device_id = $1 AND expires_at <= now()",
                    &[&device_id],
                )
                .await?;
                tx.execute(
                    "DELETE FROM hivepost_platform.workspace_request_nonces
                     WHERE ctid IN (
                         SELECT ctid FROM hivepost_platform.workspace_request_nonces
                          WHERE expires_at <= now()
                          LIMIT 256
                     )",
                    &[],
                )
                .await?;
                let row = tx
                    .query_opt(
                        "INSERT INTO hivepost_platform.workspace_request_nonces
                         (device_id, nonce, expires_at)
                         VALUES ($1, $2, now() + interval '600 seconds')
                         ON CONFLICT (device_id, nonce) DO UPDATE
                            SET expires_at = EXCLUDED.expires_at
                          WHERE hivepost_platform.workspace_request_nonces.expires_at <= now()
                         RETURNING device_id",
                        &[&device_id, &nonce],
                    )
                    .await?;
                if row.is_some() {
                    tx.commit().await?;
                    Ok(Ok(()))
                } else {
                    let _ = tx.rollback().await;
                    Ok(Err(we(
                        "workspace.request-replay",
                        "设备请求 nonce 在窗口内重放",
                    )))
                }
            })
        })
        .await
    }

    /// 幂等快速路径：按 `(workspace_id, claim_id)` 查询已接受记录（ADR 0104 §4.3 步骤 4）。
    pub async fn lookup_recovery_claim(
        &self,
        workspace_id: &str,
        claim_id: &str,
    ) -> Result<Option<RecoveryClaimLookup>, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let workspace_id = workspace_id.to_string();
        let claim_id = claim_id.to_string();
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let claim_id = claim_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<Option<RecoveryClaimLookup>, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    let _workspace = require_active_workspace(workspace_opt.as_ref(), true)
                        .map_err(RepoErr::Domain)?;
                    let row = tx
                        .query_opt(
                            "SELECT request_sha256, result_json
                             FROM hivepost_platform.workspace_recovery_claims
                             WHERE workspace_id = $1 AND claim_id = $2",
                            &[&workspace_id, &claim_id],
                        )
                        .await?;
                    Ok(row.map(|row| RecoveryClaimLookup {
                        request_sha256: row.get(0),
                        result_json: row.get(1),
                    }))
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 恢复模式只读读取最新恢复包密文（ADR 0104 §4.2）：要求工作区稳态、
    /// 目录中无任何可用 Owner/Admin active 目录设备、会话账号为 active Owner/Admin 成员、
    /// 设备 active 且属于该账号；不要求设备已在目录中。
    pub async fn get_recovery_package_for_recovery(
        &self,
        account_id: &str,
        device_id: &str,
        workspace_id: &str,
    ) -> Result<RecoveryPackageRecoveryView, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let device_id = device_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let device_id = device_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<RecoveryPackageRecoveryView, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), true)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    if workspace.rotation_state != "steady" {
                        return domain_err(we(
                            "workspace.rotation-pending",
                            "轮换未完成，暂不能以恢复模式读取恢复包",
                        ));
                    }
                    let Some(head) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                    };
                    let head_sha = head.directory_sha256().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    if workspace.directory_sha256.as_deref() != Some(head_sha.as_str()) {
                        return domain_err(we(
                            "workspace.directory",
                            "工作区 head 目录哈希缓存不一致",
                        ));
                    }
                    if workspace.key_epoch != head.key_epoch as i64
                        || workspace.rotation_state != head.rotation_state
                    {
                        return domain_err(we(
                            "workspace.key-epoch",
                            "工作区 epoch/轮换状态缓存与目录不一致",
                        ));
                    }
                    ensure_recovery_trigger_satisfied(&tx, &head).await?;
                    require_active_account_row(&tx, &account_id).await?;
                    let role = fetch_membership_role(&tx, &workspace_id, &account_id).await?;
                    if !matches!(
                        role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we(
                            "workspace.recovery-denied",
                            "仅工作区 Owner/Admin 成员可走恢复模式读取恢复包",
                        ));
                    }
                    let Some(device) = fetch_device(&tx, &device_id).await? else {
                        return domain_err(we("workspace.device-revoked", "设备未登记或已撤销"));
                    };
                    if device.account_id != account_id {
                        return domain_err(we("workspace.forbidden", "设备不属于当前账号"));
                    }
                    if device.status != "active" {
                        return domain_err(we("workspace.device-revoked", "设备已撤销"));
                    }
                    let row = tx
                        .query_opt(
                            "SELECT recovery_version, package_sha256, package_json,
                                    updated_by_device_id,
                                    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_recovery_packages
                             WHERE workspace_id = $1
                             ORDER BY recovery_version DESC LIMIT 1",
                            &[&workspace_id],
                        )
                        .await?;
                    let Some(row) = row else {
                        return domain_err(we("workspace.recovery", "恢复包不存在"));
                    };
                    let recovery_version: i64 = row.get(0);
                    let package_sha256: String = row.get(1);
                    let package_json: String = row.get(2);
                    if sha256_hex(package_json.as_bytes()) != package_sha256 {
                        return domain_err(we("workspace.recovery", "恢复包存储摘要不一致"));
                    }
                    parse_workspace_recovery_package(package_json.as_bytes()).map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.recovery"))
                    })?;
                    let package: Value = serde_json::from_str(&package_json).map_err(|_| {
                        RepoErr::Domain(we("workspace.recovery", "恢复包 JSON 非法"))
                    })?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&account_id),
                        "workspace.recovery.read",
                        "success",
                        None,
                        Some("workspace_recovery_package"),
                        Some(&recovery_version.to_string()),
                        json!({
                            "workspaceId": workspace_id,
                            "recoveryVersion": recovery_version,
                            "directoryVersion": workspace.directory_version,
                            "keyEpoch": workspace.key_epoch,
                        }),
                    )
                    .await?;
                    Ok(RecoveryPackageRecoveryView {
                        workspace_id: workspace_id.clone(),
                        recovery_version: recovery_version.max(0) as u64,
                        package_sha256,
                        updated_by_device_id: row.get(3),
                        created_at_ms: row.get(4),
                        package,
                        directory_version: workspace.directory_version.max(0) as u64,
                        directory_sha256: head_sha,
                        key_epoch: workspace.key_epoch.max(0) as u64,
                        rotation_state: workspace.rotation_state.clone(),
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 提交工作区恢复准入（ADR 0104 §5.2，单事务锁工作区行）：
    /// 校验触发条件/claim/恢复目录/全保留 epoch 信封承诺/恢复包版本，
    /// 同事务写入 pending 目录、E+1 pending epoch、全部保留 epoch 信封、新恢复包、
    /// 幂等记录、审计与其他 active 成员安全通知；任一失败整体回滚零残留。
    pub async fn submit_recovery_claim(
        &self,
        request: SubmitRecoveryClaimRequest,
    ) -> Result<RecoveryClaimSubmitOutcome, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let claim = request.claim;
        let directory = request.directory;
        let envelopes = request.envelopes;
        let recovery_package = request.recovery_package;
        let request_sha256 = request.request_sha256;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let claim = claim.clone();
            let directory = directory.clone();
            let envelopes = envelopes.clone();
            let recovery_package = recovery_package.clone();
            let request_sha256 = request_sha256.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<String, RepoErr> = async {
                    // 1. 锁工作区行（并发提交串行化）。
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    // 2. 事务内幂等复查（并发同 claimId 串行后命中原结果）。
                    let existing_claim = tx
                        .query_opt(
                            "SELECT request_sha256, result_json
                             FROM hivepost_platform.workspace_recovery_claims
                             WHERE workspace_id = $1 AND claim_id = $2",
                            &[&workspace_id, &claim.claim_id],
                        )
                        .await?;
                    if let Some(row) = existing_claim {
                        let stored_fp: String = row.get(0);
                        let stored_json: String = row.get(1);
                        if stored_fp == request_sha256 {
                            return Ok(stored_json);
                        }
                        return domain_err(we(
                            "workspace.recovery-conflict",
                            "同一 claimId 的请求内容与已接受记录不一致",
                        ));
                    }
                    // 3. 稳态 + head 一致性。
                    if workspace.rotation_state != "steady" {
                        return domain_err(we(
                            "workspace.rotation-pending",
                            "轮换未完成，暂不能提交恢复准入",
                        ));
                    }
                    let Some(head) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                    };
                    let head_sha = head.directory_sha256().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    if workspace.directory_sha256.as_deref() != Some(head_sha.as_str()) {
                        return domain_err(we(
                            "workspace.directory",
                            "工作区 head 目录哈希缓存不一致",
                        ));
                    }
                    if workspace.key_epoch != head.key_epoch as i64
                        || workspace.rotation_state != head.rotation_state
                    {
                        return domain_err(we(
                            "workspace.key-epoch",
                            "工作区 epoch/轮换状态缓存与目录不一致",
                        ));
                    }
                    // 4. 触发条件、账号/角色、账号根、新设备。
                    ensure_recovery_trigger_satisfied(&tx, &head).await?;
                    require_active_account_row(&tx, &actor_account_id).await?;
                    let role = fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if !matches!(
                        role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we(
                            "workspace.recovery-denied",
                            "仅工作区 Owner/Admin 成员可发起恢复准入",
                        ));
                    }
                    let root_row = tx
                        .query_opt(
                            "SELECT root_public_key FROM hivepost_platform.account_roots
                             WHERE account_id = $1",
                            &[&actor_account_id],
                        )
                        .await?;
                    let Some(root_row) = root_row else {
                        return domain_err(we("workspace.forbidden", "账号根尚未登记"));
                    };
                    let stored_root: String = root_row.get(0);
                    if stored_root != claim.root_public_key {
                        return domain_err(we(
                            "workspace.forbidden",
                            "claim.rootPublicKey 与已登记账号根不一致",
                        ));
                    }
                    let Some(device) = fetch_device(&tx, &actor_device_id).await? else {
                        return domain_err(we("workspace.device-revoked", "设备未登记或已撤销"));
                    };
                    if device.account_id != actor_account_id {
                        return domain_err(we("workspace.forbidden", "设备不属于当前账号"));
                    }
                    if device.status != "active" {
                        return domain_err(we("workspace.device-revoked", "设备已撤销"));
                    }
                    // 保留 epoch 集合：active + retired，恰一个 active 等于工作区 key_epoch，稳态无 pending。
                    let epoch_rows = tx
                        .query(
                            "SELECT epoch, state FROM hivepost_platform.workspace_key_epochs
                             WHERE workspace_id = $1 ORDER BY epoch ASC",
                            &[&workspace_id],
                        )
                        .await?;
                    let mut expected_epochs: Vec<u64> = Vec::new();
                    let mut active_epochs: Vec<u64> = Vec::new();
                    let mut has_pending_epoch = false;
                    for row in epoch_rows {
                        let epoch: i64 = row.get(0);
                        let state: String = row.get(1);
                        if epoch < 1 {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "工作区保留 epoch 非法",
                            ));
                        }
                        match state.as_str() {
                            "active" => {
                                active_epochs.push(epoch as u64);
                                expected_epochs.push(epoch as u64);
                            }
                            "retired" => expected_epochs.push(epoch as u64),
                            "pending" => has_pending_epoch = true,
                            _ => {
                                return domain_err(we(
                                    "workspace.recovery-claim",
                                    "工作区 epoch 状态非法",
                                ))
                            }
                        }
                    }
                    if has_pending_epoch
                        || workspace.key_epoch < 1
                        || active_epochs != vec![workspace.key_epoch as u64]
                        || expected_epochs.is_empty()
                    {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "工作区保留 epoch 集合与当前状态不一致",
                        ));
                    }
                    // 5. claim 形状/签名/字段。
                    claim
                        .validate_shape()
                        .map_err(|error| RepoErr::Domain(map_claim_kernel_error(error)))?;
                    claim
                        .verify_signature(&device.sig_public_key)
                        .map_err(|error| RepoErr::Domain(map_claim_kernel_error(error)))?;
                    if claim.workspace_id != workspace_id
                        || claim.account_id != actor_account_id
                        || claim.new_device_id != actor_device_id
                        || claim.key_epoch != workspace.key_epoch as u64
                        || claim.key_epoch != head.key_epoch
                        || claim.rotation_state != "pending"
                        || claim.rotation_target_epoch != claim.key_epoch.saturating_add(1)
                        || claim.recovery_version != recovery_package.recovery_version
                        || claim.retained_epochs != expected_epochs
                    {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "恢复准入声明字段与请求/会话/设备/目录状态不一致",
                        ));
                    }
                    if claim.previous_directory_sha256 != head_sha
                        || Some(claim.target_directory_version) != head.version.checked_add(1)
                    {
                        return domain_err(we(
                            "workspace.recovery-conflict",
                            "前序目录摘要或目标版本已过期（head 已被其他提交推进）",
                        ));
                    }
                    // 6. 恢复目录校验（恢复专用规则；不走普通目录链签名者规则）。
                    directory
                        .validate_shape()
                        .map_err(|error| RepoErr::Domain(map_claim_kernel_error(error)))?;
                    directory
                        .verify_signature()
                        .map_err(|error| RepoErr::Domain(map_claim_kernel_error(error)))?;
                    if directory.workspace_id != workspace_id
                        || Some(directory.version) != head.version.checked_add(1)
                        || directory.previous_sha256.as_deref() != Some(head_sha.as_str())
                        || directory.key_epoch != head.key_epoch
                        || directory.rotation_state != "pending"
                        || directory.signer_device_id != actor_device_id
                    {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "恢复目录版本链/状态/签名设备不符合恢复准入规则",
                        ));
                    }
                    let Some(rotation) = directory.rotation.as_ref() else {
                        return domain_err(we("workspace.recovery-claim", "恢复目录缺少 rotation"));
                    };
                    if rotation.target_epoch != directory.key_epoch.saturating_add(1)
                        || rotation.reason != "recovery"
                        || rotation.initiated_by_device_id != actor_device_id
                    {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "恢复目录 rotation 必须为 reason=recovery 且由新设备发起",
                        ));
                    }
                    let directory_json = directory.canonical_json().map_err(|error| {
                        RepoErr::Domain(map_claim_kernel_error(error))
                    })?;
                    if directory_json.len() > MAX_DIRECTORY_BYTES {
                        return domain_err(we("workspace.quota", "恢复目录超过 256 KiB 上限"));
                    }
                    let directory_text = String::from_utf8(directory_json).map_err(|_| {
                        RepoErr::Domain(we("workspace.recovery-claim", "恢复目录编码非法"))
                    })?;
                    let directory_sha = directory.directory_sha256().map_err(|error| {
                        RepoErr::Domain(map_claim_kernel_error(error))
                    })?;
                    // 成员集合/角色必须与 active 成员关系完全一致。
                    let membership_rows = tx
                        .query(
                            "SELECT account_id, role_id FROM hivepost_platform.workspace_memberships
                             WHERE workspace_id = $1 AND status = 'active' ORDER BY account_id ASC",
                            &[&workspace_id],
                        )
                        .await?;
                    let mut current_members = BTreeMap::new();
                    for row in membership_rows {
                        current_members.insert(row.get::<_, String>(0), row.get::<_, String>(1));
                    }
                    let mut directory_members = BTreeMap::new();
                    for member in &directory.members {
                        directory_members.insert(member.account_id.clone(), member.role.clone());
                    }
                    if directory_members != current_members {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "恢复目录成员集合/角色必须与工作区 active 成员完全一致",
                        ));
                    }
                    // 设备不变量：恢复账号 = 旧设备（仅可剔除已撤销）+ 新设备；其他成员与 head 完全一致。
                    let mut head_members: BTreeMap<String, &hivepost_core::workspace_vault::DirectoryMember> =
                        BTreeMap::new();
                    for member in &head.members {
                        head_members.insert(member.account_id.clone(), member);
                    }
                    if head.device_entry(&actor_device_id).is_some() {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "新设备不得已存在于前序目录",
                        ));
                    }
                    let Some(head_recovery_member) = head_members.get(&actor_account_id) else {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "前序目录缺少恢复账号成员",
                        ));
                    };
                    let Some(new_recovery_member) =
                        directory.members.iter().find(|m| m.account_id == actor_account_id)
                    else {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "恢复目录缺少恢复账号成员",
                        ));
                    };
                    let Some(new_device_entry) = new_recovery_member
                        .devices
                        .iter()
                        .find(|entry| entry.device_id == actor_device_id)
                    else {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "恢复账号目录缺少新设备条目",
                        ));
                    };
                    if new_device_entry.sig_public_key != device.sig_public_key
                        || new_device_entry.kex_public_key != device.kex_public_key
                        || new_device_entry.credential_sha256 != device.credential_sha256
                    {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "新设备目录条目与登记记录不一致",
                        ));
                    }
                    let head_old_devices: BTreeMap<String, hivepost_core::workspace_vault::DirectoryDevice> =
                        head_recovery_member
                            .devices
                            .iter()
                            .map(|device| (device.device_id.clone(), device.clone()))
                            .collect();
                    let mut retained_old_ids = BTreeSet::new();
                    for entry in &new_recovery_member.devices {
                        if entry.device_id == actor_device_id {
                            continue;
                        }
                        let Some(old_entry) = head_old_devices.get(&entry.device_id) else {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "恢复账号目录不得新增前序目录之外的旧设备",
                            ));
                        };
                        if old_entry != entry {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "恢复账号保留的旧设备条目必须与前序目录一致",
                            ));
                        }
                        retained_old_ids.insert(entry.device_id.clone());
                    }
                    for old_entry in &head_recovery_member.devices {
                        if retained_old_ids.contains(&old_entry.device_id) {
                            continue;
                        }
                        let stored = fetch_device(&tx, &old_entry.device_id).await?;
                        if stored.is_some_and(|row| row.status == "active") {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "claim 阶段不得裁剪仍 active 的旧设备",
                            ));
                        }
                    }
                    for member in &directory.members {
                        if member.account_id == actor_account_id {
                            continue;
                        }
                        let Some(head_member) = head_members.get(&member.account_id) else {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "恢复目录不得新增成员",
                            ));
                        };
                        let head_devices: BTreeMap<
                            String,
                            hivepost_core::workspace_vault::DirectoryDevice,
                        > = head_member
                            .devices
                            .iter()
                            .map(|device| (device.device_id.clone(), device.clone()))
                            .collect();
                        let directory_devices: BTreeMap<
                            String,
                            hivepost_core::workspace_vault::DirectoryDevice,
                        > = member
                            .devices
                            .iter()
                            .map(|device| (device.device_id.clone(), device.clone()))
                            .collect();
                        if head_devices != directory_devices {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "其他成员设备列表必须与前序目录完全一致",
                            ));
                        }
                    }
                    if head_members.len() != directory.members.len() {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "恢复目录不得新增或移除成员",
                        ));
                    }
                    // 写入恢复 pending 目录、E+1 pending epoch、工作区 head 更新。
                    let directory_insert = tx
                        .execute(
                            "INSERT INTO hivepost_platform.workspace_directories
                             (workspace_id, version, previous_sha256, directory_sha256, document_json,
                              signer_device_id, signature, key_epoch, rotation_state)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                            &[
                                &workspace_id,
                                &(directory.version as i64),
                                &directory.previous_sha256,
                                &directory_sha,
                                &directory_text,
                                &directory.signer_device_id,
                                &directory.signature,
                                &(directory.key_epoch as i64),
                                &directory.rotation_state,
                            ],
                        )
                        .await;
                    match directory_insert {
                        Ok(_) => {}
                        Err(error) if is_unique_violation(&error) => {
                            return domain_err(we(
                                "workspace.recovery-conflict",
                                "恢复目录版本已存在（并发提交冲突）",
                            ))
                        }
                        Err(error) => return Err(RepoErr::Db(error)),
                    }
                    let pending_epoch_insert = tx
                        .execute(
                            "INSERT INTO hivepost_platform.workspace_key_epochs
                             (workspace_id, epoch, state, directory_version)
                             VALUES ($1, $2, 'pending', $3)",
                            &[
                                &workspace_id,
                                &(directory.key_epoch.saturating_add(1) as i64),
                                &(directory.version as i64),
                            ],
                        )
                        .await;
                    match pending_epoch_insert {
                        Ok(_) => {}
                        Err(error) if is_unique_violation(&error) => {
                            return domain_err(we(
                                "workspace.recovery-conflict",
                                "已存在 pending epoch 或并发恢复提交冲突",
                            ))
                        }
                        Err(error) => return Err(RepoErr::Db(error)),
                    }
                    tx.execute(
                        "UPDATE hivepost_platform.workspaces
                         SET directory_version = $2, directory_sha256 = $3,
                             rotation_state = 'pending', updated_by = $4, updated_at = now()
                         WHERE id = $1",
                        &[
                            &workspace_id,
                            &(directory.version as i64),
                            &directory_sha,
                            &actor_account_id,
                        ],
                    )
                    .await?;
                    // 7. 全部保留 epoch 的信封校验与同事务落库。
                    let mut sorted_envelopes = envelopes.clone();
                    sorted_envelopes.sort_by_key(|envelope| envelope.key_epoch);
                    if sorted_envelopes.len() != expected_epochs.len() {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "信封数量必须与保留 epoch 集合一一对应",
                        ));
                    }
                    for (index, envelope) in sorted_envelopes.iter().enumerate() {
                        let epoch = expected_epochs[index];
                        if envelope.key_epoch != epoch {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "信封 epoch 集合必须与保留 epoch 一致",
                            ));
                        }
                        envelope
                            .validate_shape()
                            .map_err(|error| RepoErr::Domain(map_claim_kernel_error(error)))?;
                        if envelope.workspace_id != workspace_id
                            || envelope.member_id != actor_account_id
                            || envelope.device_id != actor_device_id
                            || envelope.recipient_key_agreement_public_key != device.kex_public_key
                            || envelope.sender_device_id != actor_device_id
                        {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "信封身份/收件人/发送者与恢复新设备不一致",
                            ));
                        }
                        let existing_rows = tx
                            .query(
                                "SELECT envelope_json FROM hivepost_platform.workspace_key_envelopes
                                 WHERE workspace_id = $1 AND key_epoch = $2",
                                &[&workspace_id, &(epoch as i64)],
                            )
                            .await?;
                        if existing_rows.is_empty() {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "保留 epoch 缺少既有信封承诺",
                            ));
                        }
                        let mut commitment: Option<String> = None;
                        for row in existing_rows {
                            let existing_json: String = row.get(0);
                            let existing = parse_workspace_key_envelope(existing_json.as_bytes())
                                .map_err(|error| {
                                    RepoErr::Domain(map_claim_kernel_error(error))
                                })?;
                            match &commitment {
                                None => commitment = Some(existing.key_commitment.clone()),
                                Some(value) if *value != existing.key_commitment => {
                                    return domain_err(we(
                                        "workspace.recovery-claim",
                                        "既有信封 keyCommitment 不一致（状态损坏）",
                                    ))
                                }
                                Some(_) => {}
                            }
                        }
                        let expected_commitment = commitment.unwrap_or_default();
                        if envelope.key_commitment != expected_commitment {
                            return domain_err(we(
                                "workspace.recovery-claim",
                                "信封 keyCommitment 与既有该 epoch 承诺不一致",
                            ));
                        }
                        envelope
                            .verify_signature(&device.sig_public_key)
                            .map_err(|error| RepoErr::Domain(map_claim_kernel_error(error)))?;
                        let envelope_json = envelope.canonical_json().map_err(|error| {
                            RepoErr::Domain(map_claim_kernel_error(error))
                        })?;
                        if envelope_json.len() > MAX_ENVELOPE_BYTES {
                            return domain_err(we("workspace.quota", "密钥信封超过 16 KiB 上限"));
                        }
                        let envelope_sha256 = sha256_hex(&envelope_json);
                        let envelope_text = String::from_utf8(envelope_json).map_err(|_| {
                            RepoErr::Domain(we("workspace.recovery-claim", "信封编码非法"))
                        })?;
                        let insert = tx
                            .execute(
                                "INSERT INTO hivepost_platform.workspace_key_envelopes
                                 (envelope_id, workspace_id, key_epoch, recipient_account_id,
                                  recipient_device_id, recipient_kex_public_key, sender_device_id,
                                  envelope_sha256, envelope_json)
                                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                                &[
                                    &envelope.envelope_id,
                                    &workspace_id,
                                    &(epoch as i64),
                                    &actor_account_id,
                                    &actor_device_id,
                                    &envelope.recipient_key_agreement_public_key,
                                    &actor_device_id,
                                    &envelope_sha256,
                                    &envelope_text,
                                ],
                            )
                            .await;
                        match insert {
                            Ok(_) => {}
                            Err(error) if is_unique_violation(&error) => {
                                return domain_err(we(
                                    "workspace.recovery-claim",
                                    "信封 id/收件设备/摘要与既有记录冲突",
                                ))
                            }
                            Err(error) => return Err(RepoErr::Db(error)),
                        }
                    }
                    let envelopes_stored = sorted_envelopes.len();
                    // 8. 恢复包校验与落库（版本严格单调；claim 路径校验失败归一 workspace.recovery-claim）。
                    let (package_json, package_sha256, package_version) =
                        validate_recovery_package_for_workspace(
                            &tx,
                            workspace,
                            &directory,
                            &actor_device_id,
                            &recovery_package,
                            &expected_epochs,
                        )
                        .await
                        .map_err(|error| match error {
                            RepoErr::Domain(domain) if domain.code == "workspace.quota" => {
                                RepoErr::Domain(domain)
                            }
                            RepoErr::Domain(domain) => {
                                RepoErr::Domain(we("workspace.recovery-claim", domain.message))
                            }
                            RepoErr::Db(db) => RepoErr::Db(db),
                        })?;
                    let existing_max: Option<i64> = tx
                        .query_opt(
                            "SELECT max(recovery_version)::bigint
                             FROM hivepost_platform.workspace_recovery_packages
                             WHERE workspace_id = $1",
                            &[&workspace_id],
                        )
                        .await?
                        .and_then(|row| row.get(0));
                    ensure_recovery_version_monotonic(existing_max, package_version)
                        .map_err(RepoErr::Domain)?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_recovery_packages
                         (workspace_id, recovery_version, package_sha256, package_json,
                          updated_by_device_id)
                         VALUES ($1, $2, $3, $4, $5)",
                        &[
                            &workspace_id,
                            &package_version,
                            &package_sha256,
                            &package_json,
                            &actor_device_id,
                        ],
                    )
                    .await?;
                    // 9. 成员安全通知账号列表 + 幂等记录（结果 JSON 原样返回给首次/重放）。
                    let notified_rows = tx
                        .query(
                            "SELECT wm.account_id
                             FROM hivepost_platform.workspace_memberships wm
                             JOIN hivepost_platform.accounts a ON a.id = wm.account_id
                             WHERE wm.workspace_id = $1 AND wm.status = 'active'
                               AND wm.account_id <> $2 AND a.status = 'active'
                             ORDER BY wm.account_id ASC",
                            &[&workspace_id, &actor_account_id],
                        )
                        .await?;
                    let notified_accounts: Vec<String> = notified_rows
                        .into_iter()
                        .map(|row| row.get::<_, String>(0))
                        .collect();
                    let result_view = RecoveryClaimResultView {
                        accepted: true,
                        workspace_id: workspace_id.clone(),
                        claim_id: claim.claim_id.clone(),
                        account_id: actor_account_id.clone(),
                        device_id: actor_device_id.clone(),
                        directory_version: directory.version,
                        directory_sha256: directory_sha.clone(),
                        key_epoch: workspace.key_epoch.max(0) as u64,
                        rotation_state: "pending".to_string(),
                        rotation_target_epoch: claim.rotation_target_epoch,
                        recovery_version: package_version.max(0) as u64,
                        recovery_package_sha256: package_sha256.clone(),
                        retained_epochs: expected_epochs.clone(),
                        envelopes_stored,
                        notified_accounts: notified_accounts.len(),
                    };
                    let result_json = serde_json::to_string(&result_view).map_err(|_| {
                        RepoErr::Domain(we(
                            "workspace.recovery-claim",
                            "恢复准入结果编码失败",
                        ))
                    })?;
                    if result_json.len() > 65_536 {
                        return domain_err(we(
                            "workspace.recovery-claim",
                            "恢复准入结果超过 64 KiB 上限",
                        ));
                    }
                    let claim_insert = tx
                        .execute(
                            "INSERT INTO hivepost_platform.workspace_recovery_claims
                             (workspace_id, claim_id, account_id, device_id,
                              previous_directory_sha256, directory_version, directory_sha256,
                              key_epoch, rotation_target_epoch, recovery_version,
                              request_sha256, result_json)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                            &[
                                &workspace_id,
                                &claim.claim_id,
                                &actor_account_id,
                                &actor_device_id,
                                &head_sha,
                                &(directory.version as i64),
                                &directory_sha,
                                &workspace.key_epoch,
                                &(claim.rotation_target_epoch as i64),
                                &package_version,
                                &request_sha256,
                                &result_json,
                            ],
                        )
                        .await;
                    match claim_insert {
                        Ok(_) => {}
                        Err(error) if is_unique_violation(&error) => {
                            return domain_err(we(
                                "workspace.recovery-conflict",
                                "同一 claim 或目录版本并发提交冲突",
                            ))
                        }
                        Err(error) => return Err(RepoErr::Db(error)),
                    }
                    // 10. 审计与成员安全通知（同事务；detail 不含任何密钥/恢复码/信封正文）。
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.recovery.claim-accepted",
                        "success",
                        Some(&request_id),
                        Some("workspace_recovery_claim"),
                        Some(&claim.claim_id),
                        json!({
                            "claimId": claim.claim_id,
                            "accountId": actor_account_id,
                            "deviceId": actor_device_id,
                            "previousDirectorySha256": head_sha,
                            "directoryVersion": directory.version,
                            "directorySha256": directory_sha,
                            "keyEpoch": workspace.key_epoch,
                            "rotationTargetEpoch": claim.rotation_target_epoch,
                            "recoveryVersion": package_version,
                            "retainedEpochs": expected_epochs.clone(),
                            "envelopesStored": envelopes_stored,
                            "recoveryPackageSha256": package_sha256,
                        }),
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.directory.updated",
                        "success",
                        Some(&request_id),
                        Some("workspace_directory"),
                        Some(&directory.version.to_string()),
                        json!({
                            "version": directory.version,
                            "directorySha256": directory_sha,
                            "keyEpoch": directory.key_epoch,
                            "rotationState": "pending",
                            "signerDeviceId": actor_device_id,
                            "addedDevices": [actor_device_id],
                            "addedMembers": [],
                            "removedMembers": [],
                            "recovery": true,
                        }),
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.history.granted",
                        "success",
                        Some(&request_id),
                        Some("workspace_recovery_claim"),
                        Some(&claim.claim_id),
                        json!({
                            "reason": "recovery",
                            "claimId": claim.claim_id,
                            "directoryVersion": directory.version,
                            "epochs": expected_epochs.clone(),
                        }),
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.recovery-package.updated",
                        "success",
                        Some(&request_id),
                        Some("workspace_recovery_package"),
                        Some(&package_version.to_string()),
                        json!({
                            "recoveryVersion": package_version,
                            "packageSha256": package_sha256,
                            "recovery": true,
                            "keyEpochs": expected_epochs,
                        }),
                    )
                    .await?;
                    for member_account_id in &notified_accounts {
                        insert_audit(
                            &tx,
                            "workspace",
                            Some(&workspace_id),
                            "service",
                            None,
                            "workspace.recovery.member-notified",
                            "success",
                            Some(&request_id),
                            Some("account"),
                            Some(member_account_id),
                            json!({
                                "workspaceId": workspace_id,
                                "claimId": claim.claim_id,
                                "directoryVersion": directory.version,
                                "keyEpoch": claim.key_epoch,
                                "rotationTargetEpoch": claim.rotation_target_epoch,
                                "recoveryVersion": package_version,
                                "recoveringAccountId": actor_account_id,
                            }),
                        )
                        .await?;
                    }
                    Ok(result_json)
                }
                .await;
                match outcome {
                    Ok(result_json) => {
                        tx.commit().await?;
                        Ok(Ok(RecoveryClaimSubmitOutcome { result_json }))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 只读查询当前账号已登记账号根（ADR 0104 §4.1）；未登记返回 `None`。
    pub async fn get_account_root(
        &self,
        account_id: &str,
    ) -> Result<Option<AccountRootView>, WorkspaceError> {
        let account_id = account_id.trim().to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            Box::pin(async move {
                let row = client
                    .query_opt(
                        "SELECT root_public_key, schema,
                                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint,
                                (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint
                         FROM hivepost_platform.account_roots WHERE account_id = $1",
                        &[&account_id],
                    )
                    .await?;
                Ok(Ok(row.map(|row| AccountRootView {
                    account_id,
                    root_public_key: row.get(0),
                    schema: row.get(1),
                    created_at_ms: row.get(2),
                    updated_at_ms: row.get(3),
                })))
            })
        })
        .await
    }

    pub async fn register_account_root(
        &self,
        request: RegisterAccountRootRequest,
    ) -> Result<AccountRootView, WorkspaceError> {
        let account_id = request.account_id.trim().to_string();
        let root_public_key = request.root_public_key.trim().to_string();
        let request_id = request.request_id;
        if root_public_key.len() != 64 || !is_lower_hex_exact(&root_public_key, 32) {
            return Err(we(
                "workspace.device-credential",
                "账号根公钥必须为 64 位小写十六进制",
            ));
        }
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let root_public_key = root_public_key.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let outcome: Result<AccountRootView, RepoErr> = async {
                    if !account_exists(&tx, &account_id).await? {
                        return domain_err(we("workspace.forbidden", "账号不存在或不可用"));
                    }
                    let existing = tx
                        .query_opt(
                            "SELECT root_public_key, schema,
                                    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint
                             FROM hivepost_platform.account_roots WHERE account_id = $1 FOR UPDATE",
                            &[&account_id],
                        )
                        .await?;
                    if let Some(row) = existing {
                        let stored: String = row.get(0);
                        if stored != root_public_key {
                            return domain_err(we(
                                "workspace.device-credential",
                                "账号根公钥已登记且不一致，拒绝覆盖",
                            ));
                        }
                        return Ok(AccountRootView {
                            account_id,
                            root_public_key: stored,
                            schema: row.get(1),
                            created_at_ms: row.get(2),
                            updated_at_ms: row.get(3),
                        });
                    }
                    let row = tx
                        .query_one(
                            "INSERT INTO hivepost_platform.account_roots (account_id, root_public_key)
                             VALUES ($1, $2)
                             RETURNING schema,
                                       (EXTRACT(EPOCH FROM created_at) * 1000)::bigint,
                                       (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint",
                            &[&account_id, &root_public_key],
                        )
                        .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&account_id),
                        "account.root.registered",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&account_id),
                        json!({"rootPublicKey": root_public_key}),
                    )
                    .await?;
                    Ok(AccountRootView {
                        account_id,
                        root_public_key,
                        schema: row.get(0),
                        created_at_ms: row.get(1),
                        updated_at_ms: row.get(2),
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn register_device(
        &self,
        request: RegisterDeviceRequest,
    ) -> Result<DeviceView, WorkspaceError> {
        let actor_account_id = request.actor_account_id;
        let credential = request.credential;
        let request_id = request.request_id;
        if actor_account_id != credential.account_id {
            return Err(we("workspace.forbidden", "只能为当前账号登记设备"));
        }
        credential
            .validate_shape()
            .map_err(|error| map_kernel_error(error, "workspace.device-credential"))?;
        let credential_json = credential
            .canonical_json()
            .map_err(|error| map_kernel_error(error, "workspace.device-credential"))?;
        let credential_json = String::from_utf8(credential_json)
            .map_err(|_| we("workspace.device-credential", "设备凭证编码非法"))?;
        let credential_sha256 = sha256_hex(credential_json.as_bytes());
        let device_id = credential.device_id.clone();
        let account_id = credential.account_id.clone();
        let sig_public_key = credential.sig_public_key.clone();
        let kex_public_key = credential.kex_public_key.clone();
        let label = credential.label.clone();

        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let credential = credential.clone();
            let credential_json = credential_json.clone();
            let credential_sha256 = credential_sha256.clone();
            let device_id = device_id.clone();
            let account_id = account_id.clone();
            let sig_public_key = sig_public_key.clone();
            let kex_public_key = kex_public_key.clone();
            let label = label.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let outcome: Result<DeviceView, RepoErr> = async {
                    let Some(account) = tx
                        .query_opt(
                            "SELECT status FROM hivepost_platform.accounts WHERE id = $1",
                            &[&account_id],
                        )
                        .await?
                    else {
                        return domain_err(we("workspace.forbidden", "账号不存在或不可用"));
                    };
                    if account.get::<_, String>(0) != "active" {
                        return domain_err(we("workspace.forbidden", "账号不存在或不可用"));
                    }
                    let root = tx
                        .query_opt(
                            "SELECT root_public_key FROM hivepost_platform.account_roots
                             WHERE account_id = $1",
                            &[&account_id],
                        )
                        .await?;
                    let Some(root) = root else {
                        return domain_err(we("workspace.device-credential", "账号根公钥尚未登记"));
                    };
                    let root_public_key: String = root.get(0);
                    credential
                        .verify_signature(&root_public_key)
                        .map_err(|error| {
                            RepoErr::Domain(map_kernel_error(error, "workspace.device-credential"))
                        })?;
                    let existing_id = tx
                        .query_opt(
                            "SELECT account_id, status FROM hivepost_platform.account_devices
                             WHERE device_id = $1",
                            &[&device_id],
                        )
                        .await?;
                    if existing_id.is_some() {
                        return domain_err(we(
                            "workspace.device-revoked",
                            "deviceId 已被使用或已撤销，禁止复用",
                        ));
                    }
                    let existing_key = tx
                        .query_opt(
                            "SELECT device_id FROM hivepost_platform.account_devices
                             WHERE account_id = $1 AND sig_public_key = $2",
                            &[&account_id, &sig_public_key],
                        )
                        .await?;
                    if existing_key.is_some() {
                        return domain_err(we(
                            "workspace.device-credential",
                            "同一账号下签名公钥重复登记",
                        ));
                    }
                    let row = tx
                        .query_one(
                            "INSERT INTO hivepost_platform.account_devices
                             (device_id, account_id, sig_public_key, kex_public_key,
                              credential_json, credential_sha256, label)
                             VALUES ($1, $2, $3, $4, $5, $6, $7)
                             RETURNING device_id, account_id, sig_public_key, kex_public_key,
                                       credential_sha256, label, status,
                                       (EXTRACT(EPOCH FROM created_at) * 1000)::bigint,
                                       (EXTRACT(EPOCH FROM revoked_at) * 1000)::bigint",
                            &[
                                &device_id,
                                &account_id,
                                &sig_public_key,
                                &kex_public_key,
                                &credential_json,
                                &credential_sha256,
                                &label,
                            ],
                        )
                        .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&actor_account_id),
                        "account.device.registered",
                        "success",
                        Some(&request_id),
                        Some("device"),
                        Some(&device_id),
                        json!({
                            "accountId": account_id,
                            "deviceId": device_id,
                            "credentialSha256": credential_sha256,
                        }),
                    )
                    .await?;
                    Ok(device_from_row(&row).to_view())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn revoke_device(
        &self,
        request: RevokeDeviceRequest,
    ) -> Result<DeviceRevocationReport, WorkspaceError> {
        let actor_account_id = request.actor_account_id;
        let device_id = request.device_id;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let device_id = device_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let outcome: Result<DeviceRevocationReport, RepoErr> = async {
                    let Some(mut device) = fetch_device(&tx, &device_id).await? else {
                        return domain_err(we("workspace.forbidden", "设备不存在或无权操作"));
                    };
                    if device.account_id != actor_account_id
                        && !is_instance_admin(&tx, &actor_account_id).await?
                    {
                        return domain_err(we("workspace.forbidden", "设备不存在或无权操作"));
                    }
                    let already_revoked = device.status == "revoked";
                    if !already_revoked {
                        let row = tx
                            .query_one(
                                "UPDATE hivepost_platform.account_devices
                                 SET status = 'revoked', revoked_at = now()
                                 WHERE device_id = $1
                                 RETURNING (EXTRACT(EPOCH FROM revoked_at) * 1000)::bigint",
                                &[&device_id],
                            )
                            .await?;
                        device.status = "revoked".to_string();
                        device.revoked_at_ms = row.get(0);
                    }
                    // 触发目录更新语义：找出当前 head 目录仍包含该设备的 active 工作区。
                    // 跨工作区列表在 account scope 读取元数据，目录内容表逐工作区切到 workspace scope。
                    DbScope::Account(device.account_id.clone()).apply(&tx).await?;
                    let workspaces = tx
                        .query(
                            "SELECT w.id FROM hivepost_platform.workspaces w
                             JOIN hivepost_platform.workspace_memberships wm
                               ON wm.workspace_id = w.id AND wm.account_id = $1 AND wm.status = 'active'
                             WHERE w.vault_mode = 'workspace_e2ee' AND w.status = 'active'
                               AND w.directory_version > 0
                             ORDER BY w.id ASC",
                            &[&device.account_id],
                        )
                        .await?;
                    let mut affected = Vec::new();
                    for row in workspaces {
                        let workspace_id: String = row.get(0);
                        DbScope::Workspace(workspace_id.clone()).apply(&tx).await?;
                        let dir_row = tx
                            .query_opt(
                                "SELECT document_json FROM hivepost_platform.workspace_directories
                                 WHERE workspace_id = $1
                                   AND version = (SELECT directory_version FROM hivepost_platform.workspaces WHERE id = $1)",
                                &[&workspace_id],
                            )
                            .await?;
                        let Some(dir_row) = dir_row else { continue };
                        let document_json: String = dir_row.get(0);
                        if let Ok(directory) = parse_workspace_directory(document_json.as_bytes()) {
                            if directory
                                .device_entry(&device_id)
                                .is_some_and(|(_, d)| d.device_id == device_id)
                            {
                                affected.push(workspace_id);
                            }
                        }
                    }
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&actor_account_id),
                        "account.device.revoked",
                        "success",
                        Some(&request_id),
                        Some("device"),
                        Some(&device_id),
                        json!({
                            "deviceId": device_id,
                            "accountId": device.account_id,
                            "alreadyRevoked": already_revoked,
                            "affectedWorkspaces": affected,
                        }),
                    )
                    .await?;
                    Ok(DeviceRevocationReport {
                        device_id,
                        account_id: device.account_id,
                        status: device.status,
                        revoked_at_ms: device.revoked_at_ms,
                        already_revoked,
                        affected_workspaces: affected,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 创建普通工作区（ADR 0113 / ADR 0114，Q5）：沿用平台工作区模型（PG + RBAC），
    /// 不要求设备签名/目录/密钥；个人档最多 1 个活动普通工作区（保险柜不计入该上限）。
    pub async fn create_workspace_ordinary(
        &self,
        request: CreateOrdinaryWorkspaceRequest,
    ) -> Result<WorkspaceRecord, WorkspaceError> {
        let slug = request.slug.trim().to_string();
        let name = request.name.trim().to_string();
        if slug.is_empty() || slug.len() > 128 || slug.contains('\0') {
            return Err(we("workspace.directory", "工作区 slug 非法"));
        }
        if name.is_empty() || name.chars().count() > 200 || name.contains('\0') {
            return Err(we("workspace.directory", "工作区名称非法"));
        }
        let workspace_id = match request.workspace_id {
            Some(id) => {
                validate_workspace_id_value(&id)?;
                id
            }
            None => format!("ws_{}", random_hex(16)),
        };
        let actor_account_id = request.actor_account_id;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let slug = slug.clone();
            let name = name.clone();
            let workspace_id = workspace_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let outcome: Result<WorkspaceRecord, RepoErr> = async {
                    let Some(account) = tx
                        .query_opt(
                            "SELECT status FROM hivepost_platform.accounts WHERE id = $1",
                            &[&actor_account_id],
                        )
                        .await?
                    else {
                        return domain_err(we("workspace.forbidden", "账号不存在或不可用"));
                    };
                    if account.get::<_, String>(0) != "active" {
                        return domain_err(we("workspace.forbidden", "账号不存在或不可用"));
                    }
                    let settings = super::instance::load_instance_settings(&tx).await?;
                    if settings.profile() == super::instance::InstallProfile::Personal {
                        let active = super::instance::count_active_workspaces(&tx).await?;
                        if active >= 1 {
                            return domain_err(we(
                                "workspace.mode",
                                "个人档最多允许 1 个活动普通工作区；如需多个工作区请在管理后台切换为团队档",
                            ));
                        }
                    }
                    let exists = tx
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.workspaces WHERE id = $1",
                            &[&workspace_id],
                        )
                        .await?;
                    if exists.is_some() {
                        return domain_err(we("workspace.directory", "工作区 id 已存在"));
                    }
                    let slug_exists = tx
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.workspaces WHERE lower(slug) = lower($1)",
                            &[&slug],
                        )
                        .await?;
                    if slug_exists.is_some() {
                        return domain_err(we("workspace.directory", "工作区 slug 已存在"));
                    }
                    DbScope::Workspace(workspace_id.clone()).apply(&tx).await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspaces
                         (id, slug, name, status, vault_mode, key_epoch, rotation_state,
                          directory_version, directory_sha256, updated_by)
                         VALUES ($1, $2, $3, 'active', 'ordinary', 0, 'steady', 0, NULL, $4)",
                        &[&workspace_id, &slug, &name, &actor_account_id],
                    )
                    .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_memberships
                         (workspace_id, account_id, role_id, granted_by)
                         VALUES ($1, $2, 'workspace_owner', $2)",
                        &[&workspace_id, &actor_account_id],
                    )
                    .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_quotas
                         (workspace_id, max_bytes, max_objects, max_members, max_plugins)
                         VALUES ($1, $2, $3, $4, $5)",
                        &[
                            &workspace_id,
                            &DEFAULT_QUOTA_MAX_BYTES,
                            &DEFAULT_QUOTA_MAX_OBJECTS,
                            &DEFAULT_QUOTA_MAX_MEMBERS,
                            &DEFAULT_QUOTA_MAX_PLUGINS,
                        ],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.created",
                        "success",
                        Some(&request_id),
                        Some("workspace"),
                        Some(&workspace_id),
                        json!({"vaultMode": "ordinary"}),
                    )
                    .await?;
                    let workspace = fetch_workspace(&tx, &workspace_id, false)
                        .await?
                        .ok_or_else(|| RepoErr::Domain(we("workspace.forbidden", "工作区创建失败")))?;
                    Ok(workspace.to_record())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn create_workspace_e2ee(
        &self,
        request: CreateWorkspaceRequest,
    ) -> Result<WorkspaceRecord, WorkspaceError> {
        let slug = request.slug.trim().to_string();
        let name = request.name.trim().to_string();
        if slug.is_empty() || slug.len() > 128 || slug.contains('\0') {
            return Err(we("workspace.directory", "工作区 slug 非法"));
        }
        if name.is_empty() || name.chars().count() > 200 || name.contains('\0') {
            return Err(we("workspace.directory", "工作区名称非法"));
        }
        let workspace_id = match request.workspace_id {
            Some(id) => {
                validate_workspace_id_value(&id)?;
                id
            }
            None => format!("ws_{}", random_hex(16)),
        };
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let slug = slug.clone();
            let name = name.clone();
            let workspace_id = workspace_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let outcome: Result<WorkspaceRecord, RepoErr> = async {
                    let Some(account) = tx
                        .query_opt(
                            "SELECT status FROM hivepost_platform.accounts WHERE id = $1",
                            &[&actor_account_id],
                        )
                        .await?
                    else {
                        return domain_err(we("workspace.forbidden", "账号不存在或不可用"));
                    };
                    if account.get::<_, String>(0) != "active" {
                        return domain_err(we("workspace.forbidden", "账号不存在或不可用"));
                    }
                    require_actor_device(&tx, &actor_account_id, &actor_device_id, "workspace.forbidden")
                        .await?;
                    // 档位约束（ADR 0110 §4.1/D3）：个人档最多 1 个 active 工作区。
                    let settings = super::instance::load_instance_settings(&tx).await?;
                    if settings.profile() == super::instance::InstallProfile::Personal {
                        let active_vaults =
                            super::instance::count_active_vault_workspaces(&tx).await?;
                        if active_vaults >= 1 {
                            return domain_err(we(
                                "workspace.mode",
                                "个人档最多允许 1 个活动保险柜工作区；如需更多请在管理后台切换为团队档",
                            ));
                        }
                    }
                    let exists = tx
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.workspaces WHERE id = $1",
                            &[&workspace_id],
                        )
                        .await?;
                    if exists.is_some() {
                        return domain_err(we("workspace.directory", "工作区 id 已存在"));
                    }
                    let slug_exists = tx
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.workspaces WHERE lower(slug) = lower($1)",
                            &[&slug],
                        )
                        .await?;
                    if slug_exists.is_some() {
                        return domain_err(we("workspace.directory", "工作区 slug 已存在"));
                    }
                    // id/slug 唯一性检查需在 instance scope 下看到全部工作区；写入前切到新工作区 scope。
                    DbScope::Workspace(workspace_id.clone())
                        .apply(&tx)
                        .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspaces
                         (id, slug, name, status, vault_mode, key_epoch, rotation_state,
                          directory_version, directory_sha256, updated_by)
                         VALUES ($1, $2, $3, 'active', 'workspace_e2ee', 0, 'steady', 0, NULL, $4)",
                        &[&workspace_id, &slug, &name, &actor_account_id],
                    )
                    .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_memberships
                         (workspace_id, account_id, role_id, granted_by)
                         VALUES ($1, $2, 'workspace_owner', $2)",
                        &[&workspace_id, &actor_account_id],
                    )
                    .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_quotas
                         (workspace_id, max_bytes, max_objects, max_members, max_plugins)
                         VALUES ($1, $2, $3, $4, $5)",
                        &[
                            &workspace_id,
                            &DEFAULT_QUOTA_MAX_BYTES,
                            &DEFAULT_QUOTA_MAX_OBJECTS,
                            &DEFAULT_QUOTA_MAX_MEMBERS,
                            &DEFAULT_QUOTA_MAX_PLUGINS,
                        ],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.created",
                        "success",
                        Some(&request_id),
                        Some("workspace"),
                        Some(&workspace_id),
                        json!({"vaultMode": "workspace_e2ee"}),
                    )
                    .await?;
                    let workspace = fetch_workspace(&tx, &workspace_id, false)
                        .await?
                        .ok_or_else(|| RepoErr::Domain(we("workspace.forbidden", "工作区创建失败")))?;
                    Ok(workspace.to_record())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn initialize_workspace_e2ee(
        &self,
        request: InitializeWorkspaceRequest,
    ) -> Result<WorkspaceInitView, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let directory = request.directory;
        let envelope = request.envelope;
        let recovery_package = request.recovery_package;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let directory = directory.clone();
            let envelope = envelope.clone();
            let recovery_package = recovery_package.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspaceInitView, RepoErr> = async {
                    let workspace = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version != 0 || workspace.key_epoch != 0 {
                        return domain_err(we(
                            "workspace.directory",
                            "工作区已初始化，拒绝重复初始化",
                        ));
                    }
                    let actor_role =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if actor_role.as_deref() != Some("workspace_owner") {
                        return domain_err(we(
                            "workspace.forbidden",
                            "仅工作区 Owner 可执行初始化",
                        ));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    if directory.workspace_id != workspace_id {
                        return domain_err(we(
                            "workspace.directory",
                            "目录 workspaceId 与工作区不一致",
                        ));
                    }
                    if directory.version != 1 || directory.previous_sha256.is_some() {
                        return domain_err(we(
                            "workspace.directory",
                            "首版目录必须 version=1 且 previousSha256=null",
                        ));
                    }
                    if directory.key_epoch != 1
                        || directory.rotation_state != "steady"
                        || directory.rotation.is_some()
                    {
                        return domain_err(we(
                            "workspace.directory",
                            "首版目录必须 keyEpoch=1 steady 且 rotation=null",
                        ));
                    }
                    if directory.signer_device_id != actor_device_id {
                        return domain_err(we(
                            "workspace.directory",
                            "首版目录必须由当前 Owner 设备签名",
                        ));
                    }
                    verify_directory_chain(None, &directory).map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    validate_directory_devices_against_db(&tx, &directory).await?;
                    // 初始化目录成员必须与当前活跃成员关系一致（初期仅 Owner）。
                    let memberships = tx
                        .query(
                            "SELECT account_id, role_id FROM hivepost_platform.workspace_memberships
                             WHERE workspace_id = $1 AND status = 'active'",
                            &[&workspace_id],
                        )
                        .await?;
                    let mut membership_map = BTreeMap::new();
                    for row in memberships {
                        membership_map.insert(row.get::<_, String>(0), row.get::<_, String>(1));
                    }
                    let mut directory_map = BTreeMap::new();
                    for member in &directory.members {
                        if directory_map
                            .insert(member.account_id.clone(), member.role.clone())
                            .is_some()
                        {
                            return domain_err(we("workspace.directory", "目录成员重复"));
                        }
                    }
                    if membership_map != directory_map {
                        return domain_err(we(
                            "workspace.directory",
                            "初始化目录成员/角色与工作区成员关系不一致",
                        ));
                    }

                    verify_envelope_for_directory(&envelope, &directory).map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope"))
                    })?;
                    if envelope.key_epoch != 1 {
                        return domain_err(we(
                            "workspace.key-envelope",
                            "初始化信封 keyEpoch 必须为 1",
                        ));
                    }
                    let envelope_bytes = envelope.canonical_json().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope"))
                    })?;
                    let envelope_json = String::from_utf8(envelope_bytes).map_err(|_| {
                        RepoErr::Domain(we("workspace.key-envelope", "信封编码非法"))
                    })?;
                    let envelope_sha256 = sha256_hex(envelope_json.as_bytes());
                    let (recipient_member, _) =
                        directory.device_entry(&envelope.device_id).ok_or_else(|| {
                            RepoErr::Domain(we("workspace.key-envelope", "收件设备不在目录中"))
                        })?;
                    let recipient_account_id = recipient_member.account_id.clone();
                    let (envelope_json, envelope_sha256, recipient_account_id) =
                        (envelope_json, envelope_sha256, recipient_account_id);

                    let (package_json, package_sha256, recovery_version) =
                        validate_recovery_package_for_workspace(
                            &tx,
                            workspace,
                            &directory,
                            &actor_device_id,
                            &recovery_package,
                            &[1],
                        )
                        .await?;

                    let dir_json = directory.canonical_json().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    let dir_text = String::from_utf8(dir_json)
                        .map_err(|_| RepoErr::Domain(we("workspace.directory", "目录编码非法")))?;
                    let dir_sha = directory.directory_sha256().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_directories
                         (workspace_id, version, previous_sha256, directory_sha256, document_json,
                          signer_device_id, signature, key_epoch, rotation_state)
                         VALUES ($1, 1, NULL, $2, $3, $4, $5, 1, 'steady')",
                        &[
                            &workspace_id,
                            &dir_sha,
                            &dir_text,
                            &directory.signer_device_id,
                            &directory.signature,
                        ],
                    )
                    .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_key_epochs
                         (workspace_id, epoch, state, directory_version, activated_at)
                         VALUES ($1, 1, 'active', 1, now())",
                        &[&workspace_id],
                    )
                    .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_key_envelopes
                         (envelope_id, workspace_id, key_epoch, recipient_account_id,
                          recipient_device_id, recipient_kex_public_key, sender_device_id,
                          envelope_sha256, envelope_json)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                        &[
                            &envelope.envelope_id,
                            &workspace_id,
                            &(envelope.key_epoch as i64),
                            &recipient_account_id,
                            &envelope.device_id,
                            &envelope.recipient_key_agreement_public_key,
                            &envelope.sender_device_id,
                            &envelope_sha256,
                            &envelope_json,
                        ],
                    )
                    .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_recovery_packages
                         (workspace_id, recovery_version, package_sha256, package_json,
                          updated_by_device_id)
                         VALUES ($1, $2, $3, $4, $5)",
                        &[
                            &workspace_id,
                            &recovery_version,
                            &package_sha256,
                            &package_json,
                            &recovery_package.updated_by_device_id,
                        ],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.workspaces
                         SET key_epoch = 1, directory_version = 1, directory_sha256 = $2,
                             rotation_state = 'steady', updated_by = $3, updated_at = now()
                         WHERE id = $1",
                        &[&workspace_id, &dir_sha, &actor_account_id],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.initialized",
                        "success",
                        Some(&request_id),
                        Some("workspace_directory"),
                        Some("1"),
                        json!({
                            "directoryVersion": 1,
                            "directorySha256": dir_sha,
                            "keyEpoch": 1,
                            "envelopeId": envelope.envelope_id,
                            "recoveryVersion": recovery_version,
                        }),
                    )
                    .await?;
                    Ok(WorkspaceInitView {
                        workspace_id,
                        directory_version: 1,
                        directory_sha256: dir_sha,
                        key_epoch: 1,
                        envelope_id: envelope.envelope_id,
                        recovery_version: recovery_version as u64,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn get_workspace(
        &self,
        account_id: &str,
        workspace_id: &str,
    ) -> Result<WorkspaceRecord, WorkspaceError> {
        let account_id = account_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspaceRecord, RepoErr> = async {
                    if let Some(record) =
                        load_workspace_metadata(&tx, &account_id, &workspace_id).await?
                    {
                        return Ok(record);
                    }
                    domain_err(we("workspace.forbidden", "工作区不存在或无权访问"))
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn submit_directory(
        &self,
        request: SubmitDirectoryRequest,
    ) -> Result<DirectorySubmitReport, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let directory = request.directory;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let directory = directory.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<DirectorySubmitReport, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we(
                            "workspace.directory",
                            "工作区尚未初始化，请先提交首版目录/信封/恢复包",
                        ));
                    }
                    let actor_role = fetch_membership_role(&tx, &workspace_id, &actor_account_id)
                        .await?;
                    if !matches!(
                        actor_role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we("workspace.forbidden", "无权提交工作区目录"));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    if directory.workspace_id != workspace_id {
                        return domain_err(we(
                            "workspace.directory",
                            "目录 workspaceId 与目标工作区不一致",
                        ));
                    }
                    if directory.signer_device_id != actor_device_id {
                        return domain_err(we(
                            "workspace.directory",
                            "目录签名设备必须为当前操作设备",
                        ));
                    }
                    let Some(previous) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                    };
                    let previous_sha = previous.directory_sha256().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    if workspace.directory_sha256.as_deref() != Some(previous_sha.as_str()) {
                        return domain_err(we("workspace.directory", "工作区 head 目录哈希缓存不一致"));
                    }
                    if workspace.key_epoch != previous.key_epoch as i64
                        || workspace.rotation_state != previous.rotation_state
                    {
                        return domain_err(we("workspace.key-epoch", "工作区 epoch/轮换状态缓存与目录不一致"));
                    }
                    verify_directory_chain(Some(&previous), &directory).map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    require_directory_signer_actor(
                        &tx,
                        &directory,
                        &actor_account_id,
                        &actor_device_id,
                        true,
                    )
                    .await?;
                    validate_directory_devices_against_db(&tx, &directory).await?;

                    // 成员关系同步与 last-owner 保护（立即删行，不保留 removed 状态）。
                    let membership_rows = tx
                        .query(
                            "SELECT account_id, role_id FROM hivepost_platform.workspace_memberships
                             WHERE workspace_id = $1 AND status = 'active' ORDER BY account_id ASC",
                            &[&workspace_id],
                        )
                        .await?;
                    let mut current_members = BTreeMap::new();
                    for row in membership_rows {
                        current_members
                            .insert(row.get::<_, String>(0), row.get::<_, String>(1));
                    }
                    let previous_owners: BTreeSet<String> = current_members
                        .iter()
                        .filter(|(_, role)| role.as_str() == "workspace_owner")
                        .map(|(account, _)| account.clone())
                        .collect();
                    let mut candidate_members = BTreeMap::new();
                    for member in &directory.members {
                        candidate_members
                            .insert(member.account_id.clone(), member.role.clone());
                    }
                    let next_owners: BTreeSet<String> = candidate_members
                        .iter()
                        .filter(|(_, role)| role.as_str() == "workspace_owner")
                        .map(|(account, _)| account.clone())
                        .collect();
                    if next_owners.is_empty() {
                        return domain_err(we("workspace.last-owner", "不得移除/降级最后一个 active Owner"));
                    }
                    if previous_owners.len() == 1
                        && previous_owners
                            .iter()
                            .any(|owner| !next_owners.contains(owner))
                    {
                        return domain_err(we("workspace.last-owner", "不得移除/降级最后一个 active Owner"));
                    }
                    let mut added_members = Vec::new();
                    let mut removed_members = Vec::new();
                    for (account_id, role) in &candidate_members {
                        match current_members.get(account_id) {
                            Some(existing_role) if existing_role != role => {
                                tx.execute(
                                    "UPDATE hivepost_platform.workspace_memberships
                                     SET role_id = $3, updated_at = now()
                                     WHERE workspace_id = $1 AND account_id = $2 AND status = 'active'",
                                    &[&workspace_id, account_id, role],
                                )
                                .await?;
                            }
                            Some(_) => {}
                            None => {
                                let invite = tx
                                    .query_opt(
                                        "SELECT role_id FROM hivepost_platform.workspace_invitations
                                         WHERE workspace_id = $1 AND invitee_account_id = $2
                                           AND status = 'pending' AND expires_at > now()",
                                        &[&workspace_id, account_id],
                                    )
                                    .await?;
                                match invite {
                                    Some(row) if row.get::<_, String>(0) == *role => {}
                                    _ => {
                                        return domain_err(we(
                                            "workspace.directory",
                                            "新增成员缺少匹配的 pending 邀请",
                                        ));
                                    }
                                }
                                added_members.push(account_id.clone());
                            }
                        }
                    }
                    for account_id in current_members.keys() {
                        if !candidate_members.contains_key(account_id) {
                            tx.execute(
                                "DELETE FROM hivepost_platform.workspace_memberships
                                 WHERE workspace_id = $1 AND account_id = $2",
                                &[&workspace_id, account_id],
                            )
                            .await?;
                            tx.execute(
                                "UPDATE hivepost_platform.workspace_invitations
                                 SET status = 'revoked'
                                 WHERE workspace_id = $1 AND invitee_account_id = $2
                                   AND status = 'pending'",
                                &[&workspace_id, account_id],
                            )
                            .await?;
                            removed_members.push(account_id.clone());
                        }
                    }

                    let prev_rotation_state = previous.rotation_state.as_str();
                    let next_rotation_state = directory.rotation_state.as_str();
                    if prev_rotation_state == "pending" && next_rotation_state == "steady" {
                        ensure_completion_envelopes(&tx, &workspace_id, &directory).await?;
                    }

                    let dir_json = directory.canonical_json().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    let dir_text = String::from_utf8(dir_json).map_err(|_| {
                        RepoErr::Domain(we("workspace.directory", "目录编码非法"))
                    })?;
                    let dir_sha = directory.directory_sha256().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_directories
                         (workspace_id, version, previous_sha256, directory_sha256, document_json,
                          signer_device_id, signature, key_epoch, rotation_state)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                        &[
                            &workspace_id,
                            &(directory.version as i64),
                            &directory.previous_sha256,
                            &dir_sha,
                            &dir_text,
                            &directory.signer_device_id,
                            &directory.signature,
                            &(directory.key_epoch as i64),
                            &directory.rotation_state,
                        ],
                    )
                    .await?;

                    let mut rotation_completed = false;
                    let mut rotation_reason: Option<String> = None;
                    let mut retired_epoch = None;
                    let mut activated_epoch = None;
                    match (prev_rotation_state, next_rotation_state) {
                        ("steady", "pending") => {
                            let rotation = directory.rotation.as_ref().ok_or_else(|| {
                                RepoErr::Domain(we("workspace.directory", "pending 目录缺少 rotation"))
                            })?;
                            let target_epoch = rotation.target_epoch as i64;
                            let existing_pending = tx
                                .query_opt(
                                    "SELECT epoch FROM hivepost_platform.workspace_key_epochs
                                     WHERE workspace_id = $1 AND state = 'pending'",
                                    &[&workspace_id],
                                )
                                .await?;
                            if existing_pending.is_some() {
                                return domain_err(we(
                                    "workspace.key-epoch",
                                    "已存在 pending epoch，禁止重复进入轮换",
                                ));
                            }
                            tx.execute(
                                "INSERT INTO hivepost_platform.workspace_key_epochs
                                 (workspace_id, epoch, state, directory_version)
                                 VALUES ($1, $2, 'pending', $3)",
                                &[
                                    &workspace_id,
                                    &target_epoch,
                                    &(directory.version as i64),
                                ],
                            )
                            .await?;
                            tx.execute(
                                "UPDATE hivepost_platform.workspaces
                                 SET directory_version = $2, directory_sha256 = $3,
                                     rotation_state = 'pending', updated_by = $4, updated_at = now()
                                 WHERE id = $1",
                                &[
                                    &workspace_id,
                                    &(directory.version as i64),
                                    &dir_sha,
                                    &actor_account_id,
                                ],
                            )
                            .await?;
                        }
                        ("steady", "steady") => {
                            tx.execute(
                                "UPDATE hivepost_platform.workspaces
                                 SET directory_version = $2, directory_sha256 = $3,
                                     updated_by = $4, updated_at = now()
                                 WHERE id = $1",
                                &[
                                    &workspace_id,
                                    &(directory.version as i64),
                                    &dir_sha,
                                    &actor_account_id,
                                ],
                            )
                            .await?;
                        }
                        ("pending", "steady") => {
                            let old_epoch = previous.key_epoch as i64;
                            let new_epoch = directory.key_epoch as i64;
                            rotation_reason = previous
                                .rotation
                                .as_ref()
                                .map(|rotation| rotation.reason.clone());
                            let pending_row = tx
                                .query_opt(
                                    "SELECT epoch FROM hivepost_platform.workspace_key_epochs
                                     WHERE workspace_id = $1 AND state = 'pending' FOR UPDATE",
                                    &[&workspace_id],
                                )
                                .await?;
                            if pending_row.as_ref().map(|row| row.get::<_, i64>(0))
                                != Some(new_epoch)
                            {
                                return domain_err(we(
                                    "workspace.key-epoch",
                                    "轮换完成 epoch 与 pending epoch 不一致",
                                ));
                            }
                            let active_row = tx
                                .query_opt(
                                    "SELECT epoch FROM hivepost_platform.workspace_key_epochs
                                     WHERE workspace_id = $1 AND state = 'active' FOR UPDATE",
                                    &[&workspace_id],
                                )
                                .await?;
                            if active_row.as_ref().map(|row| row.get::<_, i64>(0))
                                != Some(old_epoch)
                            {
                                return domain_err(we(
                                    "workspace.key-epoch",
                                    "当前 active epoch 与目录前序状态不一致",
                                ));
                            }
                            tx.execute(
                                "UPDATE hivepost_platform.workspace_key_epochs
                                 SET state = 'retired', retired_at = now()
                                 WHERE workspace_id = $1 AND epoch = $2",
                                &[&workspace_id, &old_epoch],
                            )
                            .await?;
                            tx.execute(
                                "UPDATE hivepost_platform.workspace_key_epochs
                                 SET state = 'active', activated_at = now(), directory_version = $3
                                 WHERE workspace_id = $1 AND epoch = $2",
                                &[
                                    &workspace_id,
                                    &new_epoch,
                                    &(directory.version as i64),
                                ],
                            )
                            .await?;
                            tx.execute(
                                "UPDATE hivepost_platform.workspaces
                                 SET key_epoch = $2, directory_version = $3, directory_sha256 = $4,
                                     rotation_state = 'steady', updated_by = $5, updated_at = now()
                                 WHERE id = $1",
                                &[
                                    &workspace_id,
                                    &new_epoch,
                                    &(directory.version as i64),
                                    &dir_sha,
                                    &actor_account_id,
                                ],
                            )
                            .await?;
                            rotation_completed = true;
                            retired_epoch = Some(old_epoch as u64);
                            activated_epoch = Some(new_epoch as u64);
                        }
                        _ => {
                            return domain_err(we(
                                "workspace.key-epoch",
                                "目录 rotationState 迁移非法",
                            ));
                        }
                    }

                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.directory.updated",
                        "success",
                        Some(&request_id),
                        Some("workspace_directory"),
                        Some(&directory.version.to_string()),
                        json!({
                            "version": directory.version,
                            "directorySha256": dir_sha,
                            "keyEpoch": directory.key_epoch,
                            "rotationState": directory.rotation_state,
                            "signerDeviceId": directory.signer_device_id,
                            "addedMembers": added_members,
                            "removedMembers": removed_members,
                        }),
                    )
                    .await?;
                    if rotation_completed {
                        let mut rotated_detail = json!({
                            "fromEpoch": retired_epoch,
                            "toEpoch": activated_epoch,
                            "directoryVersion": directory.version,
                            "activeDeviceCount": directory.active_device_ids().len(),
                        });
                        if let Some(reason) = &rotation_reason {
                            rotated_detail["rotationReason"] = json!(reason);
                        }
                        insert_audit(
                            &tx,
                            "workspace",
                            Some(&workspace_id),
                            "account",
                            Some(&actor_account_id),
                            "workspace.key.rotated",
                            "success",
                            Some(&request_id),
                            Some("workspace_directory"),
                            Some(&directory.version.to_string()),
                            rotated_detail,
                        )
                        .await?;
                    }
                    Ok(DirectorySubmitReport {
                        workspace_id,
                        version: directory.version,
                        directory_sha256: dir_sha,
                        key_epoch: directory.key_epoch,
                        rotation_state: directory.rotation_state.clone(),
                        signer_device_id: directory.signer_device_id.clone(),
                        added_members,
                        removed_members,
                        rotation_completed,
                        retired_epoch,
                        activated_epoch,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn remove_member(
        &self,
        request: RemoveMemberRequest,
    ) -> Result<DirectorySubmitReport, WorkspaceError> {
        let workspace_id = request.workspace_id.clone();
        let member_account_id = request.member_account_id.clone();
        let actor_account_id = request.actor_account_id.clone();
        let directory = request.directory.clone();
        if !directory
            .members
            .iter()
            .all(|member| member.account_id != member_account_id)
        {
            return Err(we("workspace.directory", "待移除成员仍在新目录中"));
        }
        if directory.rotation_state != "pending" {
            return Err(we(
                "workspace.directory",
                "成员移除以 rotationState=pending 目录开始",
            ));
        }
        let check_workspace = workspace_id.clone();
        let check_member = member_account_id.clone();
        let check_actor = actor_account_id.clone();
        let last_owner = self
            .with_tx(move |client| {
                let check_workspace = check_workspace.clone();
                let check_member = check_member.clone();
                let check_actor = check_actor.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Workspace(check_workspace.clone())).await?;
                    let outcome: Result<bool, RepoErr> = async {
                        let workspace_opt = fetch_workspace(&tx, &check_workspace, false).await?;
                        let workspace =
                            require_active_workspace(workspace_opt.as_ref(), false)
                                .map_err(RepoErr::Domain)?;
                        if workspace.directory_version <= 0 {
                            return domain_err(we("workspace.directory", "工作区尚未初始化"));
                        }
                        let actor_role =
                            fetch_membership_role(&tx, &check_workspace, &check_actor).await?;
                        if !matches!(
                            actor_role.as_deref(),
                            Some("workspace_owner") | Some("workspace_admin")
                        ) {
                            return domain_err(we("workspace.forbidden", "无权移除成员"));
                        }
                        let target_role =
                            fetch_membership_role(&tx, &check_workspace, &check_member).await?;
                        let Some(target_role) = target_role else {
                            return domain_err(we("workspace.forbidden", "成员不存在或不在工作区"));
                        };
                        let owner_count: i64 = tx
                            .query_one(
                                "SELECT count(*)::bigint FROM hivepost_platform.workspace_memberships
                                 WHERE workspace_id = $1 AND role_id = 'workspace_owner' AND status = 'active'",
                                &[&check_workspace],
                            )
                            .await?
                            .get(0);
                        Ok(target_role == "workspace_owner" && owner_count <= 1)
                    }
                    .await;
                    match outcome {
                        Ok(value) => {
                            tx.commit().await?;
                            Ok(Ok(value))
                        }
                        Err(RepoErr::Domain(error)) => {
                            let _ = tx.rollback().await;
                            Ok(Err(error))
                        }
                        Err(RepoErr::Db(error)) => {
                            let _ = tx.rollback().await;
                            Err(error)
                        }
                    }
                })
            })
            .await?;
        if last_owner {
            return Err(we("workspace.last-owner", "不得移除最后一个 active Owner"));
        }
        self.submit_directory(SubmitDirectoryRequest {
            actor_account_id,
            actor_device_id: request.actor_device_id,
            workspace_id: request.workspace_id,
            directory: request.directory,
            request_id: request.request_id,
        })
        .await
    }

    pub async fn submit_envelope(
        &self,
        request: SubmitEnvelopeRequest,
    ) -> Result<EnvelopeSubmitReport, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let envelope = request.envelope;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let envelope = envelope.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<EnvelopeSubmitReport, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.key-envelope", "工作区目录尚未初始化"));
                    }
                    let actor_role = fetch_membership_role(&tx, &workspace_id, &actor_account_id)
                        .await?;
                    if !matches!(
                        actor_role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we("workspace.forbidden", "仅 Owner/Admin 可提交密钥信封"));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.key-envelope", "工作区目录 head 缺失"));
                    };
                    if envelope.workspace_id != workspace_id {
                        return domain_err(we("workspace.key-envelope", "信封 workspaceId 不一致"));
                    }
                    if envelope.sender_device_id != actor_device_id {
                        return domain_err(we("workspace.key-envelope", "信封发送设备必须为当前操作设备"));
                    }
                    require_directory_signer_actor(
                        &tx,
                        &directory,
                        &actor_account_id,
                        &actor_device_id,
                        true,
                    )
                    .await?;
                    let Some((recipient_member, recipient_device)) =
                        directory.device_entry(&envelope.device_id)
                    else {
                        return domain_err(we("workspace.key-envelope", "收件设备不在目录 active 设备中"));
                    };
                    if recipient_member.account_id != envelope.member_id {
                        return domain_err(we("workspace.key-envelope", "信封 memberId 与收件成员不一致"));
                    }
                    if recipient_device.kex_public_key != envelope.recipient_key_agreement_public_key
                    {
                        return domain_err(we("workspace.key-envelope", "信封收件公钥与目录设备不一致"));
                    }
                    verify_envelope_against_directory(
                        &tx,
                        &envelope,
                        &directory,
                        Some(&recipient_member.account_id),
                    )
                    .await?;
                    let recipient_account_id = recipient_member.account_id.clone();
                    let recipient_device_id = envelope.device_id.clone();
                    let recipient_account = require_actor_device(
                        &tx,
                        &recipient_account_id,
                        &recipient_device_id,
                        "workspace.key-envelope",
                    )
                    .await
                    .map_err(|_| RepoErr::Domain(we("workspace.device-revoked", "收件设备已撤销")))?;
                    if recipient_account.device_id != recipient_device_id {
                        return domain_err(we("workspace.device-revoked", "收件设备已撤销"));
                    }
                    let count: i64 = tx
                        .query_one(
                            "SELECT count(*)::bigint FROM hivepost_platform.workspace_key_envelopes
                             WHERE workspace_id = $1",
                            &[&workspace_id],
                        )
                        .await?
                        .get(0);
                    if count >= MAX_ENVELOPES_PER_WORKSPACE {
                        return domain_err(we("workspace.quota", "每工作区信封总数超过 4096 上限"));
                    }
                    let duplicate_recipient = tx
                        .query_opt(
                            "SELECT envelope_id FROM hivepost_platform.workspace_key_envelopes
                             WHERE workspace_id = $1 AND recipient_device_id = $2 AND key_epoch = $3",
                            &[
                                &workspace_id,
                                &envelope.device_id,
                                &(envelope.key_epoch as i64),
                            ],
                        )
                        .await?;
                    if duplicate_recipient.is_some() {
                        return domain_err(we("workspace.key-envelope", "该设备/epoch 已存在不可变信封"));
                    }
                    let envelope_json = envelope.canonical_json().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope"))
                    })?;
                    if envelope_json.len() > 16 * 1024 {
                        return domain_err(we("workspace.quota", "信封超过 16 KiB 上限"));
                    }
                    let envelope_json = String::from_utf8(envelope_json).map_err(|_| {
                        RepoErr::Domain(we("workspace.key-envelope", "信封编码非法"))
                    })?;
                    let envelope_sha256 = sha256_hex(envelope_json.as_bytes());
                    let duplicate_sha = tx
                        .query_opt(
                            "SELECT envelope_id FROM hivepost_platform.workspace_key_envelopes
                             WHERE workspace_id = $1 AND envelope_sha256 = $2",
                            &[&workspace_id, &envelope_sha256],
                        )
                        .await?;
                    if duplicate_sha.is_some() {
                        return domain_err(we("workspace.key-envelope", "信封内容重复提交"));
                    }
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_key_envelopes
                         (envelope_id, workspace_id, key_epoch, recipient_account_id,
                          recipient_device_id, recipient_kex_public_key, sender_device_id,
                          envelope_sha256, envelope_json)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                        &[
                            &envelope.envelope_id,
                            &workspace_id,
                            &(envelope.key_epoch as i64),
                            &recipient_account_id,
                            &envelope.device_id,
                            &envelope.recipient_key_agreement_public_key,
                            &envelope.sender_device_id,
                            &envelope_sha256,
                            &envelope_json,
                        ],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.key-envelope.created",
                        "success",
                        Some(&request_id),
                        Some("workspace_key_envelope"),
                        Some(&envelope.envelope_id),
                        json!({
                            "envelopeId": envelope.envelope_id,
                            "recipientDeviceId": envelope.device_id,
                            "keyEpoch": envelope.key_epoch,
                            "envelopeSha256": envelope_sha256,
                        }),
                    )
                    .await?;
                    Ok(EnvelopeSubmitReport {
                        workspace_id,
                        envelope_id: envelope.envelope_id,
                        recipient_device_id: envelope.device_id,
                        key_epoch: envelope.key_epoch,
                        envelope_sha256,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn create_invitation(
        &self,
        request: CreateInvitationRequest,
    ) -> Result<InvitationView, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let invitee_account_id = request.invitee_account_id;
        let role = request.role;
        let history_scope = request.history_scope;
        let grant_history = request.grant_history;
        let expires_in_secs = request.expires_in_secs;
        let request_id = request.request_id;
        if !matches!(
            role.as_str(),
            "workspace_owner" | "workspace_admin" | "workspace_editor" | "workspace_viewer"
        ) {
            return Err(we("workspace.directory", "邀请角色非法"));
        }
        if history_scope != "from_now" && history_scope != "full" {
            return Err(we(
                "workspace.directory",
                "historyScope 仅支持 from_now/full",
            ));
        }
        if history_scope == "full" && !grant_history {
            return Err(we("workspace.history-denied", "full 历史范围需要显式授权"));
        }
        let ttl_secs = expires_in_secs.unwrap_or(INVITATION_DEFAULT_TTL_SECS);
        if ttl_secs == 0 || ttl_secs > INVITATION_MAX_TTL_SECS {
            return Err(we(
                "workspace.directory",
                "邀请有效期必须在 1 秒到 30 天之间",
            ));
        }
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let invitee_account_id = invitee_account_id.clone();
            let role = role.clone();
            let history_scope = history_scope.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<InvitationView, RepoErr> = async {
                    // 档位约束（ADR 0110 §4.1/D3）：个人档禁用邀请 API。
                    let settings = super::instance::load_instance_settings(&tx).await?;
                    if settings.profile() == super::instance::InstallProfile::Personal {
                        return domain_err(we(
                            "workspace.mode",
                            "个人档已禁用团队成员邀请；如需邀请请在管理后台切换为团队档",
                        ));
                    }
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    let actor_role =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if !matches!(
                        actor_role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we("workspace.forbidden", "无权创建邀请"));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                    };
                    require_directory_signer_actor(
                        &tx,
                        &directory,
                        &actor_account_id,
                        &actor_device_id,
                        true,
                    )
                    .await?;
                    if actor_account_id == invitee_account_id {
                        return domain_err(we(
                            "workspace.forbidden",
                            "无法创建邀请：账号或权限不可用",
                        ));
                    }
                    let invitee = tx
                        .query_opt(
                            "SELECT status FROM hivepost_platform.accounts WHERE id = $1",
                            &[&invitee_account_id],
                        )
                        .await?;
                    match invitee {
                        Some(row) if row.get::<_, String>(0) == "active" => {}
                        _ => {
                            return domain_err(we(
                                "workspace.forbidden",
                                "无法创建邀请：账号或权限不可用",
                            ));
                        }
                    }
                    if fetch_membership_role(&tx, &workspace_id, &invitee_account_id)
                        .await?
                        .is_some()
                    {
                        return domain_err(we(
                            "workspace.forbidden",
                            "无法创建邀请：账号或权限不可用",
                        ));
                    }
                    if count_workspace_members(&tx, &workspace_id).await?
                        >= quota_max_members(&tx, &workspace_id).await?
                    {
                        return domain_err(we("workspace.quota", "工作区成员数量超过配额上限"));
                    }
                    let pending = tx
                        .query_opt(
                            "SELECT id FROM hivepost_platform.workspace_invitations
                             WHERE workspace_id = $1 AND invitee_account_id = $2
                               AND status = 'pending'",
                            &[&workspace_id, &invitee_account_id],
                        )
                        .await?;
                    if pending.is_some() {
                        return domain_err(we(
                            "workspace.invite-pending",
                            "该账号已有 pending 邀请",
                        ));
                    }
                    let invitation_id = format!("inv_{}", random_hex(16));
                    let approved_by_device_id = if history_scope == "full" {
                        Some(actor_device_id.clone())
                    } else {
                        None
                    };
                    let row = tx
                        .query_one(
                            "INSERT INTO hivepost_platform.workspace_invitations
                             (id, workspace_id, invitee_account_id, role_id, history_scope,
                              status, invited_by, approved_by_device_id, invited_key_epoch,
                              expires_at)
                             VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, $8,
                                     now() + make_interval(secs => $9))
                             RETURNING (EXTRACT(EPOCH FROM created_at) * 1000)::bigint,
                                       (EXTRACT(EPOCH FROM expires_at) * 1000)::bigint",
                            &[
                                &invitation_id,
                                &workspace_id,
                                &invitee_account_id,
                                &role,
                                &history_scope,
                                &actor_account_id,
                                &approved_by_device_id,
                                &workspace.key_epoch,
                                &(ttl_secs as f64),
                            ],
                        )
                        .await?;
                    let created_at_ms: i64 = row.get(0);
                    let expires_at_ms: i64 = row.get(1);
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.invitation.created",
                        "success",
                        Some(&request_id),
                        Some("workspace_invitation"),
                        Some(&invitation_id),
                        json!({
                            "invitationId": invitation_id,
                            "inviteeAccountId": invitee_account_id,
                            "role": role,
                            "historyScope": history_scope,
                            "expiresAtMs": expires_at_ms,
                        }),
                    )
                    .await?;
                    if history_scope == "full" {
                        insert_audit(
                            &tx,
                            "workspace",
                            Some(&workspace_id),
                            "account",
                            Some(&actor_account_id),
                            "workspace.history.granted",
                            "success",
                            Some(&request_id),
                            Some("workspace_invitation"),
                            Some(&invitation_id),
                            json!({
                                "invitationId": invitation_id,
                                "inviteeAccountId": invitee_account_id,
                                "role": role,
                                "approvedByDeviceId": actor_device_id,
                            }),
                        )
                        .await?;
                    }
                    Ok(InvitationView {
                        id: invitation_id,
                        workspace_id,
                        invitee_account_id,
                        role,
                        history_scope,
                        status: "pending".to_string(),
                        invited_by: actor_account_id,
                        approved_by_device_id,
                        invited_key_epoch: workspace.key_epoch as u64,
                        directory_version: None,
                        created_at_ms,
                        expires_at_ms,
                        accepted_at_ms: None,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn accept_invitation(
        &self,
        request: AcceptInvitationRequest,
    ) -> Result<InvitationView, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let invitation_id = request.invitation_id;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let invitation_id = invitation_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<InvitationView, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.invite-pending", "工作区目录尚未初始化"));
                    }
                    if workspace.rotation_state == "pending" {
                        return domain_err(we("workspace.rotation-pending", "轮换未完成，暂不能接受邀请"));
                    }
                    let invitation_row = tx
                        .query_opt(
                            "SELECT id, workspace_id, invitee_account_id, role_id, history_scope,
                                    status, invited_by, approved_by_device_id, directory_version,
                                    invited_key_epoch,
                                    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM expires_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM accepted_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_invitations
                             WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
                            &[&invitation_id, &workspace_id],
                        )
                        .await?;
                    let Some(row) = invitation_row else {
                        return domain_err(we("workspace.forbidden", "邀请不存在或无权接受"));
                    };
                    let invitee_account_id: String = row.get(2);
                    if invitee_account_id != actor_account_id {
                        return domain_err(we("workspace.forbidden", "邀请不存在或无权接受"));
                    }
                    let role: String = row.get(3);
                    let history_scope: String = row.get(4);
                    let current_status: String = row.get(5);
                    let invited_by: String = row.get(6);
                    let approved_by_device_id: Option<String> = row.get(7);
                    let accepted_directory_version: Option<i64> = row.get(8);
                    let invited_key_epoch: i64 = row.get(9);
                    let created_at_ms: i64 = row.get(10);
                    let expires_at_ms: i64 = row.get(11);
                    let accepted_at_ms: Option<i64> = row.get(12);
                    let invitation_view = |status: &str,
                                           accepted_ms: Option<i64>,
                                           directory_version: Option<u64>|
                     -> InvitationView {
                        InvitationView {
                            id: invitation_id.clone(),
                            workspace_id: workspace_id.clone(),
                            invitee_account_id: invitee_account_id.clone(),
                            role: role.clone(),
                            history_scope: history_scope.clone(),
                            status: status.to_string(),
                            invited_by: invited_by.clone(),
                            approved_by_device_id: approved_by_device_id.clone(),
                            invited_key_epoch: invited_key_epoch.max(0) as u64,
                            directory_version,
                            created_at_ms,
                            expires_at_ms,
                            accepted_at_ms: accepted_ms,
                        }
                    };
                    if current_status == "accepted" {
                        return Ok(invitation_view(
                            "accepted",
                            accepted_at_ms,
                            accepted_directory_version.map(|v| v.max(0) as u64),
                        ));
                    }
                    if current_status != "pending" {
                        return domain_err(we("workspace.invite-pending", "邀请不再处于 pending"));
                    }
                    if expires_at_ms <= now_ms() {
                        return domain_err(we("workspace.invite-pending", "邀请已过期"));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.invite-pending",
                    )
                    .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.invite-pending", "工作区目录 head 缺失"));
                    };
                    let Some((member, device_entry)) = directory.device_entry(&actor_device_id) else {
                        return domain_err(we("workspace.invite-pending", "当前设备尚未写入工作区目录"));
                    };
                    if member.account_id != actor_account_id || member.role != role {
                        return domain_err(we("workspace.invite-pending", "目录成员/角色与邀请不一致"));
                    }
                    let stored_device = fetch_device(&tx, &actor_device_id).await?;
                    let Some(stored_device) = stored_device else {
                        return domain_err(we("workspace.invite-pending", "设备尚未登记"));
                    };
                    if stored_device.status != "active"
                        || stored_device.account_id != actor_account_id
                        || stored_device.sig_public_key != device_entry.sig_public_key
                        || stored_device.kex_public_key != device_entry.kex_public_key
                        || stored_device.credential_sha256 != device_entry.credential_sha256
                    {
                        return domain_err(we("workspace.invite-pending", "设备状态与目录不一致"));
                    }
                    if history_scope == "from_now" {
                        if directory.key_epoch <= invited_key_epoch.max(0) as u64 {
                            return domain_err(we(
                                "workspace.invite-pending",
                                "from_now 邀请必须先完成新 epoch 轮换再接受",
                            ));
                        }
                        ensure_device_envelope_for_epoch(
                            &tx,
                            &workspace_id,
                            &actor_device_id,
                            &device_entry.kex_public_key,
                            directory.key_epoch,
                            Some(&directory),
                        )
                        .await?;
                        let old_envelopes: i64 = tx
                            .query_one(
                                "SELECT count(*)::bigint FROM hivepost_platform.workspace_key_envelopes
                                 WHERE workspace_id = $1 AND recipient_device_id = $2
                                   AND key_epoch < $3",
                                &[
                                    &workspace_id,
                                    &actor_device_id,
                                    &(directory.key_epoch as i64),
                                ],
                            )
                            .await?
                            .get(0);
                        if old_envelopes > 0 {
                            return domain_err(we(
                                "workspace.invite-pending",
                                "from_now 新成员不得持有旧 epoch 信封",
                            ));
                        }
                    } else {
                        let Some(approver) = approved_by_device_id.clone() else {
                            return domain_err(we("workspace.invite-pending", "full 邀请缺少显式授权设备"));
                        };
                        let Some((approver_member, _)) = directory.device_entry(&approver) else {
                            return domain_err(we("workspace.invite-pending", "full 授权设备不在目录中"));
                        };
                        if !matches!(
                            approver_member.role.as_str(),
                            "workspace_owner" | "workspace_admin"
                        ) {
                            return domain_err(we("workspace.history-denied", "full 授权设备权限不足"));
                        }
                        let approver_device = fetch_device(&tx, &approver).await?;
                        if approver_device.is_none_or(|device| device.status != "active") {
                            return domain_err(we("workspace.invite-pending", "full 授权设备不可用"));
                        }
                        let epochs: Vec<i64> = tx
                            .query(
                                "SELECT epoch FROM hivepost_platform.workspace_key_epochs
                                 WHERE workspace_id = $1 AND state IN ('active', 'retired')
                                 ORDER BY epoch ASC",
                                &[&workspace_id],
                            )
                            .await?
                            .into_iter()
                            .map(|row| row.get(0))
                            .collect();
                        if epochs.is_empty() {
                            return domain_err(we("workspace.invite-pending", "工作区缺少有效 epoch"));
                        }
                        for epoch in epochs {
                            ensure_device_envelope_for_epoch(
                                &tx,
                                &workspace_id,
                                &actor_device_id,
                                &device_entry.kex_public_key,
                                epoch as u64,
                                None,
                            )
                            .await?;
                        }
                    }
                    let already_member =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id)
                            .await?
                            .is_some();
                    if !already_member
                        && count_workspace_members(&tx, &workspace_id).await?
                            >= quota_max_members(&tx, &workspace_id).await?
                    {
                        return domain_err(we("workspace.quota", "工作区成员数量超过配额上限"));
                    }
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_memberships
                         (workspace_id, account_id, role_id, granted_by)
                         VALUES ($1, $2, $3, $4)
                         ON CONFLICT (workspace_id, account_id)
                         DO UPDATE SET role_id = EXCLUDED.role_id, status = 'active',
                                       removed_at = NULL, removed_by = NULL, updated_at = now()",
                        &[&workspace_id, &actor_account_id, &role, &invited_by],
                    )
                    .await?;
                    let updated = tx
                        .query_one(
                            "UPDATE hivepost_platform.workspace_invitations
                             SET status = 'accepted', accepted_at = now(), directory_version = $3
                             WHERE id = $1 AND workspace_id = $2
                             RETURNING (EXTRACT(EPOCH FROM accepted_at) * 1000)::bigint",
                            &[
                                &invitation_id,
                                &workspace_id,
                                &workspace.directory_version,
                            ],
                        )
                        .await?;
                    let accepted_ms: i64 = updated.get(0);
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.member.joined",
                        "success",
                        Some(&request_id),
                        Some("workspace_invitation"),
                        Some(&invitation_id),
                        json!({
                            "invitationId": invitation_id,
                            "accountId": actor_account_id,
                            "role": role,
                            "historyScope": history_scope,
                            "directoryVersion": workspace.directory_version,
                            "keyEpoch": workspace.key_epoch,
                            "deviceId": actor_device_id,
                        }),
                    )
                    .await?;
                    Ok(invitation_view(
                        "accepted",
                        Some(accepted_ms),
                        Some(workspace.directory_version as u64),
                    ))
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn submit_recovery_package(
        &self,
        request: SubmitRecoveryPackageRequest,
    ) -> Result<RecoveryPackageView, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let package = request.package;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let package = package.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<RecoveryPackageView, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.recovery", "工作区尚未初始化"));
                    }
                    if workspace.rotation_state == "pending" {
                        return domain_err(we("workspace.rotation-pending", "轮换未完成，暂不能更新恢复包"));
                    }
                    let actor_role = fetch_membership_role(&tx, &workspace_id, &actor_account_id)
                        .await?;
                    if !matches!(
                        actor_role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we("workspace.forbidden", "仅 Owner/Admin 可更新恢复包"));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.recovery", "工作区目录 head 缺失"));
                    };
                    let epochs: Vec<u64> = tx
                        .query(
                            "SELECT epoch FROM hivepost_platform.workspace_key_epochs
                             WHERE workspace_id = $1 AND state IN ('active', 'retired')
                             ORDER BY epoch ASC",
                            &[&workspace_id],
                        )
                        .await?
                        .into_iter()
                        .map(|row| row.get::<_, i64>(0) as u64)
                        .collect();
                    if epochs.is_empty() {
                        return domain_err(we("workspace.recovery", "工作区缺少有效 epoch"));
                    }
                    let (package_json, package_sha256, recovery_version) =
                        validate_recovery_package_for_workspace(
                            &tx,
                            workspace,
                            &directory,
                            &actor_device_id,
                            &package,
                            &epochs,
                        )
                        .await?;
                    let existing_max: Option<i64> = tx
                        .query_opt(
                            "SELECT max(recovery_version)::bigint FROM hivepost_platform.workspace_recovery_packages
                             WHERE workspace_id = $1",
                            &[&workspace_id],
                        )
                        .await?
                        .and_then(|row| row.get(0));
                    ensure_recovery_version_monotonic(existing_max, recovery_version)
                        .map_err(RepoErr::Domain)?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_recovery_packages
                         (workspace_id, recovery_version, package_sha256, package_json,
                          updated_by_device_id)
                         VALUES ($1, $2, $3, $4, $5)",
                        &[
                            &workspace_id,
                            &recovery_version,
                            &package_sha256,
                            &package_json,
                            &package.updated_by_device_id,
                        ],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.recovery-package.updated",
                        "success",
                        Some(&request_id),
                        Some("workspace_recovery_package"),
                        Some(&recovery_version.to_string()),
                        json!({
                            "recoveryVersion": recovery_version,
                            "keyEpochs": epochs,
                            "updatedByDeviceId": package.updated_by_device_id,
                            "packageSha256": package_sha256,
                        }),
                    )
                    .await?;
                    let created_at_ms: i64 = tx
                        .query_one(
                            "SELECT (EXTRACT(EPOCH FROM created_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_recovery_packages
                             WHERE workspace_id = $1 AND recovery_version = $2",
                            &[&workspace_id, &recovery_version],
                        )
                        .await?
                        .get(0);
                    Ok(RecoveryPackageView {
                        workspace_id,
                        recovery_version: recovery_version as u64,
                        package_sha256,
                        updated_by_device_id: package.updated_by_device_id,
                        created_at_ms,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn put_object(
        &self,
        request: PutObjectRequest,
    ) -> Result<ObjectPutReport, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let container = request.container;
        let metadata = request.metadata.unwrap_or_else(|| json!({}));
        if !metadata.is_object() {
            return Err(we("workspace.object", "对象 metadata 必须是 JSON 对象"));
        }
        let metadata_bytes = serde_json::to_vec(&metadata)
            .map_err(|_| we("workspace.object", "对象 metadata 编码非法"))?;
        if metadata_bytes.len() > MAX_OBJECT_METADATA_BYTES {
            return Err(we("workspace.quota", "对象 metadata 超过 8 KiB 上限"));
        }
        let data_dir = self.data_dir.clone();
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let container = container.clone();
            let metadata = metadata.clone();
            let data_dir = data_dir.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<ObjectPutReport, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.object", "工作区尚未初始化"));
                    }
                    let actor_role = fetch_membership_role(&tx, &workspace_id, &actor_account_id)
                        .await?;
                    if !matches!(
                        actor_role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin") | Some("workspace_editor")
                    ) {
                        return domain_err(we("workspace.forbidden", "当前工作区角色无写入权限"));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.object", "工作区目录 head 缺失"));
                    };
                    require_directory_signer_actor(
                        &tx,
                        &directory,
                        &actor_account_id,
                        &actor_device_id,
                        false,
                    )
                    .await?;
                    if workspace.rotation_state == "pending" {
                        return domain_err(we("workspace.rotation-pending", "轮换未完成，禁止写入新对象"));
                    }
                    ensure_directory_devices_not_revoked(&tx, &directory).await?;
                    let active_epoch = workspace.key_epoch.max(0) as u64;
                    let (header, digest) =
                        validate_workspace_object_for_write(&container, &workspace_id, active_epoch)
                            .map_err(|error| {
                                RepoErr::Domain(map_kernel_error(error, "workspace.object"))
                            })?;
                    let object_key = header.object_key.clone();
                    let object_type = header.object_type.clone();
                    let key_epoch = header.key_epoch;
                    let byte_size = container.len() as i64;
                    let storage_relpath = object_storage_relpath(&workspace_id, &digest);
                    let existing = tx
                        .query_opt(
                            "SELECT object_type, key_epoch, cipher_sha256, byte_size, storage_relpath,
                                    metadata,
                                    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM deleted_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_objects
                             WHERE workspace_id = $1 AND object_key = $2 FOR UPDATE",
                            &[&workspace_id, &object_key],
                        )
                        .await?;
                    if let Some(row) = existing {
                        let prior_type: String = row.get(0);
                        let prior_epoch: i64 = row.get(1);
                        let prior_digest: String = row.get(2);
                        let prior_size: i64 = row.get(3);
                        let prior_relpath: String = row.get(4);
                        let prior_metadata: Value = row.get(5);
                        let prior_created_ms: i64 = row.get(6);
                        let prior_deleted_ms: Option<i64> = row.get(7);
                        if prior_deleted_ms.is_none()
                            && prior_type == object_type
                            && prior_epoch == key_epoch as i64
                            && prior_digest == digest
                            && prior_size == byte_size
                        {
                            ensure_object_blob_exists(&data_dir, &storage_relpath, &container)?;
                            return Ok(ObjectPutReport {
                                workspace_id,
                                object_key,
                                object_type,
                                key_epoch,
                                cipher_sha256: digest,
                                byte_size,
                                storage_relpath: prior_relpath,
                                idempotent: true,
                            });
                        }
                        let _ = prior_metadata;
                        let _ = prior_created_ms;
                        return domain_err(we(
                            "workspace.object-conflict",
                            "同 object_key 已存在不同密文/属性（拒绝覆盖）",
                        ));
                    }
                    let same_hash = tx
                        .query_opt(
                            "SELECT object_key FROM hivepost_platform.workspace_objects
                             WHERE workspace_id = $1 AND cipher_sha256 = $2",
                            &[&workspace_id, &digest],
                        )
                        .await?;
                    if let Some(row) = same_hash {
                        let other_key: String = row.get(0);
                        if other_key != object_key {
                            return domain_err(we(
                                "workspace.object-conflict",
                                "同哈希密文已绑定到其他 object_key",
                            ));
                        }
                    }
                    let quota_row = tx
                        .query_opt(
                            "SELECT max_bytes, max_objects FROM hivepost_platform.workspace_quotas
                             WHERE workspace_id = $1 FOR UPDATE",
                            &[&workspace_id],
                        )
                        .await?;
                    let (max_bytes, max_objects) = match quota_row {
                        Some(row) => (row.get::<_, i64>(0), row.get::<_, i64>(1)),
                        None => (DEFAULT_QUOTA_MAX_BYTES, DEFAULT_QUOTA_MAX_OBJECTS),
                    };
                    let usage = tx
                        .query_one(
                            "SELECT count(*)::bigint, COALESCE(sum(byte_size), 0)::bigint
                             FROM hivepost_platform.workspace_objects
                             WHERE workspace_id = $1 AND deleted_at IS NULL",
                            &[&workspace_id],
                        )
                        .await?;
                    let current_objects: i64 = usage.get(0);
                    let current_bytes: i64 = usage.get(1);
                    if current_objects + 1 > max_objects
                        || current_bytes.saturating_add(byte_size) > max_bytes
                    {
                        return domain_err(we("workspace.quota", "工作区对象数量或容量配额已超限"));
                    }
                    write_object_blob(&data_dir, &workspace_id, &digest, &container)?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_objects
                         (workspace_id, object_key, object_type, key_epoch, cipher_sha256,
                          byte_size, storage_relpath, metadata, created_by_device_id)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                        &[
                            &workspace_id,
                            &object_key,
                            &object_type,
                            &(key_epoch as i64),
                            &digest,
                            &byte_size,
                            &storage_relpath,
                            &metadata,
                            &actor_device_id,
                        ],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.object.put",
                        "success",
                        Some(&request_id),
                        Some("workspace_object"),
                        Some(&object_key),
                        json!({
                            "objectKey": object_key,
                            "objectType": object_type,
                            "keyEpoch": key_epoch,
                            "cipherSha256": digest,
                            "byteSize": byte_size,
                            "idempotent": false,
                        }),
                    )
                    .await?;
                    Ok(ObjectPutReport {
                        workspace_id,
                        object_key,
                        object_type,
                        key_epoch,
                        cipher_sha256: digest,
                        byte_size,
                        storage_relpath,
                        idempotent: false,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 对象逻辑删除（ADR 0110 D5）：仅写 `deleted_at` 墓碑并审计，不删除密文 blob；
    /// 幂等（已删返回原 `deletedAtMs` 且 `alreadyDeleted=true`）；已删键不可再 PUT；
    /// 轮换 pending 时拒绝；Editor+ 角色与当前目录 active 设备签名。
    pub async fn delete_object(
        &self,
        request: DeleteObjectRequest,
    ) -> Result<ObjectDeleteReport, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let object_key = request.object_key;
        validate_object_key(&object_key)
            .map_err(|error| map_kernel_error(error, "workspace.object"))?;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let object_key = object_key.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<ObjectDeleteReport, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    let actor_role =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if !matches!(
                        actor_role.as_deref(),
                        Some("workspace_owner")
                            | Some("workspace_admin")
                            | Some("workspace_editor")
                    ) {
                        return domain_err(we("workspace.forbidden", "当前工作区角色无删除权限"));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.object", "工作区目录 head 缺失"));
                    };
                    require_directory_signer_actor(
                        &tx,
                        &directory,
                        &actor_account_id,
                        &actor_device_id,
                        false,
                    )
                    .await?;
                    if workspace.rotation_state == "pending" {
                        return domain_err(we(
                            "workspace.rotation-pending",
                            "轮换未完成，禁止删除对象",
                        ));
                    }
                    ensure_directory_devices_not_revoked(&tx, &directory).await?;
                    let row = tx
                        .query_opt(
                            "SELECT object_type, key_epoch, cipher_sha256, byte_size,
                                    (EXTRACT(EPOCH FROM deleted_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_objects
                             WHERE workspace_id = $1 AND object_key = $2 FOR UPDATE",
                            &[&workspace_id, &object_key],
                        )
                        .await?;
                    let Some(row) = row else {
                        return domain_err(we("workspace.object", "对象不存在"));
                    };
                    let prior_type: String = row.get(0);
                    let prior_epoch: i64 = row.get(1);
                    let prior_digest: String = row.get(2);
                    let prior_size: i64 = row.get(3);
                    let prior_deleted_ms: Option<i64> = row.get(4);
                    if let Some(deleted_ms) = prior_deleted_ms {
                        return Ok(ObjectDeleteReport {
                            workspace_id,
                            object_key,
                            deleted_at_ms: deleted_ms,
                            already_deleted: true,
                        });
                    }
                    let deleted_at_ms: i64 = tx
                        .query_one(
                            "UPDATE hivepost_platform.workspace_objects
                             SET deleted_at = now()
                             WHERE workspace_id = $1 AND object_key = $2 AND deleted_at IS NULL
                             RETURNING (EXTRACT(EPOCH FROM deleted_at) * 1000)::bigint",
                            &[&workspace_id, &object_key],
                        )
                        .await?
                        .get(0);
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.object.deleted",
                        "success",
                        Some(&request_id),
                        Some("workspace_object"),
                        Some(&object_key),
                        json!({
                            "objectKey": object_key,
                            "objectType": prior_type,
                            "keyEpoch": prior_epoch,
                            "cipherSha256": prior_digest,
                            "byteSize": prior_size,
                            "alreadyDeleted": false,
                        }),
                    )
                    .await?;
                    Ok(ObjectDeleteReport {
                        workspace_id,
                        object_key,
                        deleted_at_ms,
                        already_deleted: false,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn get_object_bytes(
        &self,
        account_id: &str,
        device_id: &str,
        workspace_id: &str,
        object_key: &str,
    ) -> Result<Vec<u8>, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let device_id = device_id.to_string();
        let workspace_id = workspace_id.to_string();
        let object_key = object_key.to_string();
        let data_dir = self.data_dir.clone();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let device_id = device_id.clone();
            let workspace_id = workspace_id.clone();
            let object_key = object_key.clone();
            let data_dir = data_dir.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<(Vec<u8>, String), RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), true)
                        .map_err(RepoErr::Domain)?;
                    let role = fetch_membership_role(&tx, &workspace_id, &account_id).await?;
                    if role.is_none() {
                        return domain_err(we("workspace.forbidden", "非工作区成员"));
                    }
                    require_actor_device(&tx, &account_id, &device_id, "workspace.forbidden")
                        .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.object", "工作区目录 head 缺失"));
                    };
                    require_directory_signer_actor(&tx, &directory, &account_id, &device_id, false)
                        .await?;
                    let row = tx
                        .query_opt(
                            "SELECT cipher_sha256, byte_size, storage_relpath
                             FROM hivepost_platform.workspace_objects
                             WHERE workspace_id = $1 AND object_key = $2 AND deleted_at IS NULL",
                            &[&workspace_id, &object_key],
                        )
                        .await?;
                    let Some(row) = row else {
                        return domain_err(we("workspace.object", "对象不存在"));
                    };
                    let cipher_sha256: String = row.get(0);
                    let byte_size: i64 = row.get(1);
                    let storage_relpath: String = row.get(2);
                    let relpath_check = object_storage_relpath(&workspace_id, &cipher_sha256);
                    if storage_relpath != relpath_check {
                        return domain_err(we("workspace.object", "对象存储路径非法"));
                    }
                    let path = data_dir.join(&storage_relpath);
                    let bytes = fs::read(&path).map_err(|_| {
                        RepoErr::Domain(we("workspace.object", "对象密文字节缺失或不可读"))
                    })?;
                    let actual_digest = container_digest(&bytes).map_err(|_| {
                        RepoErr::Domain(we("workspace.object", "对象密文容器结构非法"))
                    })?;
                    if bytes.len() as i64 != byte_size || actual_digest != cipher_sha256 {
                        return domain_err(we("workspace.object", "对象密文字节与索引摘要不一致"));
                    }
                    Ok((bytes, cipher_sha256))
                }
                .await;
                match outcome {
                    Ok((bytes, _)) => {
                        tx.commit().await?;
                        Ok(Ok(bytes))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn delete_workspace(
        &self,
        request: DeleteWorkspaceRequest,
    ) -> Result<DeleteWorkspaceReport, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let confirm_name = request.confirm_name;
        let retention_days = resolve_retention_days(request.retention_days)?;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let confirm_name = confirm_name.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<DeleteWorkspaceReport, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let Some(workspace) = workspace_opt else {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权删除"));
                    };
                    if workspace.status == "deleted" || workspace.content_restricted {
                        return domain_err(we("workspace.deleted", "工作区已删除"));
                    }
                    if workspace.status != "active" || workspace.vault_mode != "workspace_e2ee" {
                        return domain_err(we(
                            "workspace.forbidden",
                            "仅 active 的 workspace_e2ee 工作区可删除",
                        ));
                    }
                    let actor_role =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if actor_role.as_deref() != Some("workspace_owner") {
                        return domain_err(we(
                            "workspace.forbidden",
                            "仅工作区 Owner 可删除工作区",
                        ));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    if workspace.directory_version > 0 {
                        let Some(directory) = load_head_directory(&tx, &workspace).await? else {
                            return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                        };
                        let Some((member, _)) = directory.device_entry(&actor_device_id) else {
                            return domain_err(we("workspace.forbidden", "当前设备不在目录中"));
                        };
                        if member.account_id != actor_account_id || member.role != "workspace_owner"
                        {
                            return domain_err(we(
                                "workspace.forbidden",
                                "仅 Owner 设备可删除工作区",
                            ));
                        }
                    }
                    if confirm_name.trim() != workspace.name {
                        return domain_err(we("workspace.forbidden", "删除确认名称不匹配"));
                    }
                    let deleted_slug = deleted_slug_for(&workspace_id);
                    let row = tx
                        .query_one(
                            "UPDATE hivepost_platform.workspaces
                             SET status = 'deleted', name = $2, slug = $3,
                                 deleted_at = now(),
                                 purge_after = now() + make_interval(days => $4),
                                 content_restricted = TRUE,
                                 updated_by = $5, updated_at = now()
                             WHERE id = $1
                             RETURNING (EXTRACT(EPOCH FROM deleted_at) * 1000)::bigint,
                                       (EXTRACT(EPOCH FROM purge_after) * 1000)::bigint",
                            &[
                                &workspace_id,
                                &DELETED_WORKSPACE_NAME,
                                &deleted_slug,
                                &(retention_days as i32),
                                &actor_account_id,
                            ],
                        )
                        .await?;
                    let deleted_at_ms: i64 = row.get(0);
                    let purge_after_ms: i64 = row.get(1);
                    tx.execute(
                        "UPDATE hivepost_platform.sessions
                         SET workspace_id = NULL
                         WHERE workspace_id = $1",
                        &[&workspace_id],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.workspace_plugins
                         SET enabled = FALSE, updated_by = $2, updated_at = now()
                         WHERE workspace_id = $1",
                        &[&workspace_id, &actor_account_id],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.deleted",
                        "success",
                        Some(&request_id),
                        Some("workspace"),
                        Some(&workspace_id),
                        json!({
                            "retentionDays": retention_days,
                            "purgeAfterMs": purge_after_ms,
                            "contentRestricted": true,
                        }),
                    )
                    .await?;
                    Ok(DeleteWorkspaceReport {
                        workspace_id,
                        status: "deleted".to_string(),
                        retention_days,
                        deleted_at_ms,
                        purge_after_ms,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 保留期内实例管理员仅可恢复元数据访问（`content_restricted` 保持 true，不恢复内容读取）。
    pub async fn restore_deleted_workspace_access(
        &self,
        actor_account_id: &str,
        workspace_id: &str,
        request_id: &str,
    ) -> Result<WorkspaceRecord, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let actor_account_id = actor_account_id.to_string();
        let workspace_id = workspace_id.to_string();
        let request_id = request_id.to_string();
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let workspace_id = workspace_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspaceRecord, RepoErr> = async {
                    if !is_instance_admin(&tx, &actor_account_id).await? {
                        return domain_err(we("workspace.forbidden", "仅实例管理员可恢复访问"));
                    }
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let Some(workspace) = workspace_opt else {
                        return domain_err(we("workspace.forbidden", "工作区不存在"));
                    };
                    let now = now_ms();
                    if workspace.status != "deleted" {
                        return domain_err(we("workspace.directory", "工作区未处于已删除状态"));
                    }
                    if workspace.purge_after_ms.is_some_and(|purge| purge <= now) {
                        return domain_err(we("workspace.deleted", "保留期已过，工作区不可恢复"));
                    }
                    tx.execute(
                        "UPDATE hivepost_platform.workspaces
                         SET status = 'active', content_restricted = TRUE,
                             updated_by = $2, updated_at = now()
                         WHERE id = $1",
                        &[&workspace_id, &actor_account_id],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.delete.access-restored",
                        "success",
                        Some(&request_id),
                        Some("workspace"),
                        Some(&workspace_id),
                        json!({"metadataOnly": true, "contentReadable": false}),
                    )
                    .await?;
                    let updated = fetch_workspace(&tx, &workspace_id, false)
                        .await?
                        .ok_or_else(|| {
                            RepoErr::Domain(we("workspace.forbidden", "工作区不存在"))
                        })?;
                    Ok(updated.to_record())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 清理到期工作区：删除密文对象文件/索引/目录/信封/恢复包/成员/邀请/插件设置/配额，
    /// 只保留脱敏墓碑 `workspaces` 行与审计（`audit_events` 不被删除）。
    pub async fn purge_expired_deleted_workspaces(
        &self,
        as_of_ms: i64,
    ) -> Result<Vec<PurgeReport>, WorkspaceError> {
        let data_dir = self.data_dir.clone();
        let reports = self
            .with_tx(move |client| {
                let data_dir = data_dir.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Maintenance).await?;
                    let outcome: Result<Vec<PurgeReport>, RepoErr> = async {
                        let rows = tx
                            .query(
                                "SELECT id, (EXTRACT(EPOCH FROM purge_after) * 1000)::bigint
                                 FROM hivepost_platform.workspaces
                                 WHERE purge_after IS NOT NULL
                                   AND purge_after <= to_timestamp($1::double precision / 1000.0)
                                 ORDER BY id ASC FOR UPDATE",
                                &[&(as_of_ms as f64)],
                            )
                            .await?;
                        let mut reports = Vec::new();
                        for row in rows {
                            let workspace_id: String = row.get(0);
                            let purged_at_ms = as_of_ms;
                            let objects: i64 = tx
                                .query_one(
                                    "SELECT count(*)::bigint FROM hivepost_platform.workspace_objects
                                     WHERE workspace_id = $1",
                                    &[&workspace_id],
                                )
                                .await?
                                .get(0);
                            let mut other_rows = 0i64;
                            for table in [
                                "workspace_object_refs",
                                "workspace_objects",
                                "workspace_key_envelopes",
                                "workspace_recovery_packages",
                                "workspace_directories",
                                "workspace_key_epochs",
                                "workspace_invitations",
                                "workspace_memberships",
                                "workspace_plugins",
                                "workspace_recovery_claims",
                                "workspace_quotas",
                            ] {
                                let deleted = tx
                                    .execute(
                                        &format!("DELETE FROM hivepost_platform.{table} WHERE workspace_id = $1"),
                                        &[&workspace_id],
                                    )
                                    .await?;
                                if table != "workspace_objects" {
                                    other_rows += deleted as i64;
                                }
                            }
                            // 清理目标工作区应用数据行与 workspace_apps 行（不触碰其他工作区/应用 schema）。
                            let server_app_rows = tx
                                .query(
                                    "SELECT app_id, manifest_json FROM hivepost_platform.server_apps \
                                     ORDER BY app_id ASC",
                                    &[],
                                )
                                .await?;
                            for app_row in server_app_rows {
                                let app_id: String = app_row.get(0);
                                let manifest_json: String = app_row.get(1);
                                let Ok(manifest) =
                                    super::apps::manifest::parse_app_manifest_shape(
                                        manifest_json.as_bytes(),
                                    )
                                else {
                                    continue;
                                };
                                let Ok(schema) = super::apps::manifest::app_schema_name(&app_id)
                                else {
                                    continue;
                                };
                                // 逆清单声明顺序删除（依赖方先删，如 entries→categories）。
                                for collection in manifest.collections.iter().rev() {
                                    let qualified =
                                        format!("\"{}\".\"{}\"", schema, collection.name);
                                    let exists: bool = tx
                                        .query_one(
                                            "SELECT to_regclass($1) IS NOT NULL",
                                            &[&qualified],
                                        )
                                        .await?
                                        .get(0);
                                    if !exists {
                                        continue;
                                    }
                                    let sql =
                                        format!("DELETE FROM {qualified} WHERE workspace_id = $1");
                                    let deleted =
                                        tx.execute(sql.as_str(), &[&workspace_id]).await?;
                                    other_rows += deleted as i64;
                                }
                            }
                            let deleted_workspace_apps = tx
                                .execute(
                                    "DELETE FROM hivepost_platform.workspace_apps \
                                     WHERE workspace_id = $1",
                                    &[&workspace_id],
                                )
                                .await?;
                            other_rows += deleted_workspace_apps as i64;
                            let deleted_slug = deleted_slug_for(&workspace_id);
                            tx.execute(
                                "UPDATE hivepost_platform.workspaces
                                 SET status = 'deleted', name = $2, slug = $3,
                                     deleted_at = COALESCE(deleted_at, now()),
                                     purge_after = NULL, content_restricted = TRUE,
                                     key_epoch = 0, rotation_state = 'steady',
                                     directory_version = 0, directory_sha256 = NULL,
                                     updated_by = NULL, updated_at = now()
                                 WHERE id = $1",
                                &[&workspace_id, &DELETED_WORKSPACE_NAME, &deleted_slug],
                            )
                            .await?;
                            insert_audit(
                                &tx,
                                "workspace",
                                Some(&workspace_id),
                                "service",
                                None,
                                "workspace.purged",
                                "success",
                                None,
                                Some("workspace"),
                                Some(&workspace_id),
                                json!({
                                    "purgedObjects": objects,
                                    "purgedOtherRows": other_rows,
                                    "tombstoneRetained": true,
                                }),
                            )
                            .await?;
                            let removed = remove_workspace_object_dir(&data_dir, &workspace_id);
                            reports.push(PurgeReport {
                                workspace_id,
                                purged_objects: objects,
                                purged_other_rows: other_rows,
                                object_files_removed: removed,
                                purged_at_ms,
                            });
                        }
                        Ok(reports)
                    }
                    .await;
                    match outcome {
                        Ok(value) => {
                            tx.commit().await?;
                            Ok(Ok(value))
                        }
                        Err(RepoErr::Domain(error)) => {
                            let _ = tx.rollback().await;
                            Ok(Err(error))
                        }
                        Err(RepoErr::Db(error)) => {
                            let _ = tx.rollback().await;
                            Err(error)
                        }
                    }
                })
            })
            .await?;
        Ok(reports)
    }

    pub async fn list_workspaces(
        &self,
        account_id: &str,
    ) -> Result<Vec<WorkspaceListView>, WorkspaceError> {
        let account_id = account_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Account(account_id.clone())).await?;
                let outcome: Result<Vec<WorkspaceListView>, RepoErr> = async {
                    let rows = tx
                        .query(
                            "SELECT w.id, w.slug, w.name, w.status, w.vault_mode, w.key_epoch,
                                    w.rotation_state, w.directory_version, wm.role_id,
                                    w.content_restricted,
                                    (EXTRACT(EPOCH FROM w.created_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM w.updated_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_memberships wm
                             JOIN hivepost_platform.workspaces w ON w.id = wm.workspace_id
                             WHERE wm.account_id = $1 AND wm.status = 'active'
                               AND w.status <> 'deleted'
                               AND w.vault_mode IN ('ordinary', 'workspace_e2ee')
                             ORDER BY w.created_at ASC, w.id ASC",
                            &[&account_id],
                        )
                        .await?;
                    Ok(rows
                        .into_iter()
                        .map(|row| WorkspaceListView {
                            workspace_id: row.get(0),
                            slug: row.get(1),
                            name: row.get(2),
                            status: row.get(3),
                            vault_mode: row.get(4),
                            key_epoch: row.get::<_, i64>(5).max(0) as u64,
                            rotation_state: row.get(6),
                            directory_version: row.get::<_, i64>(7).max(0) as u64,
                            role: row.get(8),
                            content_restricted: row.get(9),
                            created_at_ms: row.get(10),
                            updated_at_ms: row.get(11),
                        })
                        .collect())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn get_workspace_detail(
        &self,
        account_id: &str,
        workspace_id: &str,
    ) -> Result<WorkspaceDetailView, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspaceDetailView, RepoErr> = async {
                    let Some(workspace) = fetch_workspace(&tx, &workspace_id, false).await? else {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    };
                    let role = fetch_membership_role(&tx, &workspace_id, &account_id).await?;
                    let admin = is_instance_admin(&tx, &account_id).await?;
                    if workspace.status == "deleted" || workspace.content_restricted {
                        if !admin {
                            return domain_err(we(
                                "workspace.deleted",
                                "工作区已删除或内容访问已受限",
                            ));
                        }
                        // 保留期/仅元数据恢复：实例管理员只拿脱敏元数据，不返回成员/目录/epoch。
                        return Ok(WorkspaceDetailView {
                            workspace: workspace.to_record(),
                            role: None,
                            metadata_only: true,
                            members: Vec::new(),
                            key_epochs: Vec::new(),
                            directory_head: None,
                        });
                    }
                    if !matches!(workspace.vault_mode.as_str(), "workspace_e2ee" | "ordinary") {
                        return domain_err(we(
                            "workspace.directory",
                            "该工作区不是可访问的工作区类型",
                        ));
                    }
                    if !matches!(workspace.status.as_str(), "active" | "archived") {
                        return domain_err(we("workspace.forbidden", "工作区状态不可用"));
                    }
                    let Some(role) = role else {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    };
                    let member_rows = tx
                        .query(
                            "SELECT account_id, role_id, status
                             FROM hivepost_platform.workspace_memberships
                             WHERE workspace_id = $1 ORDER BY account_id ASC",
                            &[&workspace_id],
                        )
                        .await?;
                    let members: Vec<MemberView> = member_rows
                        .into_iter()
                        .map(|row| MemberView {
                            account_id: row.get(0),
                            role: row.get(1),
                            status: row.get(2),
                        })
                        .collect();
                    if workspace.vault_mode == "ordinary" {
                        return Ok(WorkspaceDetailView {
                            workspace: workspace.to_record(),
                            role: Some(role),
                            metadata_only: false,
                            members,
                            key_epochs: Vec::new(),
                            directory_head: None,
                        });
                    }
                    let epoch_rows = tx
                        .query(
                            "SELECT epoch, state, directory_version,
                                    (EXTRACT(EPOCH FROM started_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM activated_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM retired_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_key_epochs
                             WHERE workspace_id = $1 ORDER BY epoch ASC",
                            &[&workspace_id],
                        )
                        .await?;
                    let key_epochs = epoch_rows
                        .into_iter()
                        .map(|row| KeyEpochView {
                            epoch: row.get::<_, i64>(0).max(0) as u64,
                            state: row.get(1),
                            directory_version: row.get::<_, i64>(2).max(0) as u64,
                            started_at_ms: row.get(3),
                            activated_at_ms: row.get(4),
                            retired_at_ms: row.get(5),
                        })
                        .collect();
                    let directory_head = if workspace.directory_version > 0 {
                        let row = tx
                            .query_opt(
                                "SELECT directory_sha256, key_epoch, rotation_state, signer_device_id,
                                        (EXTRACT(EPOCH FROM created_at) * 1000)::bigint
                                 FROM hivepost_platform.workspace_directories
                                 WHERE workspace_id = $1 AND version = $2",
                                &[&workspace_id, &workspace.directory_version],
                            )
                            .await?;
                        match row {
                            Some(row) => Some(DirectoryHeadView {
                                version: workspace.directory_version.max(0) as u64,
                                directory_sha256: row.get(0),
                                key_epoch: row.get::<_, i64>(1).max(0) as u64,
                                rotation_state: row.get(2),
                                signer_device_id: row.get(3),
                                created_at_ms: row.get(4),
                            }),
                            None => {
                                return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                            }
                        }
                    } else {
                        None
                    };
                    Ok(WorkspaceDetailView {
                        workspace: workspace.to_record(),
                        role: Some(role),
                        metadata_only: false,
                        members,
                        key_epochs,
                        directory_head,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn get_directory(
        &self,
        account_id: &str,
        workspace_id: &str,
        version: Option<u64>,
    ) -> Result<DirectoryView, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<DirectoryView, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), true)
                        .map_err(RepoErr::Domain)?;
                    let role = fetch_membership_role(&tx, &workspace_id, &account_id).await?;
                    if role.is_none() {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    }
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    let target_version =
                        version.unwrap_or(workspace.directory_version.max(0) as u64);
                    if target_version == 0 {
                        return domain_err(we("workspace.directory", "目录版本必须 >= 1"));
                    }
                    let row = tx
                        .query_opt(
                            "SELECT document_json, directory_sha256
                             FROM hivepost_platform.workspace_directories
                             WHERE workspace_id = $1 AND version = $2",
                            &[&workspace_id, &(target_version as i64)],
                        )
                        .await?;
                    let Some(row) = row else {
                        return domain_err(we("workspace.directory", "目录版本不存在"));
                    };
                    let document_json: String = row.get(0);
                    let stored_sha: String = row.get(1);
                    let parsed =
                        parse_workspace_directory(document_json.as_bytes()).map_err(|error| {
                            RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                        })?;
                    parsed.verify_signature().map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.directory"))
                    })?;
                    let computed_sha = sha256_hex(document_json.as_bytes());
                    if computed_sha != stored_sha {
                        return domain_err(we("workspace.directory", "目录摘要与存储不一致"));
                    }
                    let directory: Value = serde_json::from_str(&document_json).map_err(|_| {
                        RepoErr::Domain(we("workspace.directory", "目录 JSON 非法"))
                    })?;
                    Ok(DirectoryView {
                        workspace_id,
                        version: target_version,
                        directory_sha256: computed_sha,
                        directory,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn list_invitations_for_account(
        &self,
        account_id: &str,
    ) -> Result<Vec<InvitationView>, WorkspaceError> {
        let account_id = account_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Account(account_id.clone())).await?;
                let outcome: Result<Vec<InvitationView>, RepoErr> = async {
                    // account scope 对被邀请人自己的邀请只读；过期置位按所属工作区切到 workspace scope 执行。
                    let expiring = tx
                        .query(
                            "SELECT DISTINCT workspace_id FROM hivepost_platform.workspace_invitations
                             WHERE invitee_account_id = $1 AND status = 'pending'
                               AND expires_at <= now()",
                            &[&account_id],
                        )
                        .await?;
                    for row in expiring {
                        let expiring_workspace_id: String = row.get(0);
                        DbScope::Workspace(expiring_workspace_id.clone())
                            .apply(&tx)
                            .await?;
                        tx.execute(
                            "UPDATE hivepost_platform.workspace_invitations
                             SET status = 'expired'
                             WHERE workspace_id = $2 AND invitee_account_id = $1
                               AND status = 'pending' AND expires_at <= now()",
                            &[&account_id, &expiring_workspace_id],
                        )
                        .await?;
                    }
                    DbScope::Account(account_id.clone()).apply(&tx).await?;
                    let rows = tx
                        .query(
                            &format!(
                                "SELECT {INVITATION_COLUMNS} FROM hivepost_platform.workspace_invitations
                                 WHERE invitee_account_id = $1 AND status = 'pending'
                                 ORDER BY created_at ASC, id ASC"
                            ),
                            &[&account_id],
                        )
                        .await?;
                    Ok(rows.iter().map(invitation_from_row).collect())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn list_invitations_for_workspace(
        &self,
        account_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<InvitationView>, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<Vec<InvitationView>, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    let workspace =
                        require_active_workspace(workspace_opt.as_ref(), true)
                            .map_err(RepoErr::Domain)?;
                    let role = fetch_membership_role(&tx, &workspace_id, &account_id).await?;
                    if !matches!(
                        role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we("workspace.forbidden", "仅 Owner/Admin 可查看邀请"));
                    }
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    tx.execute(
                        "UPDATE hivepost_platform.workspace_invitations
                         SET status = 'expired'
                         WHERE workspace_id = $1 AND status = 'pending'
                           AND expires_at <= now()",
                        &[&workspace_id],
                    )
                    .await?;
                    let rows = tx
                        .query(
                            &format!(
                                "SELECT {INVITATION_COLUMNS} FROM hivepost_platform.workspace_invitations
                                 WHERE workspace_id = $1
                                 ORDER BY created_at ASC, id ASC"
                            ),
                            &[&workspace_id],
                        )
                        .await?;
                    Ok(rows.iter().map(invitation_from_row).collect())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn revoke_invitation(
        &self,
        request: RevokeInvitationRequest,
    ) -> Result<InvitationView, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let invitation_id = request.invitation_id;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let invitation_id = invitation_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<InvitationView, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    let actor_role =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if !matches!(
                        actor_role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we("workspace.forbidden", "仅 Owner/Admin 可撤销邀请"));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                    };
                    require_directory_signer_actor(
                        &tx,
                        &directory,
                        &actor_account_id,
                        &actor_device_id,
                        true,
                    )
                    .await?;
                    let row = tx
                        .query_opt(
                            &format!(
                                "SELECT {INVITATION_COLUMNS}
                                 FROM hivepost_platform.workspace_invitations
                                 WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
                            ),
                            &[&invitation_id, &workspace_id],
                        )
                        .await?;
                    let Some(row) = row else {
                        return domain_err(we("workspace.forbidden", "邀请不存在或无权操作"));
                    };
                    let mut view = invitation_from_row(&row);
                    if view.status == "accepted" {
                        return domain_err(we("workspace.invite-pending", "已接受的邀请不可撤销"));
                    }
                    if view.status == "pending" {
                        let next_status = if view.expires_at_ms <= now_ms() {
                            "expired"
                        } else {
                            "revoked"
                        };
                        let updated = tx
                            .query_one(
                                "UPDATE hivepost_platform.workspace_invitations
                                 SET status = $3
                                 WHERE id = $1 AND workspace_id = $2 AND status = 'pending'
                                 RETURNING (EXTRACT(EPOCH FROM accepted_at) * 1000)::bigint",
                                &[&invitation_id, &workspace_id, &next_status],
                            )
                            .await?;
                        view.status = next_status.to_string();
                        view.accepted_at_ms = updated.get(0);
                        insert_audit(
                            &tx,
                            "workspace",
                            Some(&workspace_id),
                            "account",
                            Some(&actor_account_id),
                            "workspace.invitation.revoked",
                            "success",
                            Some(&request_id),
                            Some("workspace_invitation"),
                            Some(&invitation_id),
                            json!({
                                "invitationId": invitation_id,
                                "inviteeAccountId": view.invitee_account_id,
                                "role": view.role,
                                "historyScope": view.history_scope,
                                "status": view.status,
                                "deviceId": actor_device_id,
                            }),
                        )
                        .await?;
                    }
                    Ok(view)
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn list_envelopes_for_device(
        &self,
        account_id: &str,
        device_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<EnvelopeView>, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let device_id = device_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let device_id = device_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<Vec<EnvelopeView>, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), true)
                        .map_err(RepoErr::Domain)?;
                    let role = fetch_membership_role(&tx, &workspace_id, &account_id).await?;
                    if role.is_none() {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    }
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                    };
                    require_active_directory_device(&tx, &directory, &account_id, &device_id)
                        .await?;
                    let rows = tx
                        .query(
                            "SELECT envelope_id, workspace_id, key_epoch, recipient_account_id,
                                    recipient_device_id, sender_device_id, envelope_sha256,
                                    envelope_json,
                                    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_key_envelopes
                             WHERE workspace_id = $1 AND recipient_device_id = $2
                               AND recipient_account_id = $3
                             ORDER BY key_epoch ASC, envelope_id ASC",
                            &[&workspace_id, &device_id, &account_id],
                        )
                        .await?;
                    let mut views = Vec::with_capacity(rows.len());
                    for row in rows {
                        let envelope_json: String = row.get(7);
                        let envelope_sha256: String = row.get(6);
                        if sha256_hex(envelope_json.as_bytes()) != envelope_sha256 {
                            return domain_err(we("workspace.key-envelope", "信封存储摘要不一致"));
                        }
                        let envelope: Value =
                            serde_json::from_str(&envelope_json).map_err(|_| {
                                RepoErr::Domain(we("workspace.key-envelope", "信封 JSON 非法"))
                            })?;
                        views.push(EnvelopeView {
                            envelope_id: row.get(0),
                            workspace_id: row.get(1),
                            key_epoch: row.get::<_, i64>(2).max(0) as u64,
                            recipient_account_id: row.get(3),
                            recipient_device_id: row.get(4),
                            sender_device_id: row.get(5),
                            envelope_sha256,
                            created_at_ms: row.get(8),
                            envelope,
                        });
                    }
                    Ok(views)
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn get_latest_recovery_package(
        &self,
        account_id: &str,
        device_id: &str,
        workspace_id: &str,
    ) -> Result<RecoveryPackageFetchView, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let device_id = device_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let device_id = device_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<RecoveryPackageFetchView, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), true)
                        .map_err(RepoErr::Domain)?;
                    let role = fetch_membership_role(&tx, &workspace_id, &account_id).await?;
                    if !matches!(
                        role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we(
                            "workspace.forbidden",
                            "仅 Owner/Admin 可读取恢复包",
                        ));
                    }
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.recovery", "工作区目录 head 缺失"));
                    };
                    require_active_directory_device(&tx, &directory, &account_id, &device_id)
                        .await?;
                    let Some((member, _)) = directory.device_entry(&device_id) else {
                        return domain_err(we("workspace.device-revoked", "设备不在当前目录中"));
                    };
                    if !matches!(member.role.as_str(), "workspace_owner" | "workspace_admin") {
                        return domain_err(we(
                            "workspace.forbidden",
                            "仅 Owner/Admin 设备可读取恢复包",
                        ));
                    }
                    let row = tx
                        .query_opt(
                            "SELECT recovery_version, package_sha256, package_json,
                                    updated_by_device_id,
                                    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_recovery_packages
                             WHERE workspace_id = $1
                             ORDER BY recovery_version DESC LIMIT 1",
                            &[&workspace_id],
                        )
                        .await?;
                    let Some(row) = row else {
                        return domain_err(we("workspace.recovery", "恢复包不存在"));
                    };
                    let recovery_version: i64 = row.get(0);
                    let package_sha256: String = row.get(1);
                    let package_json: String = row.get(2);
                    if sha256_hex(package_json.as_bytes()) != package_sha256 {
                        return domain_err(we("workspace.recovery", "恢复包存储摘要不一致"));
                    }
                    parse_workspace_recovery_package(package_json.as_bytes()).map_err(|error| {
                        RepoErr::Domain(map_kernel_error(error, "workspace.recovery"))
                    })?;
                    let package: Value = serde_json::from_str(&package_json).map_err(|_| {
                        RepoErr::Domain(we("workspace.recovery", "恢复包 JSON 非法"))
                    })?;
                    Ok(RecoveryPackageFetchView {
                        workspace_id,
                        recovery_version: recovery_version.max(0) as u64,
                        package_sha256,
                        updated_by_device_id: row.get(3),
                        created_at_ms: row.get(4),
                        package,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn list_objects(
        &self,
        account_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<ObjectRecord>, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<Vec<ObjectRecord>, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), true)
                        .map_err(RepoErr::Domain)?;
                    let role = fetch_membership_role(&tx, &workspace_id, &account_id).await?;
                    if role.is_none() {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    }
                    let _ = workspace;
                    let rows = tx
                        .query(
                            "SELECT object_key, object_type, key_epoch, cipher_sha256, byte_size,
                                    storage_relpath, metadata,
                                    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM deleted_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_objects
                             WHERE workspace_id = $1 AND deleted_at IS NULL
                             ORDER BY object_key ASC LIMIT 1000",
                            &[&workspace_id],
                        )
                        .await?;
                    Ok(rows
                        .into_iter()
                        .map(|row| ObjectRecord {
                            workspace_id: workspace_id.clone(),
                            object_key: row.get(0),
                            object_type: row.get(1),
                            key_epoch: row.get::<_, i64>(2).max(0) as u64,
                            cipher_sha256: row.get(3),
                            byte_size: row.get(4),
                            storage_relpath: row.get(5),
                            metadata: row.get(6),
                            created_at_ms: row.get(7),
                            deleted_at_ms: row.get(8),
                        })
                        .collect())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    pub async fn list_account_devices(
        &self,
        account_id: &str,
    ) -> Result<Vec<DeviceView>, WorkspaceError> {
        let account_id = account_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let outcome: Result<Vec<DeviceView>, RepoErr> = async {
                    let rows = tx
                        .query(
                            &format!(
                                "SELECT {DEVICE_COLUMNS} FROM hivepost_platform.account_devices
                                 WHERE account_id = $1 ORDER BY created_at ASC, device_id ASC"
                            ),
                            &[&account_id],
                        )
                        .await?;
                    Ok(rows
                        .iter()
                        .map(|row| device_from_row(row).to_view())
                        .collect())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 路由层设备证明用：仅按 `device_id` 取登记设备并校验归属当前账号与 active。
    pub async fn get_device_for_proof(
        &self,
        account_id: &str,
        device_id: &str,
    ) -> Result<DeviceView, WorkspaceError> {
        let account_id = account_id.to_string();
        let device_id = device_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let device_id = device_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let outcome: Result<DeviceView, RepoErr> = async {
                    let Some(device) = fetch_device(&tx, &device_id).await? else {
                        return domain_err(we("workspace.device-revoked", "设备未登记或已撤销"));
                    };
                    if device.account_id != account_id {
                        return domain_err(we("workspace.forbidden", "设备不属于当前账号"));
                    }
                    if device.status != "active" {
                        return domain_err(we("workspace.device-revoked", "设备已撤销"));
                    }
                    Ok(device.to_view())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 列出工作区插件作用域记录（S1 2C，任一 active 成员可读；仅返回本工作区行，不含其他工作区）。
    pub async fn list_workspace_plugins(
        &self,
        actor_account_id: &str,
        workspace_id: &str,
    ) -> Result<WorkspacePluginListView, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let actor_account_id = actor_account_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspacePluginListView, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    require_active_workspace(workspace_opt.as_ref(), true)
                        .map_err(RepoErr::Domain)?;
                    let Some(role) =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?
                    else {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    };
                    if workspace_role_rank(&role).is_none() {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    }
                    let rows = tx
                        .query(
                            "SELECT plugin_id, enabled, granted_permissions, updated_by,
                                    (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint
                             FROM hivepost_platform.workspace_plugins
                             WHERE workspace_id = $1
                             ORDER BY plugin_id ASC",
                            &[&workspace_id],
                        )
                        .await?;
                    let plugins = rows
                        .iter()
                        .map(|row| {
                            let granted: Value = row.get(2);
                            WorkspacePluginRecord {
                                workspace_id: workspace_id.clone(),
                                plugin_id: row.get(0),
                                enabled: row.get(1),
                                granted_permissions: parse_workspace_permissions(&granted),
                                updated_by: row.get(3),
                                updated_at_ms: row.get(4),
                            }
                        })
                        .collect();
                    Ok(WorkspacePluginListView {
                        workspace_id,
                        role,
                        plugins,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 设置工作区插件启用/授权（S1 2C）：仅 Owner/Admin 的 active 目录设备；工作区 A 与 B 隔离。
    /// `grantedPermissions` 仅存权限 id 列表；禁用时必须为空（清空授权）。
    pub async fn set_workspace_plugin(
        &self,
        request: SetWorkspacePluginRequest,
    ) -> Result<WorkspacePluginRecord, WorkspaceError> {
        let workspace_id = request.workspace_id;
        validate_workspace_id_value(&workspace_id)?;
        let plugin_id = request.plugin_id;
        validate_workspace_plugin_id(&plugin_id)?;
        let granted_permissions =
            normalize_workspace_plugin_permissions(&request.granted_permissions)?;
        let enabled = request.enabled;
        if !enabled && !granted_permissions.is_empty() {
            return Err(we("workspace.plugin", "禁用插件时必须清空已授权限"));
        }
        let actor_account_id = request.actor_account_id;
        let actor_device_id = request.actor_device_id;
        let request_id = request.request_id;
        self.with_tx(move |client| {
            let workspace_id = workspace_id.clone();
            let plugin_id = plugin_id.clone();
            let granted_permissions = granted_permissions.clone();
            let actor_account_id = actor_account_id.clone();
            let actor_device_id = actor_device_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspacePluginRecord, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let workspace = require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    if workspace.directory_version <= 0 {
                        return domain_err(we("workspace.directory", "工作区尚未初始化"));
                    }
                    let actor_role =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if !matches!(
                        actor_role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we(
                            "workspace.forbidden",
                            "仅工作区 Owner/Admin 可管理插件",
                        ));
                    }
                    require_actor_device(
                        &tx,
                        &actor_account_id,
                        &actor_device_id,
                        "workspace.forbidden",
                    )
                    .await?;
                    let Some(directory) = load_head_directory(&tx, workspace).await? else {
                        return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                    };
                    require_directory_signer_actor(
                        &tx,
                        &directory,
                        &actor_account_id,
                        &actor_device_id,
                        true,
                    )
                    .await?;
                    let existing = tx
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.workspace_plugins
                             WHERE workspace_id = $1 AND plugin_id = $2",
                            &[&workspace_id, &plugin_id],
                        )
                        .await?;
                    if existing.is_none() {
                        let max_plugins: i64 = tx
                            .query_opt(
                                "SELECT max_plugins::bigint FROM hivepost_platform.workspace_quotas
                                 WHERE workspace_id = $1",
                                &[&workspace_id],
                            )
                            .await?
                            .map(|row| row.get(0))
                            .unwrap_or(DEFAULT_QUOTA_MAX_PLUGINS as i64);
                        let count: i64 = tx
                            .query_one(
                                "SELECT count(*)::bigint FROM hivepost_platform.workspace_plugins
                                 WHERE workspace_id = $1",
                                &[&workspace_id],
                            )
                            .await?
                            .get(0);
                        if count >= max_plugins {
                            return domain_err(we("workspace.quota", "工作区插件数量超过配额上限"));
                        }
                    }
                    let granted_value = Value::Array(
                        granted_permissions
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    );
                    let row = tx
                        .query_one(
                            "INSERT INTO hivepost_platform.workspace_plugins
                             (workspace_id, plugin_id, enabled, granted_permissions, updated_by, updated_at)
                             VALUES ($1, $2, $3, $4, $5, now())
                             ON CONFLICT (workspace_id, plugin_id) DO UPDATE
                             SET enabled = EXCLUDED.enabled,
                                 granted_permissions = EXCLUDED.granted_permissions,
                                 updated_by = EXCLUDED.updated_by,
                                 updated_at = now()
                             RETURNING (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint",
                            &[
                                &workspace_id,
                                &plugin_id,
                                &enabled,
                                &granted_value,
                                &actor_account_id,
                            ],
                        )
                        .await?;
                    let updated_at_ms: i64 = row.get(0);
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.plugin.updated",
                        "success",
                        Some(&request_id),
                        Some("plugin"),
                        Some(&plugin_id),
                        json!({
                            "pluginId": plugin_id,
                            "enabled": enabled,
                            "grantedPermissions": granted_permissions,
                            "role": actor_role,
                        }),
                    )
                    .await?;
                    Ok(WorkspacePluginRecord {
                        workspace_id: workspace_id.clone(),
                        plugin_id: plugin_id.clone(),
                        enabled,
                        granted_permissions: granted_permissions.clone(),
                        updated_by: Some(actor_account_id.clone()),
                        updated_at_ms,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 工作区插件执行前门控（S1 2C）：active 成员 + 最低角色 + 工作区已启用 + 工作区已授予所需权限。
    pub async fn authorize_workspace_plugin_execution(
        &self,
        actor_account_id: &str,
        workspace_id: &str,
        plugin_id: &str,
        min_role: WorkspacePluginMinRole,
        required_permissions: &[String],
        allow_archived: bool,
    ) -> Result<WorkspacePluginAuthorization, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        validate_workspace_plugin_id(plugin_id)?;
        let actor_account_id = actor_account_id.to_string();
        let workspace_id = workspace_id.to_string();
        let plugin_id = plugin_id.to_string();
        let required_permissions = required_permissions.to_vec();
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let workspace_id = workspace_id.clone();
            let plugin_id = plugin_id.clone();
            let required_permissions = required_permissions.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspacePluginAuthorization, RepoErr> = async {
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, false).await?;
                    require_active_workspace(workspace_opt.as_ref(), allow_archived)
                        .map_err(RepoErr::Domain)?;
                    let Some(role) =
                        fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?
                    else {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    };
                    let Some(rank) = workspace_role_rank(&role) else {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    };
                    let minimum = match min_role {
                        WorkspacePluginMinRole::Viewer => 0,
                        WorkspacePluginMinRole::Editor => 1,
                    };
                    if rank < minimum {
                        return domain_err(we(
                            "workspace.forbidden",
                            "当前工作区角色无权执行该插件操作",
                        ));
                    }
                    let row = tx
                        .query_opt(
                            "SELECT enabled, granted_permissions
                             FROM hivepost_platform.workspace_plugins
                             WHERE workspace_id = $1 AND plugin_id = $2",
                            &[&workspace_id, &plugin_id],
                        )
                        .await?;
                    let Some(row) = row else {
                        return domain_err(we(
                            "workspace.plugin-disabled",
                            "该插件未在当前工作区启用",
                        ));
                    };
                    let enabled: bool = row.get(0);
                    let granted_value: Value = row.get(1);
                    let granted_permissions = parse_workspace_permissions(&granted_value);
                    if !enabled {
                        return domain_err(we(
                            "workspace.plugin-disabled",
                            "该插件未在当前工作区启用",
                        ));
                    }
                    for permission in &required_permissions {
                        if !granted_permissions.iter().any(|item| item == permission) {
                            return domain_err(we(
                                "workspace.plugin-permission",
                                "当前工作区未授予插件所需权限",
                            ));
                        }
                    }
                    Ok(WorkspacePluginAuthorization {
                        workspace_id: workspace_id.clone(),
                        plugin_id: plugin_id.clone(),
                        role,
                        enabled,
                        granted_permissions,
                    })
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 实例级卸载插件时撤销该插件在所有工作区的启用/授权（重装后必须由各工作区重新启用授权；
    /// 内核 `keeps` 数据保留逻辑不变）。返回清理的工作区行数。
    pub async fn clear_workspace_plugins_for_plugin(
        &self,
        plugin_id: &str,
        actor_account_id: &str,
        request_id: &str,
    ) -> Result<u64, WorkspaceError> {
        validate_workspace_plugin_id(plugin_id)?;
        let plugin_id = plugin_id.to_string();
        let actor_account_id = actor_account_id.to_string();
        let request_id = request_id.to_string();
        self.with_tx(move |client| {
            let plugin_id = plugin_id.clone();
            let actor_account_id = actor_account_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Maintenance).await?;
                let outcome: Result<u64, RepoErr> = async {
                    let deleted = tx
                        .execute(
                            "DELETE FROM hivepost_platform.workspace_plugins WHERE plugin_id = $1",
                            &[&plugin_id],
                        )
                        .await? as u64;
                    if deleted > 0 {
                        insert_audit(
                            &tx,
                            "instance",
                            None,
                            "account",
                            Some(&actor_account_id),
                            "workspace.plugin.authorization-revoked",
                            "success",
                            Some(&request_id),
                            Some("plugin"),
                            Some(&plugin_id),
                            json!({
                                "pluginId": plugin_id,
                                "workspacesCleared": deleted,
                            }),
                        )
                        .await?;
                    }
                    Ok(deleted)
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// HTTP 路由前置校验：设备属于当前账号且 active；工作区存在且未删除/未受限；
    /// 已初始化的工作区要求设备在当前目录 head active 设备中且公钥/凭证摘要一致。
    /// `require_member = false` 供被邀请账号接受邀请（尚未成为成员）使用。
    pub async fn check_signed_route_access(
        &self,
        account_id: &str,
        device_id: &str,
        workspace_id: &str,
        require_member: bool,
    ) -> Result<(), WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let account_id = account_id.to_string();
        let device_id = device_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let account_id = account_id.clone();
            let device_id = device_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<(), RepoErr> = async {
                    let Some(workspace) = fetch_workspace(&tx, &workspace_id, false).await? else {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    };
                    if workspace.status == "deleted" || workspace.content_restricted {
                        return domain_err(we("workspace.deleted", "工作区已删除或内容访问已受限"));
                    }
                    let Some(device) = fetch_device(&tx, &device_id).await? else {
                        return domain_err(we("workspace.device-revoked", "设备未登记或已撤销"));
                    };
                    if device.account_id != account_id {
                        return domain_err(we("workspace.forbidden", "设备不属于当前账号"));
                    }
                    if device.status != "active" {
                        return domain_err(we("workspace.device-revoked", "设备已撤销"));
                    }
                    if workspace.vault_mode != "workspace_e2ee" {
                        return domain_err(we(
                            "workspace.directory",
                            "该工作区不是 workspace_e2ee 模式",
                        ));
                    }
                    if require_member
                        && fetch_membership_role(&tx, &workspace_id, &account_id)
                            .await?
                            .is_none()
                    {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    }
                    if workspace.directory_version > 0 {
                        let Some(directory) = load_head_directory(&tx, &workspace).await? else {
                            return domain_err(we("workspace.directory", "工作区目录 head 缺失"));
                        };
                        let matched =
                            directory
                                .device_entry(&device_id)
                                .is_some_and(|(member, entry)| {
                                    member.account_id == account_id
                                        && entry.sig_public_key == device.sig_public_key
                                        && entry.kex_public_key == device.kex_public_key
                                        && entry.credential_sha256 == device.credential_sha256
                                });
                        if !matched {
                            return domain_err(we(
                                "workspace.device-revoked",
                                "设备不在当前目录 active 设备中",
                            ));
                        }
                    }
                    Ok(())
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 路由层拒绝/验签失败的审计（best-effort；仅 id/错误码，不含签名原文/请求体/密钥）。
    pub async fn audit_access_denied(
        &self,
        workspace_id: Option<&str>,
        actor_account_id: &str,
        action: &str,
        code: &str,
        device_id: Option<&str>,
        request_id: &str,
    ) {
        let workspace_id = workspace_id.map(str::to_string);
        let actor_account_id = actor_account_id.to_string();
        let action = action.to_string();
        let code = code.to_string();
        let device_id = device_id.map(str::to_string);
        let request_id = request_id.to_string();
        let _ = self
            .db
            .run(move |client| {
                let workspace_id = workspace_id.clone();
                let actor_account_id = actor_account_id.clone();
                let action = action.clone();
                let code = code.clone();
                let device_id = device_id.clone();
                let request_id = request_id.clone();
                Box::pin(async move {
                    let scope = match workspace_id.as_deref() {
                        Some(id) if validate_workspace_id_value(id).is_ok() => {
                            DbScope::Workspace(id.to_string())
                        }
                        _ => DbScope::Instance,
                    };
                    let tx = begin_scoped_tx(client, &scope).await?;
                    let existing_workspace = match workspace_id.as_deref() {
                        Some(id) if validate_workspace_id_value(id).is_ok() => tx
                            .query_opt(
                                "SELECT 1 FROM hivepost_platform.workspaces WHERE id = $1",
                                &[&id],
                            )
                            .await?
                            .is_some(),
                        _ => false,
                    };
                    let detail = json!({
                        "code": code,
                        "deviceId": device_id,
                        "workspaceId": workspace_id,
                    });
                    if existing_workspace {
                        insert_audit(
                            &tx,
                            "workspace",
                            workspace_id.as_deref(),
                            "account",
                            Some(&actor_account_id),
                            &action,
                            "denied",
                            Some(&request_id),
                            Some("device"),
                            device_id.as_deref(),
                            detail,
                        )
                        .await?;
                    } else {
                        insert_audit(
                            &tx,
                            "instance",
                            None,
                            "account",
                            Some(&actor_account_id),
                            &action,
                            "denied",
                            Some(&request_id),
                            Some("device"),
                            device_id.as_deref(),
                            detail,
                        )
                        .await?;
                    }
                    tx.commit().await?;
                    Ok(())
                })
            })
            .await;
    }

    /// 读取工作区配额与用量（Owner/Admin 会话；ADR 0110 §5.6）。
    pub async fn get_workspace_quota(
        &self,
        actor_account_id: &str,
        workspace_id: &str,
    ) -> Result<WorkspaceQuotaView, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let actor_account_id = actor_account_id.to_string();
        let workspace_id = workspace_id.to_string();
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let workspace_id = workspace_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspaceQuotaView, RepoErr> = async {
                    let role = fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if !matches!(
                        role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we(
                            "workspace.forbidden",
                            "仅工作区 Owner/Admin 可查看配额",
                        ));
                    }
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let Some(workspace) = workspace_opt else {
                        return domain_err(we("workspace.forbidden", "工作区不存在或无权访问"));
                    };
                    if workspace.status == "deleted" || workspace.content_restricted {
                        return domain_err(we("workspace.deleted", "工作区已删除或内容访问已受限"));
                    }
                    if !matches!(workspace.vault_mode.as_str(), "workspace_e2ee" | "ordinary") {
                        return domain_err(we(
                            "workspace.directory",
                            "该工作区不是可访问的工作区类型",
                        ));
                    }
                    Ok(load_workspace_quota_view(&tx, &workspace_id).await?)
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 实例管理员调整工作区配额上限（可调低到当前用量以下，只阻止后续新增；不删除已有数据）。
    pub async fn set_workspace_quota(
        &self,
        actor_account_id: &str,
        workspace_id: &str,
        limits: WorkspaceQuotaLimits,
        request_id: &str,
    ) -> Result<WorkspaceQuotaView, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let actor_account_id = actor_account_id.to_string();
        let workspace_id = workspace_id.to_string();
        let request_id = request_id.to_string();
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let workspace_id = workspace_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<WorkspaceQuotaView, RepoErr> = async {
                    if !is_instance_admin(&tx, &actor_account_id).await? {
                        return domain_err(we("workspace.forbidden", "仅实例管理员可调整工作区配额"));
                    }
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    let Some(workspace) = workspace_opt else {
                        return domain_err(we("workspace.forbidden", "工作区不存在"));
                    };
                    if workspace.status == "deleted" || workspace.content_restricted {
                        return domain_err(we("workspace.deleted", "工作区已删除或内容访问已受限"));
                    }
                    let old = load_workspace_quota_limits(&tx, &workspace_id).await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.workspace_quotas
                         (workspace_id, max_bytes, max_objects, max_members, max_plugins, updated_at)
                         VALUES ($1, $2, $3, $4, $5, now())
                         ON CONFLICT (workspace_id) DO UPDATE SET
                           max_bytes = EXCLUDED.max_bytes,
                           max_objects = EXCLUDED.max_objects,
                           max_members = EXCLUDED.max_members,
                           max_plugins = EXCLUDED.max_plugins,
                           updated_at = now()",
                        &[
                            &workspace_id,
                            &limits.max_bytes,
                            &limits.max_objects,
                            &(limits.max_members as i32),
                            &(limits.max_plugins as i32),
                        ],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        "workspace.quota.updated",
                        "success",
                        Some(&request_id),
                        Some("workspace"),
                        Some(&workspace_id),
                        json!({
                            "old": {
                                "maxBytes": old.max_bytes,
                                "maxObjects": old.max_objects,
                                "maxMembers": old.max_members,
                                "maxPlugins": old.max_plugins,
                            },
                            "new": {
                                "maxBytes": limits.max_bytes,
                                "maxObjects": limits.max_objects,
                                "maxMembers": limits.max_members,
                                "maxPlugins": limits.max_plugins,
                            },
                        }),
                    )
                    .await?;
                    Ok(load_workspace_quota_view(&tx, &workspace_id).await?)
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }

    /// 记录工作区导出/导入的活动标记（`GET .../objects?purpose=export|import` 触发；
    /// 仅 Owner/Admin 会话；detail 仅对象计数/总字节/密文清单摘要，无正文/对象键）。
    ///
    /// 语义为 best-effort 活动标记而非权威完成凭证：`workspace.exported` 仅表示 Owner/Admin
    /// 在该时刻获取了导出所需对象清单、服务端记录该时刻清单摘要，不代表导出包已生成/落盘/
    /// 离开实例；`workspace.imported` 同理表示导入收尾时对目标工作区清单的确认。可因重试/
    /// 重放重复产生；非取证级，不作为安全事件取证或防抵赖依据。
    pub async fn record_workspace_export_import_audit(
        &self,
        actor_account_id: &str,
        workspace_id: &str,
        purpose: &str,
        request_id: &str,
    ) -> Result<Value, WorkspaceError> {
        validate_workspace_id_value(workspace_id)?;
        let action = match purpose {
            "export" => "workspace.exported",
            "import" => "workspace.imported",
            _ => return Err(we("workspace.shape", "purpose 仅支持 export 或 import")),
        };
        let actor_account_id = actor_account_id.to_string();
        let workspace_id = workspace_id.to_string();
        let request_id = request_id.to_string();
        let purpose = purpose.to_string();
        self.with_tx(move |client| {
            let actor_account_id = actor_account_id.clone();
            let workspace_id = workspace_id.clone();
            let request_id = request_id.clone();
            let purpose = purpose.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                let outcome: Result<Value, RepoErr> = async {
                    let role = fetch_membership_role(&tx, &workspace_id, &actor_account_id).await?;
                    if !matches!(
                        role.as_deref(),
                        Some("workspace_owner") | Some("workspace_admin")
                    ) {
                        return domain_err(we(
                            "workspace.forbidden",
                            "仅工作区 Owner/Admin 可记录导出/导入审计",
                        ));
                    }
                    let workspace_opt = fetch_workspace(&tx, &workspace_id, true).await?;
                    require_active_workspace(workspace_opt.as_ref(), false)
                        .map_err(RepoErr::Domain)?;
                    let rows = tx
                        .query(
                            "SELECT object_key, object_type, cipher_sha256, byte_size
                             FROM hivepost_platform.workspace_objects
                             WHERE workspace_id = $1 AND deleted_at IS NULL
                             ORDER BY object_key ASC",
                            &[&workspace_id],
                        )
                        .await?;
                    let mut hasher = Sha256::new();
                    let mut total_bytes: i64 = 0;
                    for row in &rows {
                        let object_key: String = row.get(0);
                        let object_type: String = row.get(1);
                        let cipher_sha256: String = row.get(2);
                        let byte_size: i64 = row.get(3);
                        hasher.update(
                            format!("{object_key}\t{object_type}\t{cipher_sha256}\t{byte_size}\n")
                                .as_bytes(),
                        );
                        total_bytes = total_bytes.saturating_add(byte_size);
                    }
                    let detail = json!({
                        "objectCount": rows.len() as i64,
                        "totalBytes": total_bytes,
                        "manifestDigest": hex::encode(hasher.finalize()),
                        "purpose": purpose,
                    });
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_account_id),
                        action,
                        "success",
                        Some(&request_id),
                        Some("workspace"),
                        Some(&workspace_id),
                        detail.clone(),
                    )
                    .await?;
                    Ok(detail)
                }
                .await;
                match outcome {
                    Ok(value) => {
                        tx.commit().await?;
                        Ok(Ok(value))
                    }
                    Err(RepoErr::Domain(error)) => {
                        let _ = tx.rollback().await;
                        Ok(Err(error))
                    }
                    Err(RepoErr::Db(error)) => {
                        let _ = tx.rollback().await;
                        Err(error)
                    }
                }
            })
        })
        .await
    }
}

async fn load_workspace_quota_limits(
    tx: &Transaction<'_>,
    workspace_id: &str,
) -> Result<WorkspaceQuotaLimits, tokio_postgres::Error> {
    let row = tx
        .query_opt(
            "SELECT max_bytes, max_objects, max_members::bigint, max_plugins::bigint
             FROM hivepost_platform.workspace_quotas WHERE workspace_id = $1",
            &[&workspace_id],
        )
        .await?;
    Ok(match row {
        Some(row) => WorkspaceQuotaLimits {
            max_bytes: row.get(0),
            max_objects: row.get(1),
            max_members: row.get(2),
            max_plugins: row.get(3),
        },
        None => WorkspaceQuotaLimits {
            max_bytes: DEFAULT_QUOTA_MAX_BYTES,
            max_objects: DEFAULT_QUOTA_MAX_OBJECTS,
            max_members: DEFAULT_QUOTA_MAX_MEMBERS as i64,
            max_plugins: DEFAULT_QUOTA_MAX_PLUGINS as i64,
        },
    })
}

async fn load_workspace_quota_view(
    tx: &Transaction<'_>,
    workspace_id: &str,
) -> Result<WorkspaceQuotaView, tokio_postgres::Error> {
    let limits = load_workspace_quota_limits(tx, workspace_id).await?;
    let object_row = tx
        .query_one(
            "SELECT count(*)::bigint, COALESCE(sum(byte_size), 0)::bigint
             FROM hivepost_platform.workspace_objects
             WHERE workspace_id = $1 AND deleted_at IS NULL",
            &[&workspace_id],
        )
        .await?;
    let members: i64 = tx
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.workspace_memberships WHERE workspace_id = $1",
            &[&workspace_id],
        )
        .await?
        .get(0);
    let plugins: i64 = tx
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.workspace_plugins WHERE workspace_id = $1",
            &[&workspace_id],
        )
        .await?
        .get(0);
    Ok(WorkspaceQuotaView {
        workspace_id: workspace_id.to_string(),
        limits,
        usage: WorkspaceQuotaUsage {
            objects: object_row.get(0),
            bytes: object_row.get(1),
            members,
            plugins,
        },
    })
}

async fn quota_max_members(
    tx: &Transaction<'_>,
    workspace_id: &str,
) -> Result<i64, tokio_postgres::Error> {
    let row = tx
        .query_opt(
            "SELECT max_members::bigint FROM hivepost_platform.workspace_quotas WHERE workspace_id = $1",
            &[&workspace_id],
        )
        .await?;
    Ok(row
        .map(|row| row.get(0))
        .unwrap_or(DEFAULT_QUOTA_MAX_MEMBERS as i64))
}

async fn count_workspace_members(
    tx: &Transaction<'_>,
    workspace_id: &str,
) -> Result<i64, tokio_postgres::Error> {
    Ok(tx
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.workspace_memberships WHERE workspace_id = $1",
            &[&workspace_id],
        )
        .await?
        .get(0))
}

async fn load_workspace_metadata(
    tx: &Transaction<'_>,
    account_id: &str,
    workspace_id: &str,
) -> Result<Option<WorkspaceRecord>, RepoErr> {
    let Some(workspace) = fetch_workspace(tx, workspace_id, false).await? else {
        return Ok(None);
    };
    let admin = is_instance_admin(tx, account_id).await?;
    let role = fetch_membership_role(tx, workspace_id, account_id).await?;
    if role.is_none() && !admin {
        return Ok(None);
    }
    if workspace.status == "deleted" && !admin {
        return domain_err(we("workspace.deleted", "工作区已删除"));
    }
    Ok(Some(workspace.to_record()))
}

async fn ensure_completion_envelopes(
    tx: &Transaction<'_>,
    workspace_id: &str,
    directory: &WorkspaceDirectory,
) -> Result<(), RepoErr> {
    for device_id in directory.active_device_ids() {
        let row = tx
            .query_opt(
                "SELECT envelope_json FROM hivepost_platform.workspace_key_envelopes
                 WHERE workspace_id = $1 AND recipient_device_id = $2 AND key_epoch = $3",
                &[&workspace_id, &device_id, &(directory.key_epoch as i64)],
            )
            .await?;
        let Some(row) = row else {
            return domain_err(we(
                "workspace.rotation-incomplete",
                "轮换完成目录缺少对某个 active 设备的 epoch 信封",
            ));
        };
        let envelope_json: String = row.get(0);
        let envelope = parse_workspace_key_envelope(envelope_json.as_bytes())
            .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope")))?;
        verify_envelope_for_directory(&envelope, directory)
            .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope")))?;
    }
    Ok(())
}

async fn ensure_device_envelope_for_epoch(
    tx: &Transaction<'_>,
    workspace_id: &str,
    device_id: &str,
    recipient_kex_public_key: &str,
    key_epoch: u64,
    current_directory: Option<&WorkspaceDirectory>,
) -> Result<(), RepoErr> {
    let row = tx
        .query_opt(
            "SELECT envelope_json FROM hivepost_platform.workspace_key_envelopes
             WHERE workspace_id = $1 AND recipient_device_id = $2 AND key_epoch = $3",
            &[&workspace_id, &device_id, &(key_epoch as i64)],
        )
        .await?;
    let Some(row) = row else {
        return domain_err(we(
            "workspace.invite-pending",
            "目标 epoch 的 KeyEnvelope 尚未就绪",
        ));
    };
    let envelope_json: String = row.get(0);
    let envelope = parse_workspace_key_envelope(envelope_json.as_bytes())
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope")))?;
    if envelope.recipient_key_agreement_public_key != recipient_kex_public_key
        || envelope.device_id != device_id
        || envelope.key_epoch != key_epoch
    {
        return domain_err(we("workspace.invite-pending", "信封收件设备/epoch 不匹配"));
    }
    let sender = fetch_device(tx, &envelope.sender_device_id).await?;
    let Some(sender) = sender else {
        return domain_err(we("workspace.invite-pending", "信封发送设备未登记"));
    };
    envelope
        .verify_signature(&sender.sig_public_key)
        .map_err(|error| RepoErr::Domain(map_kernel_error(error, "workspace.key-envelope")))?;
    if let Some(directory) = current_directory {
        verify_envelope_against_directory(tx, &envelope, directory, None).await?;
    }
    Ok(())
}

async fn ensure_directory_devices_not_revoked(
    tx: &Transaction<'_>,
    directory: &WorkspaceDirectory,
) -> Result<(), RepoErr> {
    for member in &directory.members {
        for device in &member.devices {
            let stored = fetch_device(tx, &device.device_id).await?;
            match stored {
                Some(stored) if stored.status == "active" => {}
                _ => {
                    return domain_err(we(
                        "workspace.rotation-pending",
                        "当前目录包含已撤销设备，需先完成目录更新与密钥轮换",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn deleted_slug_for(workspace_id: &str) -> String {
    let suffix: String = workspace_id.chars().take(110).collect();
    format!("deleted-{suffix}")
}

fn object_storage_relpath(workspace_id: &str, cipher_sha256: &str) -> String {
    format!(
        "workspaces/{workspace_id}/objects/{}/{cipher_sha256}.blob",
        &cipher_sha256[..2]
    )
}

fn ensure_object_blob_exists(
    data_dir: &Path,
    storage_relpath: &str,
    expected_container: &[u8],
) -> Result<(), RepoErr> {
    let path = data_dir.join(storage_relpath);
    if path.is_file() {
        let existing = fs::read(&path)
            .map_err(|_| RepoErr::Domain(we("workspace.object", "对象密文存储读取失败")))?;
        if existing == expected_container {
            return Ok(());
        }
    }
    write_object_blob_bytes(data_dir, storage_relpath, expected_container).map_err(RepoErr::Domain)
}

fn write_object_blob(
    data_dir: &Path,
    workspace_id: &str,
    cipher_sha256: &str,
    container: &[u8],
) -> Result<(), RepoErr> {
    let relpath = object_storage_relpath(workspace_id, cipher_sha256);
    let path = data_dir.join(&relpath);
    if path.is_file() {
        let existing = fs::read(&path)
            .map_err(|_| RepoErr::Domain(we("workspace.object", "对象密文存储读取失败")))?;
        let matches = container_digest(&existing)
            .map(|digest| digest == cipher_sha256)
            .unwrap_or(false);
        if !matches {
            return domain_err(we("workspace.object-conflict", "对象存储内容寻址冲突"));
        }
        return Ok(());
    }
    write_object_blob_bytes(data_dir, &relpath, container).map_err(RepoErr::Domain)
}

fn write_object_blob_bytes(
    data_dir: &Path,
    storage_relpath: &str,
    container: &[u8],
) -> Result<(), WorkspaceError> {
    let path = data_dir.join(storage_relpath);
    let parent = path
        .parent()
        .ok_or_else(|| we("workspace.object", "对象存储路径非法"))?;
    fs::create_dir_all(parent).map_err(|_| we("workspace.object", "创建对象存储目录失败"))?;
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        shared_file_stem(&path),
        random_hex(8)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|_| we("workspace.object", "写入对象临时文件失败"))?;
    file.write_all(container)
        .map_err(|_| we("workspace.object", "写入对象密文失败"))?;
    file.sync_all()
        .map_err(|_| we("workspace.object", "同步对象密文失败"))?;
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(we("workspace.object", "提交对象密文失败"));
    }
    Ok(())
}

fn shared_file_stem(path: &Path) -> String {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("blob")
        .to_string()
}

fn remove_workspace_object_dir(data_dir: &Path, workspace_id: &str) -> bool {
    if validate_workspace_id_value(workspace_id).is_err() {
        return false;
    }
    let dir = data_dir.join("workspaces").join(workspace_id);
    if !dir.exists() {
        return true;
    }
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => return false,
        Ok(_) => {}
        Err(_) => return false,
    }
    fs::remove_dir_all(&dir).is_ok()
}
