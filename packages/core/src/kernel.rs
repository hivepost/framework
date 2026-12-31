use crate::action::{
    self, ActionGateStatus, ActionRequest, ActionStatus, ActionView, ActorContext,
};
use crate::app_run::{AppRunExtension, AppRunRequest, AppRunSession};
use crate::backup::{BackupDomain, BackupExport, BackupFileSummary, BackupUnlockInputs};
use crate::bundle::{validate_patch_rows, BundleManifest, PatchRows};
use crate::capability::{
    CapabilityActionView, CapabilityCaller, CapabilityCatalogView, CapabilityEventCatalogView,
    CapabilityEventView, CapabilityExecutionResult, CapabilityInvocationDetail,
    CapabilityInvocationRequest, CapabilityInvocationStatus, CapabilityInvocationView,
    CapabilityPluginEventView, EventDeliveryOutcome, PublishedPluginEvent,
    MAX_PLUGIN_EVENT_PAYLOAD_BYTES,
};
use crate::error::KernelError;
use crate::event_log::{EventLog, Fact};
use crate::identity_signer::{self, IdentitySigner};
use crate::jobs::{
    self, BackgroundJobAuthorizationView, BackgroundJobSpec, BackgroundJobView,
    BackgroundRunStatus, BackgroundRunView,
};
use crate::layout::{self, Layout};
use crate::manifest::{is_valid_plugin_id, Manifest, PermissionTier};
use crate::publish::{verify_package, PackageKind, VerifiedPackage};
use crate::publisher::PublisherRegistry;
use crate::review::{RegistrySnapshotView, ReviewChecksView, ReviewSubmissionView};
use crate::state_lifecycle::{
    data_state_version, StateAudit, StateCheckReport, StateIssue, StateRepairReport,
    DEFAULTS_RECONCILED_FACT, STATE_ALIGNED_FACT, STATE_REPAIRED_FACT, STATE_VERSION,
};
use crate::vault::{
    self, CloudEscrowBundle, KeeperMeta, RecoveryHealth, RecoveryInputs, UnlockedVault, VaultFile,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 恢复身份保护态推导（ADR 0095）：`backup.restored` 按 `syncGuard` 设置，
/// `sync.primary.promoted` / `sync.identity.abandoned` 清除；跨锁定/重启保持。
fn restore_sync_guard_from_facts(facts: &[Fact]) -> bool {
    let mut guard = false;
    for fact in facts {
        match fact.kind.as_str() {
            "backup.restored" => {
                guard = fact
                    .payload
                    .get("syncGuard")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            }
            "sync.primary.promoted" | "sync.identity.abandoned" => guard = false,
            _ => {}
        }
    }
    guard
}

fn dir_has_entries(path: &Path) -> bool {
    match fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_some(),
        Err(_) => path.exists(),
    }
}

fn map_backup_io_error(err: KernelError) -> KernelError {
    match err {
        KernelError::Io(e) => {
            KernelError::coded("backup.io", format!("备份文件或目录读写失败：{e}"))
        }
        other => other,
    }
}

/// 宿主能力包：由具体宿主构造并传入 `Kernel::new`，内核不内置「桌面/服务器」能力表或默认 profile。
/// `capabilities` 只应包含宿主真正实现了的能力；宿主给不出的能力，插件装不上。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostProfile {
    pub name: String,
    pub version: String,
    pub capabilities: BTreeSet<String>,
    /// 宿主提供的前台组件目录；无头宿主（服务器）为空。
    #[serde(default)]
    pub components: Vec<String>,
    /// 宿主当前是否联网；断网时远程入口与联网注入点如实不可用。
    #[serde(default = "default_true")]
    pub network_available: bool,
    /// 宿主首次启动时自动安装并启用一次的官方默认插件（来自发行版 plugins/ 目录）。
    #[serde(default)]
    pub default_plugins: Vec<String>,
    /// 宿主侧平台 HSM 密钥（hex 32B），只在声明 `cloud-recovery` 时生效；不进入状态与事实日志。
    #[serde(skip)]
    pub platform_hsm_key: Option<String>,
}

fn default_true() -> bool {
    true
}

impl HostProfile {
    pub fn new(name: &str, version: &str, capabilities: &[&str]) -> Self {
        Self {
            name: name.to_string(),
            version: version.to_string(),
            capabilities: capabilities.iter().map(|c| c.to_string()).collect(),
            components: Vec::new(),
            network_available: true,
            default_plugins: Vec::new(),
            platform_hsm_key: None,
        }
    }

    pub fn with_components(mut self, components: &[&str]) -> Self {
        self.components = components.iter().map(|c| c.to_string()).collect();
        self
    }

    pub fn with_platform_hsm_key(mut self, key_hex: &str) -> Self {
        self.capabilities.insert("cloud-recovery".to_string());
        self.platform_hsm_key = Some(key_hex.to_string());
        self
    }

    pub fn with_network_available(mut self, available: bool) -> Self {
        self.network_available = available;
        self
    }

    pub fn with_default_plugins(mut self, ids: &[&str]) -> Self {
        self.default_plugins = ids.iter().map(|id| id.to_string()).collect();
        self
    }

    /// 调试构建显式能力开关（ADR 0050）：参考宿主仍不默认声明 `background-jobs`；
    /// 仅在 `debug_assertions` 下读取环境变量显式开启，发布构建忽略。
    pub fn apply_dev_capability_opt_in(mut self) -> Self {
        if cfg!(debug_assertions) {
            let enabled = std::env::var("HIVEPOST_ENABLE_BACKGROUND_JOBS")
                .map(|value| value == "1")
                .unwrap_or(false);
            if enabled {
                self.capabilities.insert("background-jobs".to_string());
            }
        }
        self
    }

    pub fn platform_hsm_key(&self) -> Option<[u8; 32]> {
        if !self.capabilities.contains("cloud-recovery") {
            return None;
        }
        let raw = self.platform_hsm_key.as_deref()?;
        let bytes = hex::decode(raw).ok()?;
        bytes.try_into().ok()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HostInfo {
    pub name: String,
    pub version: String,
    pub capabilities: Vec<String>,
    pub components: Vec<String>,
    #[serde(rename = "networkAvailable")]
    pub network_available: bool,
    #[serde(rename = "defaultPlugins")]
    pub default_plugins: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvailablePlugin {
    #[serde(rename = "sourceId")]
    pub source_id: String,
    pub manifest: Option<Manifest>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvailableBundle {
    #[serde(rename = "sourceId")]
    pub source_id: String,
    pub manifest: Option<BundleManifest>,
    #[serde(rename = "selfContained")]
    pub self_contained: bool,
    #[serde(rename = "hasLayout")]
    pub has_layout: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PatchView {
    #[serde(rename = "patchId")]
    pub patch_id: String,
    pub label: String,
    pub source: String,
    pub rows: PatchRows,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginView {
    pub manifest: Manifest,
    pub source: String,
    #[serde(rename = "installedAtMs")]
    pub installed_at_ms: u64,
    pub enabled: bool,
    #[serde(rename = "grantedPermissions")]
    pub granted_permissions: Vec<String>,
    #[serde(rename = "permissionTiers")]
    pub permission_tiers: BTreeMap<String, String>,
    #[serde(rename = "deniedPermissions")]
    pub denied_permissions: Vec<String>,
    #[serde(rename = "missingPermissions")]
    pub missing_permissions: Vec<String>,
    #[serde(rename = "missingRequiredNeeds")]
    pub missing_required_needs: Vec<String>,
    #[serde(rename = "optionalMissingNeeds")]
    pub optional_missing_needs: Vec<String>,
    #[serde(rename = "hasPanel")]
    pub has_panel: bool,
    #[serde(rename = "hasEngine")]
    pub has_engine: bool,
    #[serde(rename = "hasApp")]
    pub has_app: bool,
    /// 按 `data.where` 路由后的插件数据目录（相对数据根）；`remote-owner` 不落本机则为 null。
    #[serde(rename = "dataDir")]
    pub data_dir: Option<String>,
    pub status: String,
    /// 待确认的更新（暂存未生效）；无则为 None 不序列化。
    #[serde(rename = "pendingUpdate", skip_serializing_if = "Option::is_none")]
    pub pending_update: Option<PendingUpdateView>,
    /// 已启用但存在未授予权限（功能级降级运行）。
    pub degraded: bool,
    /// 功能级门控：各入口所需权限与当前是否可用（ADR 0069）。
    pub features: Vec<FeatureGateView>,
    /// 来源类型（`SRC-01`）：official / market / sideload / created。
    #[serde(rename = "sourceType")]
    pub source_type: String,
    /// 发布者 id（验签通过时来自发布者注册表）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// 产物哈希（安装记录 `installedSha256`）。
    #[serde(rename = "artifactSha256", skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    /// 签名状态：verified / unverified（与接受结论分开，`SRC-01`）。
    #[serde(rename = "signatureStatus")]
    pub signature_status: String,
    /// 安装记录里的验收标准版本。
    #[serde(rename = "standardVersion", skip_serializing_if = "Option::is_none")]
    pub standard_version: Option<String>,
    /// 接受结论（`SRC-01` / `SRC-04`）：如「发布者已验签」「未验证 · 本地检查通过」。
    pub conclusion: String,
    /// 是否允许自动更新；sideload 默认关闭（`SRC-03`）。
    #[serde(rename = "autoUpdate")]
    pub auto_update: bool,
    /// 平台下架记录（`SRC-05`，仅官方 / 商城来源）；`None` 不序列化。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delisted: Option<DelistView>,
    /// 命中的平台安全公告（`SRC-05`，按 id + 版本 + 产物哈希匹配）。
    pub advisories: Vec<AdvisoryView>,
    /// 评测 / 认证记录摘要（P1-B，ADR 0072）；无则不序列化。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluation: Option<EvaluationView>,
}

/// 平台下架记录视图（`SRC-05`）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DelistView {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "artifactSha256", skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub reason: String,
    pub at: String,
}

/// 安全公告视图（`SRC-05`）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryView {
    pub id: String,
    pub title: String,
    pub message: String,
    /// `info` | `warn` | `critical`
    pub severity: String,
    pub at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "artifactSha256", skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// 评测 / 认证记录视图（P1-B）：只展示证据，不改写安装接受结论（`SRC-04`）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluationView {
    pub id: String,
    pub version: String,
    #[serde(rename = "artifactSha256", skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub standard_version: String,
    pub checker: String,
    pub result: String,
    pub conclusion: String,
    pub evaluator: String,
    pub evaluated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// 标准版本已过期或复检日期已过（只标 outdated，不删历史记录）。
    pub outdated: bool,
}

/// sideload 预检阻断项：每项带稳定错误码与可读说明（`SRC-02` / `SRC-08`）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SideloadBlocker {
    pub code: String,
    pub message: String,
}

/// sideload 预检中的单项权限展示（高风险权限必须在开发者模式逐项确认）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SideloadPermissionView {
    pub id: String,
    pub why: String,
    #[serde(rename = "highRisk")]
    pub high_risk: bool,
}

/// sideload 高风险能力项（权限 / 后台任务 / 支付 / 控制台槽位）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SideloadRiskView {
    pub id: String,
    pub label: String,
    pub why: String,
}

/// sideload 显式未验证通道的确认页数据（`SRC-01` / `SRC-02` / `SRC-04` / `SRC-08`）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SideloadPreview {
    pub path: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub runs: String,
    #[serde(rename = "hostVersion")]
    pub host_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(rename = "artifactSha256")]
    pub artifact_sha256: String,
    pub files: usize,
    #[serde(rename = "signatureStatus")]
    pub signature_status: String,
    #[serde(rename = "signatureReason", skip_serializing_if = "Option::is_none")]
    pub signature_reason: Option<String>,
    /// 接受结论：通过本地检查时为「未验证 · 本地检查通过」。
    pub conclusion: String,
    #[serde(rename = "localCheckPassed")]
    pub local_check_passed: bool,
    /// 可侧载（无阻断项且未安装同 id 插件）。
    pub eligible: bool,
    pub blockers: Vec<SideloadBlocker>,
    pub permissions: Vec<SideloadPermissionView>,
    #[serde(rename = "highRisk")]
    pub high_risk: Vec<SideloadRiskView>,
    #[serde(rename = "alreadyInstalled")]
    pub already_installed: bool,
    #[serde(rename = "sameAsInstalled")]
    pub same_as_installed: bool,
    #[serde(rename = "autoUpdate")]
    pub auto_update: bool,
    #[serde(rename = "remoteEndpoint", skip_serializing_if = "Option::is_none")]
    pub remote_endpoint: Option<String>,
    /// 命中的安全公告（`SRC-05`）：critical 同时进 `blockers`（`advisory.blocked`）。
    pub advisories: Vec<AdvisoryView>,
}

/// 功能级权限门控视图（ADR 0069）：权限撤销只影响依赖它的功能，不再停用整个插件。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeatureGateView {
    /// `panel` | `engine` | `app`
    pub id: String,
    pub label: String,
    /// 该入口在这份清单下运行时需要的权限 id（本机插件面板为无；应用/引擎至少需要 read-local；
    /// 远程入口需要全部声明权限“仅这一次”）。
    pub requires: Vec<String>,
    /// `requires` 中当前未授予的权限 id。
    pub missing: Vec<String>,
    /// `missing` 中用户已明确拒绝的权限 id。
    pub denied: Vec<String>,
    /// `None` 表示当前可用；否则为 `plugin-disabled` / `host-capability` / `missing-permissions` / `remote-offline`。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileLayoutView {
    pub layout: Layout,
    pub sha256: String,
    pub committed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileView {
    pub id: String,
    pub name: String,
    #[serde(rename = "createdAtMs")]
    pub created_at_ms: u64,
    #[serde(rename = "pluginIds")]
    pub plugin_ids: Vec<String>,
    #[serde(rename = "effectivePluginIds")]
    pub effective_plugin_ids: Vec<String>,
    #[serde(rename = "disabledByPatch")]
    pub disabled_by_patch: Vec<String>,
    pub patches: Vec<PatchView>,
    #[serde(rename = "effectiveConfig")]
    pub effective_config: BTreeMap<String, Value>,
    /// 按形态（form）独立提交的布局数据。
    pub layouts: BTreeMap<String, ProfileLayoutView>,
    #[serde(rename = "enabledCount")]
    pub enabled_count: usize,
    #[serde(rename = "totalPlugins")]
    pub total_plugins: usize,
    pub ready: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateView {
    pub host: HostInfo,
    pub vault: RecoveryHealth,
    pub available: Vec<AvailablePlugin>,
    pub bundles: Vec<AvailableBundle>,
    pub installed: Vec<PluginView>,
    pub profiles: Vec<ProfileView>,
    pub facts: Vec<Fact>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultInitResult {
    pub recovery_code: String,
    pub escrow_version: u64,
    pub threshold: u8,
    pub shares: Vec<String>,
    pub cloud_recovery: bool,
    pub health: RecoveryHealth,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultLockStatus {
    pub initialized: bool,
    pub unlocked: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeeperResult {
    pub keeper_code: String,
    pub escrow_version: u64,
    pub health: RecoveryHealth,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeeperConfirmResult {
    pub months_since_previous: u64,
    pub health: RecoveryHealth,
}

/// L1 重包裹结果（ADR 0096）：不含口令/KEK/盐/VMK。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRewrapResult {
    pub rewrapped: bool,
    pub protected_session: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PanelResponse {
    #[serde(rename = "pluginId")]
    pub plugin_id: String,
    pub html: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionRequestView {
    pub plugin_id: String,
    pub permission: String,
    pub why: String,
    pub recommended_tier: Option<String>,
    pub no_default_tier: bool,
    pub granted: bool,
    pub requested_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineRunResult {
    #[serde(rename = "pluginId")]
    pub plugin_id: String,
    #[serde(rename = "profileId", skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    pub label: String,
    pub bytes: u32,
    pub digest: String,
    pub verified: bool,
    #[serde(rename = "hostLogs")]
    pub host_logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppRunResult {
    #[serde(rename = "pluginId")]
    pub plugin_id: String,
    #[serde(rename = "profileId", skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    pub output: Value,
    #[serde(rename = "hostLogs")]
    pub host_logs: Vec<String>,
    #[serde(
        rename = "publishedEvents",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub published_events: Vec<crate::capability::PublishedPluginEvent>,
}

#[derive(Debug, Clone)]
pub struct InstalledPlugin {
    manifest: Manifest,
    source: String,
    installed_at_ms: u64,
    enabled: bool,
    granted_permissions: BTreeMap<String, PermissionTier>,
    denied_permissions: BTreeSet<String>,
    installed_hash: Option<String>,
    /// 产物哈希（`SRC-01`）：优先 `origin.artifactSha256` / 验签事实 `artifactSha256`（发布摘要），
    /// 旧记录退回 `installedSha256`。
    artifact_sha256: Option<String>,
    /// 来源类型（`SRC-01`）：official / market / sideload / created；旧事实无字段时按 official。
    source_type: String,
    /// 签名状态：verified / unverified；供来源与结论展示（与接受结论分开）。
    signature_status: String,
    /// 验签通过的发布者 id（未验签或无信任根时为 None）。
    publisher: Option<String>,
    /// 接受结论：官方包为「发布者已验签」/「未验证」；sideload 固定「未验证 · 本地检查通过」。
    conclusion: String,
    /// 写入安装记录时的验收标准版本（`GEN-01` / `SRC-01`）。
    standard_version: Option<String>,
    /// 是否进入自动更新通道：sideload 默认关闭（`SRC-03`）。
    auto_update: bool,
}

/// 更新相对当前版本的控制权变化（`GEN-06`）：`reset=true` 触发信任重置（清空授权、重新同意）；
/// `key-rotated` 仅通知，不重置。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrustChange {
    pub reset: bool,
    /// `publisher-changed` | `control-changed` | `key-rotated`
    pub reason: String,
    pub previous_publisher_id: String,
    pub publisher_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_control_epoch: Option<u64>,
    pub publisher_control_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_key_fingerprint: Option<String>,
    pub key_fingerprint: String,
}

/// 暂存待确认的插件更新：active 版本继续可用，确认前不生效。
#[derive(Debug, Clone)]
struct PendingUpdate {
    manifest: Manifest,
    source: String,
    staged_at_ms: u64,
    installed_hash: Option<String>,
    signature: Value,
    permissions_added: Vec<String>,
    permissions_removed: Vec<String>,
    trust: Option<TrustChange>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingUpdateView {
    pub manifest: Manifest,
    pub source: String,
    pub staged_at_ms: u64,
    pub signature: Value,
    pub permissions_added: Vec<String>,
    pub permissions_removed: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustChange>,
}

impl InstalledPlugin {
    /// 扩展访问面：插件清单只读引用。
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// 扩展访问面：插件是否启用。
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn granted_tier(&self, permission: &str) -> Option<PermissionTier> {
        self.granted_permissions.get(permission).copied()
    }

    /// 权限的人类可读理由（清单里每条权限必填的 `why`）；找不到时退回权限 id。
    fn permission_reason(&self, permission: &str) -> String {
        self.manifest
            .permissions
            .iter()
            .find(|p| p.id == permission)
            .map(|p| p.why.clone())
            .unwrap_or_else(|| permission.to_string())
    }

    fn missing_permissions(&self) -> Vec<String> {
        let granted: BTreeSet<String> = self.granted_permissions.keys().cloned().collect();
        self.manifest.missing_permissions(&granted)
    }

    /// 插件未启用时的统一错误 `plugin.disabled`（ADR 0069）：权限是功能级门控，
    /// 未启用插件可如实补充未授予权限提示，但不再用 `plugin.blocked-permissions` 阻断启用。
    fn blocked_error(&self, action: &str) -> KernelError {
        let missing = self.missing_permissions();
        let missing_note = if missing.is_empty() {
            String::new()
        } else {
            let reasons: Vec<String> = missing
                .iter()
                .map(|perm| format!("{perm}（{}）", self.permission_reason(perm)))
                .collect();
            format!(
                "；另有 {} 项权限未授予（{}），启用后仅依赖这些权限的功能不可用",
                missing.len(),
                reasons.join("；")
            )
        };
        KernelError::coded(
            "plugin.disabled",
            format!(
                "插件「{}」尚未启用，启用后才能{action}（{}）{}",
                self.manifest.name, self.manifest.id, missing_note
            ),
        )
    }

    /// 宿主注入点的权限强制：必须已声明、已授权；远程入口没有永久档，必须每次操作确认。
    pub fn require_permission(
        &self,
        permission: &str,
        action: &str,
    ) -> Result<PermissionTier, KernelError> {
        let id = &self.manifest.id;
        if !self.manifest.declares_permission(permission) {
            return Err(KernelError::coded(
                "permission.undeclared",
                format!(
                    "插件 {id} 未声明权限 {permission}，宿主不会提供对应注入点（{action}）；当前版本可能已移除该权限或功能"
                ),
            ));
        }
        let Some(tier) = self.granted_tier(permission) else {
            if self.denied_permissions.contains(permission) {
                return Err(KernelError::coded(
                    "permission.denied",
                    format!(
                        "用户已拒绝权限 {permission}（{}）：插件 {id} 不能主动再问，需用户主动授权（{action}）",
                        self.permission_reason(permission)
                    ),
                ));
            }
            return Err(KernelError::coded(
                "permission.required",
                format!(
                    "权限 {permission} 未获授权（{}）：插件 {id} 需要它才能执行 {action}",
                    self.permission_reason(permission)
                ),
            ));
        };
        if self.manifest.runs == "remote-entry" && tier != PermissionTier::Once {
            return Err(KernelError::coded(
                "permission.required",
                format!(
                    "远程入口 {id} 的权限 {permission}（{}）没有默认档，需每次操作确认（仅这一次）",
                    self.permission_reason(permission)
                ),
            ));
        }
        Ok(tier)
    }

    /// 远程入口运行门槛：不能碰本机柜、断网不可用、每次操作都要全部声明权限处于「仅这一次」授权。
    fn require_remote_entry_ready(
        &self,
        network_available: bool,
        action: &str,
    ) -> Result<(), KernelError> {
        if self.manifest.runs != "remote-entry" {
            return Ok(());
        }
        let id = &self.manifest.id;
        if matches!(
            self.manifest.data.where_.as_str(),
            "local-vault" | "local-vault+cloud-cipher"
        ) {
            return Err(KernelError::NotAllowed(format!(
                "远程入口 {id} 不能碰用户本机柜（硬约束 4）"
            )));
        }
        if !network_available {
            return Err(KernelError::coded(
                "remote.offline",
                format!("当前离线：远程入口 {id} 的 {action} 如实不可用"),
            ));
        }
        for perm in &self.manifest.permissions {
            match self.granted_tier(&perm.id) {
                Some(PermissionTier::Once) => {}
                Some(PermissionTier::Permanent) => {
                    return Err(KernelError::coded(
                        "permission.required",
                        format!(
                            "远程入口 {id} 的权限 {}（{}）没有默认档，需每次操作确认（仅这一次）",
                            perm.id,
                            self.permission_reason(&perm.id)
                        ),
                    ));
                }
                None => {
                    if self.denied_permissions.contains(&perm.id) {
                        return Err(KernelError::coded(
                            "permission.denied",
                            format!(
                                "用户已拒绝权限 {}（{}）：插件 {id} 不能主动再问，需用户主动授权（{action}）",
                                perm.id,
                                self.permission_reason(&perm.id)
                            ),
                        ));
                    }
                    return Err(KernelError::coded(
                        "permission.required",
                        format!(
                            "远程入口 {id} 的 {action} 需要权限 {}（{}），请用户确认（仅这一次）",
                            perm.id,
                            self.permission_reason(&perm.id)
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn host_op_allowed(&self, scope: &str) -> bool {
        match scope {
            "write-local-file" => {
                self.manifest.needs.contains_key("pick-write") && self.granted_tier(scope).is_some()
            }
            "network" => {
                self.manifest.needs.contains_key("network") && self.granted_tier(scope).is_some()
            }
            "export-external" => {
                self.manifest.runs != "remote-entry" && self.granted_tier(scope).is_some()
            }
            "write-public-ledger" | "device-hardware" => self.granted_tier(scope).is_some(),
            "read-bridge" => {
                self.manifest.runs != "remote-entry"
                    && self.manifest.declares_permission("read-local")
                    && self.granted_tier("read-local").is_some()
            }
            "propose-action" => self.manifest.runs != "remote-entry",
            "publish-event" => {
                self.manifest.runs == "local"
                    && self.manifest.declares_publishes()
                    && self.manifest.declares_permission("read-local")
                    && self.granted_tier("read-local").is_some()
            }
            _ => false,
        }
    }

    fn allowed_host_ops(&self) -> Vec<&'static str> {
        let mut ops = Vec::new();
        for (scope, op) in [
            ("write-local-file", "write-local-file"),
            ("write-public-ledger", "write-public-ledger"),
            ("export-external", "export-external"),
            ("network", "network"),
            ("device-hardware", "device-hardware"),
            ("read-bridge", "read-bridge"),
            ("propose-action", "propose-action"),
            ("publish-event", "publish-event"),
        ] {
            if self.host_op_allowed(scope) {
                ops.push(op);
            }
        }
        ops
    }
}

/// 插件动作提议上限（ADR 0055）：单次运行最多 3 条、单条 JSON 最多 4096 字节。
pub const MAX_ACTION_PROPOSALS_PER_RUN: usize = 3;
pub const MAX_ACTION_PROPOSAL_BYTES: usize = 4096;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionProposalSpec {
    kind: String,
    intent: String,
    target: String,
    #[serde(default)]
    payload_sha256: Option<String>,
    #[serde(default)]
    ttl_ms: Option<u64>,
}

fn parse_action_proposal_spec(raw: &str) -> Result<ActionProposalSpec, KernelError> {
    if raw.len() > MAX_ACTION_PROPOSAL_BYTES {
        return Err(KernelError::coded(
            "action.shape",
            format!("单条动作提议不能超过 {MAX_ACTION_PROPOSAL_BYTES} 字节"),
        ));
    }
    serde_json::from_str(raw).map_err(|_| {
        KernelError::coded(
            "action.shape",
            "动作提议不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

/// 预检单条插件动作提议（ADR 0055/0056）：spec 形状、载荷上限（≤256 KiB）与载荷摘要匹配。
/// 只在插件运行结束后的整体预检阶段调用，任何失败都不应用本次运行的宿主操作。
fn precheck_action_proposal(
    raw: &str,
    payload: Option<&str>,
) -> Result<ActionProposalSpec, KernelError> {
    let spec = parse_action_proposal_spec(raw)?;
    if let Some(payload) = payload {
        if payload.len() > action::MAX_ACTION_PAYLOAD_BYTES {
            return Err(KernelError::coded(
                "action.payload-too-large",
                format!(
                    "动作载荷不能超过 {} 字节（256 KiB）",
                    action::MAX_ACTION_PAYLOAD_BYTES
                ),
            ));
        }
        let expected = spec.payload_sha256.as_deref().ok_or_else(|| {
            KernelError::coded(
                "action.payload-mismatch",
                "提供动作载荷时必须同时声明匹配的 payloadSha256",
            )
        })?;
        let actual = crate::digest::content_sha256_hex(payload.as_bytes());
        if expected.trim().to_ascii_lowercase() != actual {
            return Err(KernelError::coded(
                "action.payload-mismatch",
                "动作载荷摘要与 payloadSha256 不一致",
            ));
        }
    }
    Ok(spec)
}

#[derive(Debug, Clone)]
struct ProfileState {
    id: String,
    name: String,
    created_at_ms: u64,
    plugin_ids: Vec<String>,
    patches: Vec<PatchView>,
    layouts: BTreeMap<String, ProfileLayoutView>,
}

#[derive(Debug, Clone)]
struct JobAuthorizationState {
    permission: String,
    granted_by: String,
    granted_at_ms: u64,
    expires_at_ms: u64,
    max_runs: u32,
    runs_used: u32,
    revoked_by: Option<String>,
    revoked_at_ms: Option<u64>,
    revoked_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct Projection {
    plugins: BTreeMap<String, InstalledPlugin>,
    /// 待确认的插件更新（`plugin.update.staged` → `plugin.updated` / `plugin.update.discarded` 投影）。
    pending_updates: BTreeMap<String, PendingUpdate>,
    profiles: BTreeMap<String, ProfileState>,
    /// 代理动作闸状态（ADR 0041）：按事实日志投影，不单独落库。
    actions: BTreeMap<String, ActionView>,
    action_gate_frozen: bool,
    /// 后台任务暂停状态（ADR 0045）：(pluginId, jobId) 集合，按事实投影。
    job_pauses: BTreeSet<(String, String)>,
    /// 后台任务逐任务授权（ADR 0047）：(pluginId, jobId) → 授权状态。
    job_authorizations: BTreeMap<(String, String), JobAuthorizationState>,
    /// 后台任务运行记录（ADR 0045）：按 runId 投影，只存元信息。
    job_runs: BTreeMap<String, BackgroundRunView>,
    /// 模型无关能力面调用（ADR 0073）：按 invocationId 投影，只存元信息与输入/输出摘要。
    capability_invocations: BTreeMap<String, CapabilityInvocationView>,
    /// 审核台提交与决定（ADR 0074）：按 submissionId 投影，绑定产物哈希。
    review_submissions: BTreeMap<String, ReviewSubmissionView>,
}

/// 叠加一个 Profile 的所有补丁层：返回被停用的插件集合 + 生效配置（后写覆盖）。
fn profile_effects(profile: &ProfileState) -> (HashSet<String>, BTreeMap<String, Value>) {
    let mut disabled: HashSet<String> = HashSet::new();
    let mut effective_config: BTreeMap<String, Value> = BTreeMap::new();
    for patch in &profile.patches {
        for (plugin_id, row) in &patch.rows {
            if let Some(is_disabled) = row.disabled {
                if is_disabled {
                    disabled.insert(plugin_id.clone());
                } else {
                    disabled.remove(plugin_id);
                }
            }
            if let Some(cfg) = &row.config {
                effective_config.insert(plugin_id.clone(), cfg.clone());
            }
        }
    }
    (disabled, effective_config)
}

/// 把 JSON 对象配置转成扁平字符串表（WIT `host.config(key) -> option<string>` 用）。
fn config_to_string_map(config: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = config.as_object() {
        for (key, value) in obj {
            let text = match value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            out.insert(key.clone(), text);
        }
    }
    out
}

/// `data.where` 的存储路由：桶族路由到用户柜/产品库/远程柜，remote-owner 不落本机。
fn data_rel_dir(manifest: &Manifest) -> Option<String> {
    let id = &manifest.id;
    match manifest.data.where_.as_str() {
        "local-vault" | "local-vault+cloud-cipher" => Some(format!("vault/plugin-data/{id}")),
        "product-db" => Some(format!("product-db/{id}")),
        "remote-vault" => Some(format!("remote-vault/{id}")),
        "remote-owner" => None,
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPanelStatus {
    pub unlocked: bool,
    pub initialized: bool,
    pub view: Option<crate::sync::SyncDeviceView>,
    pub conflicts: crate::sync::SyncConflictProjection,
    pub protocol_version: u32,
    pub capabilities: Vec<String>,
}

/// 云恢复与主设备提升面板状态（ADR 0092）：不含私钥/VMK/份额密文/口令。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryStatusView {
    pub escrow_present: bool,
    pub escrow_version: Option<u64>,
    pub threshold: Option<u8>,
    pub shares: Vec<String>,
    pub cloud_share_present: bool,
    pub cloud_share_available: bool,
    pub keeper_set: bool,
    pub keeper_confirmed: bool,
    pub keeper_stale: bool,
    pub vault_present: bool,
    pub unlocked: bool,
    pub data_recovered: bool,
    pub sync_initialized: bool,
    pub sync_role: Option<crate::sync::SyncRole>,
    pub sync_epoch: Option<u32>,
    pub sync_primary_device_id: Option<String>,
    pub sync_device_id: Option<String>,
    pub promotion: Option<crate::sync::SyncPromotionView>,
    pub root_available: bool,
    pub can_promote: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryDataResult {
    pub unlocked: bool,
    pub mode: String,
    pub via: Vec<String>,
    pub escrow_version: u64,
    pub threshold: u8,
    pub data_recovered: bool,
    pub sync_eligible: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrimaryPromotionResult {
    pub promoted: bool,
    pub already_promoted: bool,
    pub previous_primary_device_id: Option<String>,
    pub new_primary_device_id: String,
    pub new_primary_ed25519: String,
    pub previous_epoch: u32,
    pub epoch: u32,
    pub notified_peers: usize,
    pub root_signed: bool,
    pub reason: Option<String>,
    /// 本次新写入持久发件箱的提升通知条目数（ADR 0097）。
    pub queued_notifications: usize,
    /// 本次提交后立即投递成功的提升通知条目数。
    pub delivered_notifications: usize,
}

/// 桌面整柜备份导出摘要（ADR 0095）：不含口令/VMK/字节。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupFileExport {
    pub format: String,
    pub format_version: u32,
    pub closure: Option<String>,
    pub created_at_ms: u64,
    pub vault_seq: u64,
    pub fact_count: usize,
    pub entry_count: usize,
    pub bytes: usize,
    pub sha256: String,
}

/// 恢复出的同步身份只读视图（不含私钥/VMK）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestoredSyncView {
    pub role: crate::sync::SyncRole,
    pub device_id: String,
    pub epoch: u32,
    pub primary_device_id: Option<String>,
    pub fingerprint: String,
    pub guard: bool,
    pub can_promote: bool,
}

/// 整柜备份恢复到当前数据目录的结果摘要（ADR 0095）：不含任何秘密。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestoreOutcome {
    pub format: String,
    pub format_version: u32,
    pub closure: Option<String>,
    pub vault_seq: u64,
    pub fact_count: usize,
    pub restored_files: Vec<String>,
    pub bytes: usize,
    pub entry_count: usize,
    pub record_count: usize,
    pub asset_count: usize,
    pub read_only: bool,
    pub sync: Option<BackupRestoredSyncView>,
    /// 解锁方式：`password`（口令单解）或 `recovery`（经 escrow 阈值路径）。
    pub unlock_method: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AbandonRestoredSyncResult {
    pub abandoned: bool,
    pub previous_role: Option<crate::sync::SyncRole>,
    pub previous_device_id: Option<String>,
    pub previous_epoch: Option<u32>,
}

pub struct Kernel {
    data_dir: PathBuf,
    sources_dir: PathBuf,
    bundles_dir: PathBuf,
    log: EventLog,
    host: HostProfile,
    projection_cache: RefCell<Option<(usize, Projection)>>,
    /// 保险柜解锁后的 VMK 仅保存在进程内存（不序列化、不进事实/日志/响应）。
    unlocked_vmk: Option<[u8; 32]>,
    /// 发布者信任根（公钥环）。`Some` 时安装 / 套件应用强制验签；
    /// `None` 时按「未验证」放行并在事实里如实标记（sideload / 开发形态）。
    publisher_registry: Option<PublisherRegistry>,
    /// 文件型信任根路径：每次操作按当前文件重新加载（注册表热刷新，ADR 0071）。
    publisher_registry_path: Option<PathBuf>,
    /// 注册表签名信封与自动同步配置（ADR 0075）：URL / 间隔 / 对外提供的信封文件与运行时状态。
    registry_sync_url: Option<String>,
    registry_sync_interval_ms: Option<u64>,
    registry_envelope_path: Option<PathBuf>,
    registry_sync_runtime: crate::registry_sync::RegistrySyncRuntime,
    /// 本机内存发件箱（ADR 0091）：产品壳撤销等尚未配置 HTTP 中继时暂存已签发通知。
    sync_outbox: crate::sync::LocalOutboxTransport,
    /// dataOnly 云恢复会话（ADR 0092）：仅恢复数据时置位，显式提升/锁定/正常解锁清除。
    data_only_recovered: bool,
    /// 恢复身份保护态（ADR 0095）：从含同步状态的整柜备份恢复后置位，跨锁定/重启由事实推导，
    /// 直到显式提升为主设备或显式放弃旧同步身份才清除。
    restored_sync_guard: bool,
    /// 应用运行扩展注入槽（ADR 0116）：未注入时带桥运行入口 fail-closed。
    app_run_extension: Option<Arc<dyn AppRunExtension>>,
    /// 备份域扩展注入列表（ADR 0116）：域文件收集、路径归属、闭包校验与恢复计数。
    backup_domains: Vec<Arc<dyn BackupDomain>>,
    /// 状态审计扩展注入列表（ADR 0116）：领域事实/闭包一致性检查。
    state_audits: Vec<Arc<dyn StateAudit>>,
    /// 柜根身份签名服务注入槽（ADR 0116）：未注入时同步/恢复身份入口 fail-closed。
    identity_signer: Option<Arc<dyn IdentitySigner>>,
}

/// 安装来源的信任依据：`Direct` 需用信任根验包；`Bundle` 继承已验签套件（套件摘要覆盖内嵌插件字节）。
enum InstallTrust<'a> {
    Direct,
    Bundle(&'a VerifiedPackage),
}

/// 验签通过的安装记录（写入 `plugin.installed` / `bundle.applied` 事实）。
fn verified_fact(verified: &VerifiedPackage, via: &str) -> Value {
    json!({
        "conclusion": "verified",
        "via": via,
        "publisherId": verified.publisher_id,
        "namespace": verified.namespace,
        "keyFingerprint": verified.key_fingerprint,
        "publisherControlEpoch": verified.publisher_control_epoch,
        "artifactSha256": verified.artifact_sha256,
        "listingSha256": verified.listing_sha256,
        "id": verified.id,
        "version": verified.version,
        "signedAt": verified.signed_at,
    })
}

/// 套件内嵌插件继承套件验签结果：记的是套件的发布者与套件摘要，不冒称插件独立签名。
fn bundle_inherited_fact(bundle: &VerifiedPackage) -> Value {
    json!({
        "conclusion": "verified",
        "via": "bundle",
        "bundleId": bundle.id,
        "bundleVersion": bundle.version,
        "publisherId": bundle.publisher_id,
        "namespace": bundle.namespace,
        "keyFingerprint": bundle.key_fingerprint,
        "publisherControlEpoch": bundle.publisher_control_epoch,
        "bundleArtifactSha256": bundle.artifact_sha256,
        "signedAt": bundle.signed_at,
    })
}

/// 未配置信任根时的安装记录：不假装已验签（`SRC-*` 的来源如实标注）。
fn unverified_fact() -> Value {
    json!({
        "conclusion": "unverified",
        "reason": "trust-root-not-configured",
    })
}

/// 验签事实 → 签名状态（`verified` / `unverified`）：与接受结论分开展示（`SRC-01`）。
fn signature_status_of(signature: &Value) -> &'static str {
    match signature.get("conclusion").and_then(Value::as_str) {
        Some("verified") => "verified",
        _ => "unverified",
    }
}

/// 验签事实 → 接受结论：官方/套件包如实写「发布者已验签」或「未验证」；
/// sideload 的结论由安装记录显式写入「未验证 · 本地检查通过」（`SRC-04`）。
fn conclusion_for_signature(signature: &Value) -> String {
    match signature.get("conclusion").and_then(Value::as_str) {
        Some("verified") if signature.get("via").and_then(Value::as_str) == Some("bundle") => {
            "套件验签通过（继承）".to_string()
        }
        Some("verified") => "发布者已验签".to_string(),
        _ => "未验证".to_string(),
    }
}

/// sideload 高风险能力清单（ADR 0070）：联网 / 导出到外部位置权限、后台任务、支付能力、
/// 控制台槽位或桥接接口——安装前必须在开发者模式下逐项确认。
fn sideload_risks(manifest: &Manifest) -> Vec<SideloadRiskView> {
    let mut risks = Vec::new();
    for perm in &manifest.permissions {
        if perm.id == "network" || perm.id == "export-external" {
            risks.push(SideloadRiskView {
                id: perm.id.clone(),
                label: if perm.id == "network" {
                    "联网权限".into()
                } else {
                    "导出到外部位置权限".into()
                },
                why: perm.why.clone(),
            });
        }
    }
    if !manifest.background_jobs.is_empty() {
        let ids = manifest
            .background_jobs
            .iter()
            .map(|job| job.id.clone())
            .collect::<Vec<_>>()
            .join("、");
        risks.push(SideloadRiskView {
            id: "background-jobs".into(),
            label: "后台任务".into(),
            why: format!("声明了后台任务：{ids}（可持续运行并消耗资源）"),
        });
    }
    if manifest.console.is_some()
        || !manifest.console_apis.is_empty()
        || manifest
            .provides
            .iter()
            .any(|role| role == "console-section")
    {
        let apis = manifest.console_apis.join("、");
        risks.push(SideloadRiskView {
            id: "console-slot".into(),
            label: "控制台槽位/桥接接口".into(),
            why: if apis.is_empty() {
                "向宿主控制台注入槽位（控制台写槽位）".into()
            } else {
                format!("向宿主控制台注入槽位并调用桥接接口：{apis}")
            },
        });
    }
    risks
}

/// sideload 安装时写入 `plugin.installed` 的来源元数据（`SRC-01`）。
struct SideloadOrigin {
    path: String,
    artifact_sha256: String,
    conclusion: String,
    signature_status: String,
    publisher: Option<String>,
    developer_mode: bool,
    high_risk_confirmed: Vec<String>,
}

/// 安装 / 更新的信任策略（`SRC-05`）：
/// - 下架只约束官方 / 商城来源（sideload / 自创不消费下架表，仅消费安全公告）；
/// - `critical` 安全公告阻止安装 / 更新；`warn` / `info` 只展示。
fn check_install_policy(
    registry: Option<&PublisherRegistry>,
    id: &str,
    version: &str,
    artifact_sha256: Option<&str>,
    source_type: &str,
) -> Result<(), KernelError> {
    let Some(registry) = registry else {
        return Ok(());
    };
    if matches!(source_type, "official" | "market") {
        if let Some(entry) = registry.active_delist(id, version, artifact_sha256) {
            return Err(KernelError::coded(
                "plugin.delisted",
                format!(
                    "插件 {id} v{version} 已被平台下架（{}，{}）：{}；不阻止已安装数据保留，但不能安装 / 更新 / 运行",
                    entry.at, id, entry.reason
                ),
            ));
        }
    }
    if let Some(advisory) = registry
        .advisories_for(id, version, artifact_sha256)
        .into_iter()
        .find(|item| item.severity == "critical")
    {
        return Err(KernelError::coded(
            "advisory.blocked",
            format!(
                "安全公告（critical）：{} —— {}（{id} v{version}，{}）",
                advisory.title, advisory.message, advisory.at
            ),
        ));
    }
    Ok(())
}

/// 入口运行前的策略检查（打开面板 / 运行引擎 / 运行应用）：与安装策略一致。
fn check_runtime_policy(
    registry: Option<&PublisherRegistry>,
    id: &str,
    version: &str,
    artifact_sha256: Option<&str>,
    source_type: &str,
    action: &str,
) -> Result<(), KernelError> {
    let Some(registry) = registry else {
        return Ok(());
    };
    if matches!(source_type, "official" | "market") {
        if let Some(entry) = registry.active_delist(id, version, artifact_sha256) {
            return Err(KernelError::coded(
                "plugin.delisted",
                format!(
                    "插件 {id} v{version} 已被平台下架（{}）：{}，不能{action}",
                    entry.at, entry.reason
                ),
            ));
        }
    }
    if let Some(advisory) = registry
        .advisories_for(id, version, artifact_sha256)
        .into_iter()
        .find(|item| item.severity == "critical")
    {
        return Err(KernelError::coded(
            "advisory.blocked",
            format!(
                "安全公告（critical）：{} —— {}，插件 {id} v{version} 暂不能{action}",
                advisory.title, advisory.message
            ),
        ));
    }
    Ok(())
}

fn advisory_view(advisory: &crate::publisher::Advisory) -> AdvisoryView {
    AdvisoryView {
        id: advisory.id.clone(),
        title: advisory.title.clone(),
        message: advisory.message.clone(),
        severity: advisory.severity.clone(),
        at: advisory.at.clone(),
        version: advisory.version.clone(),
        artifact_sha256: advisory.artifact_sha256.clone(),
        url: advisory.url.clone(),
    }
}

fn delist_view(entry: &crate::publisher::DelistEntry) -> DelistView {
    DelistView {
        id: entry.id.clone(),
        version: entry.version.clone(),
        artifact_sha256: entry.artifact_sha256.clone(),
        reason: entry.reason.clone(),
        at: entry.at.clone(),
    }
}

fn evaluation_view(record: &crate::publisher::EvaluationRecord) -> EvaluationView {
    let outdated = record.standard_version != crate::acceptance::STANDARD_VERSION
        || record
            .expires_at
            .as_deref()
            .map(|expires| expires < crate::publisher::utc_today().as_str())
            .unwrap_or(false);
    EvaluationView {
        id: record.id.clone(),
        version: record.version.clone(),
        artifact_sha256: record.artifact_sha256.clone(),
        standard_version: record.standard_version.clone(),
        checker: record.checker.clone(),
        result: record.result.clone(),
        conclusion: record.conclusion.clone(),
        evaluator: record.evaluator.clone(),
        evaluated_at: record.evaluated_at.clone(),
        expires_at: record.expires_at.clone(),
        notes: record.notes.clone(),
        outdated,
    }
}

fn normalize_plugin_event_payload(payload: &Value) -> Result<(Value, String, u64), KernelError> {
    if !payload.is_object() {
        return Err(KernelError::coded(
            "event.payload",
            "事件载荷必须是 JSON 对象",
        ));
    }
    let bytes = serde_json::to_vec(payload)?;
    if bytes.len() > MAX_PLUGIN_EVENT_PAYLOAD_BYTES {
        return Err(KernelError::coded(
            "event.payload",
            format!("事件载荷不能超过 {MAX_PLUGIN_EVENT_PAYLOAD_BYTES} 字节"),
        ));
    }
    let sha = crate::digest::content_sha256_hex(&bytes);
    Ok((payload.clone(), sha, bytes.len() as u64))
}

fn host_advert_matches(fact: &Fact, host: &HostProfile) -> bool {
    fact.payload.get("host").and_then(Value::as_str) == Some(host.name.as_str())
        && fact.payload.get("version").and_then(Value::as_str) == Some(host.version.as_str())
        && fact
            .payload
            .get("capabilities")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<BTreeSet<_>>()
                    == host.capabilities
            })
            .unwrap_or(false)
        && fact
            .payload
            .get("components")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
                    == host.components
            })
            .unwrap_or(false)
        && fact
            .payload
            .get("defaultPlugins")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
                    == host.default_plugins
            })
            .unwrap_or(host.default_plugins.is_empty())
}

impl Kernel {
    pub fn new(
        data_dir: PathBuf,
        sources_dir: PathBuf,
        host: HostProfile,
    ) -> Result<Self, KernelError> {
        let mut kernel = Self::open_projection(data_dir, sources_dir, host)?;
        kernel.ensure_host_advertisement()?;
        Ok(kernel)
    }

    /// 只读投影构造（跨进程事件分发等只读场景）：打开并校验事件日志与状态版本，
    /// 但不追加宿主能力声明等任何事实；调用方不得执行会写事实的操作
    /// （事件分发配合 `run_app_with(..., record_facts = false)` 使用）。
    pub fn open_read_only(
        data_dir: PathBuf,
        sources_dir: PathBuf,
        host: HostProfile,
    ) -> Result<Self, KernelError> {
        Self::open_projection(data_dir, sources_dir, host)
    }

    fn open_projection(
        data_dir: PathBuf,
        sources_dir: PathBuf,
        host: HostProfile,
    ) -> Result<Self, KernelError> {
        let log = EventLog::open(&data_dir)?;
        // 降级保护：数据状态版本高于当前程序支持的版本时拒绝打开，避免旧程序静默忽略新事实。
        if let Some(version) = data_state_version(log.facts()) {
            if version > STATE_VERSION {
                return Err(KernelError::coded(
                    "state.newer-than-program",
                    format!(
                        "数据状态版本 v{version} 高于当前程序支持的 v{STATE_VERSION}，已拒绝打开以避免破坏数据；请升级程序或使用匹配版本"
                    ),
                ));
            }
        }
        let bundles_dir = sources_dir
            .parent()
            .map(|parent| parent.join("bundles"))
            .unwrap_or_else(|| sources_dir.join("bundles"));
        Ok(Self {
            data_dir,
            sources_dir,
            bundles_dir,
            log,
            host,
            projection_cache: RefCell::new(None),
            unlocked_vmk: None,
            publisher_registry: None,
            publisher_registry_path: None,
            registry_sync_url: None,
            registry_sync_interval_ms: None,
            registry_envelope_path: None,
            registry_sync_runtime: crate::registry_sync::RegistrySyncRuntime::default(),
            sync_outbox: crate::sync::LocalOutboxTransport::new(),
            data_only_recovered: false,
            restored_sync_guard: false,
            app_run_extension: None,
            backup_domains: Vec::new(),
            state_audits: Vec::new(),
            identity_signer: None,
        })
    }

    /// 注入应用运行扩展（ADR 0116）：宿主在构造 `Kernel` 时显式注册产品扩展。
    pub fn with_app_run_extension(mut self, extension: Arc<dyn AppRunExtension>) -> Self {
        self.app_run_extension = Some(extension);
        self
    }

    /// 注入备份域扩展（ADR 0116）：宿主在构造 `Kernel` 时显式注册产品域。
    pub fn with_backup_domain(mut self, domain: Arc<dyn BackupDomain>) -> Self {
        self.backup_domains.push(domain);
        self
    }

    /// 批量注入备份域扩展。
    pub fn with_backup_domains(mut self, domains: Vec<Arc<dyn BackupDomain>>) -> Self {
        self.backup_domains.extend(domains);
        self
    }

    /// 注入状态审计扩展（ADR 0116）：宿主在构造 `Kernel` 时显式注册产品域检查。
    pub fn with_state_audit(mut self, audit: Arc<dyn StateAudit>) -> Self {
        self.state_audits.push(audit);
        self
    }

    /// 批量注入状态审计扩展。
    pub fn with_state_audits(mut self, audits: Vec<Arc<dyn StateAudit>>) -> Self {
        self.state_audits.extend(audits);
        self
    }

    /// 注入柜根身份签名服务（ADR 0116）：宿主在构造 `Kernel` 时显式注册产品域身份实现。
    pub fn with_identity_signer(mut self, signer: Arc<dyn IdentitySigner>) -> Self {
        self.identity_signer = Some(signer);
        self
    }

    /// 启动/恢复后确保当前宿主能力声明已写入最新事实（幂等；ADR 0084 / 0095）。
    fn ensure_host_advertisement(&mut self) -> Result<(), KernelError> {
        let advertised = self
            .log
            .facts()
            .iter()
            .rev()
            .find(|f| f.kind == "host.capabilities.advertised")
            .map(|f| host_advert_matches(f, &self.host))
            .unwrap_or(false);
        if !advertised {
            self.log.append(
                "host.capabilities.advertised",
                "host",
                json!({
                    "host": self.host.name,
                    "version": self.host.version,
                    "capabilities": self.host.capabilities.iter().cloned().collect::<Vec<_>>(),
                    "components": self.host.components,
                    "defaultPlugins": self.host.default_plugins,
                }),
            )?;
        }
        Ok(())
    }

    /// 配置发布者信任根（已在内存中的注册表）：此后安装与套件应用都先验签。
    pub fn with_publisher_registry(mut self, registry: PublisherRegistry) -> Self {
        self.publisher_registry = Some(registry);
        self
    }

    /// 从文件加载发布者信任根：文件缺失或校验失败时直接报错（不静默退化为不验签）。
    pub fn with_publisher_registry_file(mut self, path: &Path) -> Result<Self, KernelError> {
        let loaded = PublisherRegistry::load(path).map_err(|e| {
            KernelError::coded(
                "publisher.registry-invalid",
                format!("发布者注册表不合法（{}）：{e}", path.display()),
            )
        })?;
        let registry = loaded.ok_or_else(|| {
            KernelError::coded(
                "publisher.registry-missing",
                format!("找不到发布者注册表：{}", path.display()),
            )
        })?;
        self.publisher_registry = Some(registry);
        self.publisher_registry_path = Some(path.to_path_buf());
        Ok(self)
    }

    /// 当前信任根是否已配置（未配置 = 安装按未验证放行）。
    /// 文件型注册表返回初次加载的引用；需要热刷新请走 `current_registry()`。
    pub fn publisher_registry(&self) -> Option<&PublisherRegistry> {
        self.publisher_registry.as_ref()
    }

    /// 读取当前有效注册表（ADR 0071）：文件型信任根每次按磁盘内容重新加载，
    /// 使新增下架 / 公告 / 发布者密钥撤销无需重启宿主即可生效；文件缺失或非法直接报错（不静默退化）。
    fn current_registry(&self) -> Result<Option<PublisherRegistry>, KernelError> {
        match &self.publisher_registry_path {
            Some(path) => match PublisherRegistry::load(path).map_err(|e| {
                KernelError::coded(
                    "publisher.registry-invalid",
                    format!("发布者注册表不合法（{}）：{e}", path.display()),
                )
            })? {
                Some(registry) => Ok(Some(registry)),
                None => Err(KernelError::coded(
                    "publisher.registry-missing",
                    format!("找不到发布者注册表：{}", path.display()),
                )),
            },
            None => Ok(self.publisher_registry.clone()),
        }
    }

    /// 配置注册表自动同步（ADR 0075）：仅在宿主启动时显式配置；`url` 为空则关闭。
    /// 间隔为毫秒，clamp 100..=86_400_000（默认 6 小时）。
    pub fn configure_registry_sync(&mut self, url: Option<&str>, interval_ms: Option<u64>) {
        match url.map(str::trim).filter(|value| !value.is_empty()) {
            Some(url) => {
                self.registry_sync_url = Some(url.to_string());
                self.registry_sync_interval_ms =
                    Some(interval_ms.unwrap_or(21_600_000).clamp(100, 86_400_000));
            }
            None => {
                self.registry_sync_url = None;
                self.registry_sync_interval_ms = None;
            }
        }
    }

    /// 链式配置：启动宿主时设置自动同步地址与间隔（毫秒，缺省 6 小时）。
    pub fn with_registry_sync(mut self, url: &str, interval_ms: Option<u64>) -> Self {
        self.configure_registry_sync(Some(url), interval_ms);
        self
    }

    /// 配置随宿主对外提供的注册表签名信封文件（`GET /api/registry/envelope` 只读分发）。
    pub fn with_registry_envelope_file(mut self, path: PathBuf) -> Self {
        self.registry_envelope_path = Some(path);
        self
    }

    /// 当前自动同步配置（URL + 间隔）；未配置返回 `None`（宿主据此启动后台定时任务）。
    pub fn registry_sync_config(&self) -> Option<(String, u64)> {
        self.registry_sync_url.as_ref().map(|url| {
            (
                url.clone(),
                self.registry_sync_interval_ms.unwrap_or(21_600_000),
            )
        })
    }

    /// 读取待分发的注册表签名信封（只做结构 / 摘要校验，不落盘、不写事实）。
    pub fn registry_envelope_document(&self) -> Result<Value, KernelError> {
        let path = self.registry_envelope_path.clone().ok_or_else(|| {
            KernelError::coded(
                "registry.envelope-unavailable",
                "未配置注册表信封发布文件（--registry-envelope / HIVEPOST_REGISTRY_ENVELOPE）",
            )
        })?;
        let envelope = crate::registry_sync::RegistryEnvelope::load(&path)
            .map_err(|e| {
                let message = match &e {
                    KernelError::Coded { message, .. } => message.clone(),
                    other => other.to_string(),
                };
                KernelError::coded("registry.envelope-invalid", message)
            })?
            .ok_or_else(|| {
                KernelError::coded(
                    "registry.envelope-unavailable",
                    format!("注册表信封文件不存在：{}", path.display()),
                )
            })?;
        envelope.to_json_value()
    }

    /// 注册表同步状态（配置 + 最近尝试 / 成功 / 错误 / 结果 + 最近写入事实的摘要）。
    pub fn registry_sync_status(&self) -> crate::registry_sync::RegistrySyncStatusView {
        let last_synced_sha256 = self
            .log
            .facts()
            .iter()
            .rev()
            .find(|fact| fact.kind == "registry.synced" || fact.kind == "registry.anchor.adopted")
            .and_then(|fact| fact.payload.get("sha256"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let runtime = &self.registry_sync_runtime;
        crate::registry_sync::RegistrySyncStatusView {
            configured: self.publisher_registry_path.is_some(),
            auto_sync: self.registry_sync_url.is_some(),
            url: self
                .registry_sync_url
                .as_deref()
                .map(crate::registry_sync::sanitize_url),
            interval_ms: self.registry_sync_interval_ms,
            last_attempt_at_ms: runtime.last_attempt_at_ms,
            last_success_at_ms: runtime.last_success_at_ms,
            last_error: runtime.last_error.clone(),
            last_error_code: runtime.last_error_code.clone(),
            last_outcome: runtime.last_outcome.clone(),
            last_synced_sha256,
        }
    }

    /// 宿主网络层（如 Electron 主进程）拉取失败时登记最近错误（不写事实、不改信任根）。
    pub fn note_registry_sync_failure(&mut self, code: Option<&str>, message: &str) {
        self.registry_sync_runtime
            .mark_error(code.filter(|value| !value.is_empty()), message.trim());
    }

    fn apply_registry_envelope_inner(
        &mut self,
        raw: &str,
        source: &str,
    ) -> Result<crate::registry_sync::RegistrySyncOutcome, KernelError> {
        let value: Value = serde_json::from_str(raw).map_err(|e| {
            KernelError::coded(
                "registry.envelope-invalid",
                format!("同步响应不是合法 JSON：{e}"),
            )
        })?;
        let envelope: crate::registry_sync::RegistryEnvelope = serde_json::from_value(value)
            .map_err(|e| {
                KernelError::coded(
                    "registry.envelope-invalid",
                    format!("同步响应不是合法的注册表签名信封（自动同步拒收未签名快照）：{e}"),
                )
            })?;
        let registry_path = self.publisher_registry_path.clone().ok_or_else(|| {
            KernelError::coded(
                "registry.sync-no-trust-root",
                "未配置文件型发布者注册表（--publisher-registry / HIVEPOST_PUBLISHER_REGISTRY），无法验签或替换信任根",
            )
        })?;
        let trusted = PublisherRegistry::load(&registry_path)?.ok_or_else(|| {
            KernelError::coded(
                "publisher.registry-missing",
                format!("找不到发布者注册表：{}", registry_path.display()),
            )
        })?;
        let verified = envelope.verify(&trusted)?;
        let previous_sha256 = crate::publisher::registry_sha256(&trusted)?;
        let registry = &envelope.registry;
        let changed = verified.sha256 != previous_sha256;
        if changed {
            registry.save(&registry_path).map_err(|e| {
                KernelError::coded("registry.sync-failed", format!("写入本地注册表失败：{e}"))
            })?;
            self.publisher_registry = Some(registry.clone());
            let source_label = crate::registry_sync::sanitize_url(source);
            self.log.append(
                "registry.synced",
                "host",
                json!({
                    "source": source_label,
                    "sha256": verified.sha256,
                    "previousSha256": previous_sha256,
                    "changed": true,
                    "anchorMigrated": verified.anchor_migrated,
                    "previousKeyFingerprint": verified.previous_key_fingerprint,
                    "publisherId": verified.publisher_id,
                    "keyFingerprint": verified.key_fingerprint,
                    "issuedAt": verified.issued_at,
                    "publishers": registry.publishers.len(),
                    "namespaces": registry.namespaces.len(),
                    "events": registry.events.len(),
                    "delistings": registry.delistings.len(),
                    "advisories": registry.advisories.len(),
                    "evaluations": registry.evaluations.len(),
                }),
            )?;
        }
        Ok(crate::registry_sync::RegistrySyncOutcome {
            changed,
            sha256: verified.sha256,
            previous_sha256,
            publisher_id: verified.publisher_id,
            key_fingerprint: verified.key_fingerprint,
            anchor_migrated: verified.anchor_migrated,
            previous_key_fingerprint: verified.previous_key_fingerprint,
            issued_at: verified.issued_at,
            publishers: registry.publishers.len(),
            namespaces: registry.namespaces.len(),
            events: registry.events.len(),
            delistings: registry.delistings.len(),
            advisories: registry.advisories.len(),
            evaluations: registry.evaluations.len(),
        })
    }

    /// 应用一份注册表签名信封（ADR 0075）：必须由当前信任根 `registrySigner` 的活动公钥签名、
    /// 摘要一致且不回滚；注册表内容有变化时原子替换本地注册表并写 `registry.synced` 事实，
    /// 无变化（摘要相同）时幂等不写事实。任何失败都不改动本地信任根。
    pub fn apply_registry_envelope_json(
        &mut self,
        raw: &str,
        source: &str,
    ) -> Result<crate::registry_sync::RegistrySyncOutcome, KernelError> {
        match self.apply_registry_envelope_inner(raw, source) {
            Ok(outcome) => {
                self.registry_sync_runtime.mark_success(outcome.clone());
                Ok(outcome)
            }
            Err(e) => {
                let code = e.code().unwrap_or("registry.sync-failed");
                let message = match &e {
                    KernelError::Coded { message, .. } => message.clone(),
                    other => other.to_string(),
                };
                self.registry_sync_runtime.mark_error(Some(code), &message);
                Err(e)
            }
        }
    }

    /// 显式换锚（ADR 0076，控制权变更 / 丢钥等信任重置）：人工确认新发布者与公钥指纹后，
    /// 用新注册表自身活动公钥验签并原子替换本地信任根、写 `registry.anchor.adopted` 事实
    /// （记录前后锚指纹 / 控制权代次 / 原因）；不改动插件文件、授权与数据。
    fn adopt_registry_envelope_inner(
        &mut self,
        raw: &str,
        publisher_id: &str,
        expected_fingerprint: &str,
        reason: &str,
    ) -> Result<crate::registry_sync::RegistrySyncOutcome, KernelError> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(KernelError::coded(
                "registry.anchor-invalid",
                "显式换锚必须写明原因（说明为何更新信任锚）",
            ));
        }
        if reason.chars().count() > 200 {
            return Err(KernelError::coded(
                "registry.anchor-invalid",
                "显式换锚原因过长（最多 200 字符）",
            ));
        }
        let value: Value = serde_json::from_str(raw).map_err(|e| {
            KernelError::coded(
                "registry.envelope-invalid",
                format!("同步响应不是合法 JSON：{e}"),
            )
        })?;
        let envelope: crate::registry_sync::RegistryEnvelope = serde_json::from_value(value)
            .map_err(|e| {
                KernelError::coded(
                    "registry.envelope-invalid",
                    format!("同步响应不是合法的注册表签名信封：{e}"),
                )
            })?;
        let registry_path = self.publisher_registry_path.clone().ok_or_else(|| {
            KernelError::coded(
                "registry.sync-no-trust-root",
                "未配置文件型发布者注册表（--publisher-registry / HIVEPOST_PUBLISHER_REGISTRY），无法换锚",
            )
        })?;
        let previous = PublisherRegistry::load(&registry_path)?;
        let previous_sha256 = match &previous {
            Some(registry) => crate::publisher::registry_sha256(registry)?,
            None => String::new(),
        };
        let previous_signer = previous
            .as_ref()
            .and_then(|registry| registry.registry_signer.clone());
        let previous_key = previous.as_ref().and_then(|registry| {
            registry.registry_signer.as_deref().and_then(|signer| {
                registry
                    .publishers
                    .get(signer)
                    .and_then(|record| record.keys.iter().find(|key| key.status == "active"))
                    .map(|key| key.fingerprint.clone())
            })
        });
        let verified = envelope.verify_explicit_anchor(publisher_id, expected_fingerprint)?;
        let registry = &envelope.registry;
        registry.save(&registry_path).map_err(|e| {
            KernelError::coded("registry.sync-failed", format!("写入本地注册表失败：{e}"))
        })?;
        self.publisher_registry = Some(registry.clone());
        let control_epoch = registry
            .publishers
            .get(&verified.publisher_id)
            .map(|record| record.control_epoch);
        let previous_control_epoch = previous
            .as_ref()
            .and_then(|trusted| trusted.publishers.get(&verified.publisher_id))
            .map(|record| record.control_epoch);
        self.log.append(
            "registry.anchor.adopted",
            "host",
            json!({
                "source": "explicit-pin",
                "sha256": verified.sha256,
                "previousSha256": previous_sha256,
                "previousPublisherId": previous_signer,
                "previousKeyFingerprint": previous_key,
                "publisherId": verified.publisher_id,
                "keyFingerprint": verified.key_fingerprint,
                "previousControlEpoch": previous_control_epoch,
                "controlEpoch": control_epoch,
                "issuedAt": verified.issued_at,
                "reason": reason,
                "publishers": registry.publishers.len(),
                "namespaces": registry.namespaces.len(),
                "events": registry.events.len(),
                "delistings": registry.delistings.len(),
                "advisories": registry.advisories.len(),
                "evaluations": registry.evaluations.len(),
            }),
        )?;
        Ok(crate::registry_sync::RegistrySyncOutcome {
            changed: true,
            sha256: verified.sha256,
            previous_sha256,
            publisher_id: verified.publisher_id,
            key_fingerprint: verified.key_fingerprint,
            anchor_migrated: false,
            previous_key_fingerprint: None,
            issued_at: verified.issued_at,
            publishers: registry.publishers.len(),
            namespaces: registry.namespaces.len(),
            events: registry.events.len(),
            delistings: registry.delistings.len(),
            advisories: registry.advisories.len(),
            evaluations: registry.evaluations.len(),
        })
    }

    /// 显式换锚入口（信封原文）：校验人工确认的发布者与公钥指纹后原子替换本地信任根；
    /// 任何失败不改动信任根、不写事实，并登记运行时错误。
    pub fn adopt_registry_envelope_json(
        &mut self,
        raw: &str,
        publisher_id: &str,
        expected_fingerprint: &str,
        reason: &str,
    ) -> Result<crate::registry_sync::RegistrySyncOutcome, KernelError> {
        match self.adopt_registry_envelope_inner(raw, publisher_id, expected_fingerprint, reason) {
            Ok(outcome) => {
                self.registry_sync_runtime.mark_success(outcome.clone());
                Ok(outcome)
            }
            Err(e) => {
                let code = e.code().unwrap_or("registry.sync-failed");
                let message = match &e {
                    KernelError::Coded { message, .. } => message.clone(),
                    other => other.to_string(),
                };
                self.registry_sync_runtime.mark_error(Some(code), &message);
                Err(e)
            }
        }
    }

    /// 从已配置的自动同步地址拉取信封并显式换锚（控制台「受控换锚」/ HTTP 接口用）。
    pub fn adopt_registry_anchor_from_url(
        &mut self,
        publisher_id: &str,
        expected_fingerprint: &str,
        reason: &str,
        timeout_ms: Option<u64>,
    ) -> Result<crate::registry_sync::RegistrySyncOutcome, KernelError> {
        let target = self.registry_sync_url.clone().ok_or_else(|| {
            let error = KernelError::coded(
                "registry.sync-unconfigured",
                "未配置自动同步地址（--registry-sync-url / HIVEPOST_REGISTRY_SYNC_URL），无法拉取换锚信封",
            );
            self.registry_sync_runtime.mark_error(
                Some("registry.sync-unconfigured"),
                "未配置自动同步地址（--registry-sync-url / HIVEPOST_REGISTRY_SYNC_URL）",
            );
            error
        })?;
        let raw = match crate::registry_sync::fetch_registry_envelope(&target, timeout_ms) {
            Ok(raw) => raw,
            Err(e) => {
                let code = e.code().unwrap_or("registry.sync-failed");
                let message = match &e {
                    KernelError::Coded { message, .. } => message.clone(),
                    other => other.to_string(),
                };
                self.registry_sync_runtime.mark_error(Some(code), &message);
                return Err(e);
            }
        };
        self.adopt_registry_envelope_json(&raw, publisher_id, expected_fingerprint, reason)
    }

    /// 从 URL 拉取签名信封并应用：`url` 缺省用启动配置的自动同步地址；
    /// 先做 HTTP 层校验（仅 200、禁重定向、≤8 MiB、超时），再走 `apply_registry_envelope_json`。
    pub fn sync_registry_from_url(
        &mut self,
        url: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<crate::registry_sync::RegistrySyncOutcome, KernelError> {
        let target = url
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .or_else(|| self.registry_sync_url.clone());
        let Some(target) = target else {
            let error = KernelError::coded(
                "registry.sync-unconfigured",
                "未配置自动同步地址（--registry-sync-url / HIVEPOST_REGISTRY_SYNC_URL）",
            );
            self.registry_sync_runtime.mark_error(
                Some("registry.sync-unconfigured"),
                "未配置自动同步地址（--registry-sync-url / HIVEPOST_REGISTRY_SYNC_URL）",
            );
            return Err(error);
        };
        let raw = match crate::registry_sync::fetch_registry_envelope(&target, timeout_ms) {
            Ok(raw) => raw,
            Err(e) => {
                let code = e.code().unwrap_or("registry.sync-failed");
                let message = match &e {
                    KernelError::Coded { message, .. } => message.clone(),
                    other => other.to_string(),
                };
                self.registry_sync_runtime.mark_error(Some(code), &message);
                return Err(e);
            }
        };
        self.apply_registry_envelope_json(&raw, &target)
    }

    fn data_state_version(&self) -> Option<u64> {
        data_state_version(self.log.facts())
    }

    /// 当前宿主默认插件里，尚未被历史默认引导 / 对齐记录覆盖的新增项（升级时补齐用）。
    fn pending_new_default_plugins(&self) -> Vec<String> {
        let known: Option<Vec<String>> = self.log.facts().iter().rev().find_map(|fact| {
            if fact.kind == "host.defaults.bootstrapped" || fact.kind == DEFAULTS_RECONCILED_FACT {
                fact.payload
                    .get("defaultPlugins")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
            } else {
                None
            }
        });
        match known {
            Some(list) => self
                .host
                .default_plugins
                .iter()
                .filter(|id| !list.contains(id))
                .cloned()
                .collect(),
            None => Vec::new(),
        }
    }

    fn plan_alignment_steps(&self) -> Vec<String> {
        let current = self.data_state_version();
        if current == Some(STATE_VERSION) {
            return Vec::new();
        }
        let mut steps = Vec::new();
        if !self.pending_new_default_plugins().is_empty() {
            steps.push("reconcile-default-plugins".to_string());
        }
        steps.push("record-state-version".to_string());
        steps
    }

    /// 升级对齐时补齐新版本新增的默认插件（只处理「上次引导/对齐之后新增的 id」，
    /// 用户主动卸载或停用过的旧默认插件不会被装回）。
    fn reconcile_new_default_plugins(&mut self) -> Result<(), KernelError> {
        let new_ids = self.pending_new_default_plugins();
        if new_ids.is_empty() {
            return Ok(());
        }
        let mut installed: Vec<String> = Vec::new();
        let mut enabled: Vec<String> = Vec::new();
        let mut skipped: Vec<Value> = Vec::new();
        for source_id in &new_ids {
            if !is_valid_plugin_id(source_id) {
                skipped.push(json!({
                    "sourceId": source_id,
                    "stage": "source",
                    "error": "非法插件包来源",
                }));
                continue;
            }
            let manifest_path = self.sources_dir.join(source_id).join("plugin.json");
            if !manifest_path.is_file() {
                skipped.push(json!({
                    "sourceId": source_id,
                    "stage": "source",
                    "error": "发行版 plugins 目录里找不到插件包",
                }));
                continue;
            }
            let manifest = match Manifest::from_file(&manifest_path) {
                Ok(manifest) => manifest,
                Err(e) => {
                    skipped.push(json!({
                        "sourceId": source_id,
                        "stage": "source",
                        "error": e.to_string(),
                    }));
                    continue;
                }
            };
            let projected = self.project()?;
            if !projected.plugins.contains_key(&manifest.id) {
                if let Err(e) = self.install(source_id) {
                    skipped.push(json!({
                        "sourceId": source_id,
                        "pluginId": manifest.id,
                        "stage": "install",
                        "error": e.to_string(),
                    }));
                    continue;
                }
                installed.push(manifest.id.clone());
            }
            let already_enabled = self
                .project()?
                .plugins
                .get(&manifest.id)
                .map(|plugin| plugin.enabled)
                .unwrap_or(false);
            if !already_enabled {
                match self.enable(&manifest.id) {
                    Ok(()) => enabled.push(manifest.id.clone()),
                    Err(e) => skipped.push(json!({
                        "sourceId": source_id,
                        "pluginId": manifest.id,
                        "stage": "enable",
                        "error": e.to_string(),
                    })),
                }
            }
        }
        self.log.append(
            DEFAULTS_RECONCILED_FACT,
            "host",
            json!({
                "defaultPlugins": self.host.default_plugins,
                "added": new_ids,
                "installed": installed,
                "enabled": enabled,
                "skipped": skipped,
            }),
        )?;
        Ok(())
    }

    /// 版本升级对齐（幂等）：当前状态版本与程序一致时什么都不做；
    /// 否则按序执行对齐步骤（补齐新增默认插件等）并追加 `host.state.aligned` 事实。
    pub fn align_state(&mut self) -> Result<Vec<String>, KernelError> {
        let current = self.data_state_version();
        if let Some(version) = current {
            if version > STATE_VERSION {
                return Err(KernelError::coded(
                    "state.newer-than-program",
                    format!(
                        "数据状态版本 v{version} 高于当前程序支持的 v{STATE_VERSION}，已拒绝对齐以避免破坏数据"
                    ),
                ));
            }
        }
        if current == Some(STATE_VERSION) {
            return Ok(Vec::new());
        }
        let mut steps = Vec::new();
        if !self.pending_new_default_plugins().is_empty() {
            self.reconcile_new_default_plugins()?;
            steps.push("reconcile-default-plugins".to_string());
        }
        let fresh = current.is_none();
        steps.push("record-state-version".to_string());
        self.log.append(
            STATE_ALIGNED_FACT,
            "host",
            json!({
                "fromVersion": current.unwrap_or(0),
                "toVersion": STATE_VERSION,
                "fresh": fresh,
                "steps": steps,
            }),
        )?;
        Ok(steps)
    }

    /// 状态自检（dry-run，只读）：投影能否重建、是否需要升级对齐、有无孤儿目录或安装文件不一致。
    pub fn check_state(&self) -> StateCheckReport {
        let data_version = self.data_state_version();
        let alignment_steps = self.plan_alignment_steps();
        let mut issues: Vec<StateIssue> = Vec::new();
        match self.build_projection() {
            Ok(projected) => {
                // 孤儿暂存目录：没有对应的待确认更新记录（多半是中断的更新），可安全清理。
                let pending_root = self.data_dir.join("plugins-pending");
                if let Ok(entries) = fs::read_dir(&pending_root) {
                    let mut ids: Vec<String> = entries
                        .flatten()
                        .filter(|entry| entry.file_type().map(|t| t.is_dir()).unwrap_or(false))
                        .filter_map(|entry| entry.file_name().into_string().ok())
                        .collect();
                    ids.sort();
                    for id in ids {
                        if !projected.pending_updates.contains_key(&id) {
                            issues.push(StateIssue {
                                code: "orphan-pending-dir".to_string(),
                                severity: "warn".to_string(),
                                repairable: true,
                                detail: format!(
                                    "暂存更新目录 {id} 没有对应的待确认记录（可能是中断的更新）"
                                ),
                                target: Some(id),
                            });
                        }
                    }
                }
                // 未记录的插件目录：不自动删除，交人工核对。
                let plugins_root = self.data_dir.join("plugins");
                if let Ok(entries) = fs::read_dir(&plugins_root) {
                    let mut ids: Vec<String> = entries
                        .flatten()
                        .filter(|entry| entry.file_type().map(|t| t.is_dir()).unwrap_or(false))
                        .filter_map(|entry| entry.file_name().into_string().ok())
                        .collect();
                    ids.sort();
                    for id in ids {
                        if id.starts_with('.') {
                            continue;
                        }
                        if !projected.plugins.contains_key(&id) {
                            issues.push(StateIssue {
                                code: "orphan-plugin-dir".to_string(),
                                severity: "warn".to_string(),
                                repairable: false,
                                detail: format!(
                                    "插件目录 {id} 未被事实日志记录（可能来自中断操作），请人工核对后处理"
                                ),
                                target: Some(id),
                            });
                        }
                    }
                }
                // 安装文件摘要核对：与 plugin.installed / plugin.updated 记录的摘要比对。
                for plugin in projected.plugins.values() {
                    if let Err(e) = self.verify_installed_files(plugin) {
                        issues.push(StateIssue {
                            code: "installed-files-mismatch".to_string(),
                            severity: "error".to_string(),
                            repairable: false,
                            detail: format!(
                                "插件 {} 的安装文件与安装记录不一致：{e}",
                                plugin.manifest.id
                            ),
                            target: Some(plugin.manifest.id.clone()),
                        });
                    }
                }
            }
            Err(e) => issues.push(StateIssue {
                code: "projection-rebuild-failed".to_string(),
                severity: "error".to_string(),
                repairable: false,
                detail: format!("状态无法从事实日志重建：{e}"),
                target: None,
            }),
        }
        for audit in &self.state_audits {
            issues.extend(audit.check(&self.data_dir, self.log.facts()));
        }
        let status = match data_version {
            Some(version) if version > STATE_VERSION => "newer-than-program",
            Some(version) if version == STATE_VERSION && issues.is_empty() => "ok",
            Some(version) if version == STATE_VERSION => "issues",
            _ => "needs-align",
        };
        StateCheckReport {
            state_version: STATE_VERSION,
            data_version,
            status: status.to_string(),
            alignment_steps,
            issues,
        }
    }

    /// 修复重建：默认 dry-run 返回可自动执行的修复项；`apply=true` 时只执行安全修复
    /// （清理孤儿暂存目录、重建派生状态），并追加 `host.state.repaired` 事实；用户数据不动。
    pub fn repair_state(&mut self, apply: bool) -> Result<StateRepairReport, KernelError> {
        let check = self.check_state();
        let mut planned: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        let mut clean_targets: Vec<String> = Vec::new();
        for issue in &check.issues {
            if issue.repairable && issue.code == "orphan-pending-dir" {
                if let Some(target) = &issue.target {
                    planned.push(format!("清理孤儿暂存目录：{target}"));
                    clean_targets.push(target.clone());
                }
            } else {
                let prefix = issue
                    .target
                    .as_deref()
                    .map(|target| format!("【{target}】"))
                    .unwrap_or_default();
                skipped.push(format!("{prefix}{}：{}", issue.code, issue.detail));
            }
        }
        if !apply {
            return Ok(StateRepairReport {
                applied: false,
                actions: planned,
                skipped,
            });
        }
        let mut actions: Vec<String> = Vec::new();
        for target in clean_targets {
            let dir = self.data_dir.join("plugins-pending").join(&target);
            if dir.exists() {
                fs::remove_dir_all(&dir)?;
                actions.push(format!("已清理孤儿暂存目录：{target}"));
            }
        }
        let remaining: Vec<String> = self
            .check_state()
            .issues
            .iter()
            .filter(|issue| !issue.repairable)
            .map(|issue| {
                let prefix = issue
                    .target
                    .as_deref()
                    .map(|target| format!("【{target}】"))
                    .unwrap_or_default();
                format!("{prefix}{}：{}", issue.code, issue.detail)
            })
            .collect();
        if !actions.is_empty() {
            self.log.append(
                STATE_REPAIRED_FACT,
                "host",
                json!({ "actions": actions, "remaining": remaining }),
            )?;
        }
        Ok(StateRepairReport {
            applied: true,
            actions,
            skipped: remaining,
        })
    }

    pub fn host_info(&self) -> HostInfo {
        HostInfo {
            name: self.host.name.clone(),
            version: self.host.version.clone(),
            capabilities: self.host.capabilities.iter().cloned().collect(),
            components: self.host.components.clone(),
            network_available: self.host.network_available,
            default_plugins: self.host.default_plugins.clone(),
        }
    }

    /// 首次启动引导：按宿主声明的默认插件清单，从发行版 plugins/ 目录安装并启用一次。
    /// 引导只发生一次（写 `host.defaults.bootstrapped` 标记事实）；之后用户卸载或停用
    /// 不会被自动装回，重装走普通的「可用插件包」安装。
    pub fn bootstrap_default_plugins(&mut self) -> Result<Vec<String>, KernelError> {
        const MARKER: &str = "host.defaults.bootstrapped";
        if self.log.facts().iter().any(|f| f.kind == MARKER) {
            return Ok(Vec::new());
        }
        let defaults = self.host.default_plugins.clone();
        if defaults.is_empty() {
            return Ok(Vec::new());
        }
        let mut installed: Vec<String> = Vec::new();
        let mut enabled: Vec<String> = Vec::new();
        let mut skipped: Vec<Value> = Vec::new();
        for source_id in &defaults {
            if !is_valid_plugin_id(source_id) {
                skipped.push(json!({
                    "sourceId": source_id,
                    "stage": "source",
                    "error": "非法插件包来源",
                }));
                continue;
            }
            let manifest_path = self.sources_dir.join(source_id).join("plugin.json");
            if !manifest_path.is_file() {
                skipped.push(json!({
                    "sourceId": source_id,
                    "stage": "source",
                    "error": "发行版 plugins 目录里找不到插件包",
                }));
                continue;
            }
            let manifest = match Manifest::from_file(&manifest_path) {
                Ok(manifest) => manifest,
                Err(e) => {
                    skipped.push(json!({
                        "sourceId": source_id,
                        "stage": "source",
                        "error": e.to_string(),
                    }));
                    continue;
                }
            };
            let projected = self.project()?;
            if !projected.plugins.contains_key(&manifest.id) {
                if let Err(e) = self.install(source_id) {
                    skipped.push(json!({
                        "sourceId": source_id,
                        "pluginId": manifest.id,
                        "stage": "install",
                        "error": e.to_string(),
                    }));
                    continue;
                }
                installed.push(manifest.id.clone());
            }
            let already_enabled = self
                .project()?
                .plugins
                .get(&manifest.id)
                .map(|plugin| plugin.enabled)
                .unwrap_or(false);
            if !already_enabled {
                match self.enable(&manifest.id) {
                    Ok(()) => enabled.push(manifest.id.clone()),
                    Err(e) => skipped.push(json!({
                        "sourceId": source_id,
                        "pluginId": manifest.id,
                        "stage": "enable",
                        "error": e.to_string(),
                    })),
                }
            }
        }
        self.log.append(
            MARKER,
            "host",
            json!({
                "defaultPlugins": defaults,
                "installed": installed,
                "enabled": enabled,
                "skipped": skipped,
            }),
        )?;
        Ok(installed)
    }

    /// 插件是否声明了某个能力角色（用于宿主按角色判定面板打开等动作所需能力）。
    pub fn plugin_provides_role(&self, plugin_id: &str, role: &str) -> bool {
        let Ok(projected) = self.project() else {
            return false;
        };
        projected
            .plugins
            .get(plugin_id)
            .map(|plugin| plugin.manifest.provides_role(role))
            .unwrap_or(false)
    }

    /// 宿主层追加审计事实（如账号变更），与插件/用户筛选事实共用同一条哈希链。
    pub fn record_host_event(
        &mut self,
        kind: &str,
        actor: &str,
        payload: Value,
    ) -> Result<(), KernelError> {
        if kind.trim().is_empty() || actor.trim().is_empty() {
            return Err(KernelError::Validation(
                "宿主事实的 kind 与 actor 不能为空".into(),
            ));
        }
        self.log.append(kind, actor, payload)?;
        Ok(())
    }

    /// 返回插件按 `data.where` 路由后的本机数据目录（必要时由运行/面板入口创建）。
    pub fn plugin_data_dir(&self, plugin_id: &str) -> Result<Option<PathBuf>, KernelError> {
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        Ok(data_rel_dir(&plugin.manifest).map(|rel| self.data_dir.join(rel)))
    }

    fn ensure_plugin_data_dir(
        &self,
        plugin: &InstalledPlugin,
    ) -> Result<Option<String>, KernelError> {
        let Some(rel) = data_rel_dir(&plugin.manifest) else {
            return Ok(None);
        };
        if plugin.manifest.runs == "remote-entry" && rel.starts_with("vault/") {
            return Err(KernelError::NotAllowed(format!(
                "远程入口 {} 不能碰用户本机柜（{rel}）",
                plugin.manifest.id
            )));
        }
        fs::create_dir_all(self.data_dir.join(&rel))?;
        Ok(Some(rel))
    }

    fn project(&self) -> Result<Projection, KernelError> {
        let len = self.log.facts().len();
        if let Some((cached_len, cached)) = self.projection_cache.borrow().as_ref() {
            if *cached_len == len {
                return Ok(cached.clone());
            }
        }
        let projection = self.build_projection()?;
        *self.projection_cache.borrow_mut() = Some((len, projection.clone()));
        Ok(projection)
    }

    fn build_projection(&self) -> Result<Projection, KernelError> {
        let mut projection = Projection::default();
        for fact in self.log.facts() {
            // 第一版多设备同步只把远端事实纳入事件日志与冲突检测，不直接重放进本地运营投影
            // （插件/权限/布局等域级合并规则后续另立 ADR）；本地投影仍由本机事实推导。
            if fact
                .payload
                .get("_sync")
                .and_then(|meta| meta.get("imported"))
                .and_then(Value::as_bool)
                == Some(true)
            {
                continue;
            }
            match fact.kind.as_str() {
                "plugin.installed" => {
                    let manifest_value =
                        fact.payload.get("manifest").cloned().ok_or_else(|| {
                            KernelError::Validation("plugin.installed 缺少 manifest".into())
                        })?;
                    let manifest: Manifest = serde_json::from_value(manifest_value)?;
                    manifest
                        .validate_installed_legacy_compatible()
                        .map_err(KernelError::Validation)?;
                    let source = fact
                        .payload
                        .get("source")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let installed_hash = fact
                        .payload
                        .get("installedSha256")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let source_type = fact
                        .payload
                        .get("sourceType")
                        .and_then(Value::as_str)
                        .unwrap_or("official")
                        .to_string();
                    let signature = fact
                        .payload
                        .get("signature")
                        .cloned()
                        .unwrap_or(Value::Null);
                    let signature_status = signature_status_of(&signature).to_string();
                    let publisher = signature
                        .get("publisherId")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let conclusion = fact
                        .payload
                        .get("conclusion")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| conclusion_for_signature(&signature));
                    let standard_version = fact
                        .payload
                        .get("standardVersion")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let auto_update = fact
                        .payload
                        .get("autoUpdate")
                        .and_then(Value::as_bool)
                        .unwrap_or(source_type == "official");
                    let artifact_sha256 = fact
                        .payload
                        .get("origin")
                        .and_then(|origin| origin.get("artifactSha256"))
                        .and_then(Value::as_str)
                        .or_else(|| signature.get("artifactSha256").and_then(Value::as_str))
                        .map(str::to_string)
                        .or_else(|| installed_hash.clone());
                    if projection.plugins.contains_key(&manifest.id) {
                        return Err(KernelError::Validation(format!(
                            "事实日志出现重复安装：{}",
                            manifest.id
                        )));
                    }
                    projection.plugins.insert(
                        manifest.id.clone(),
                        InstalledPlugin {
                            manifest,
                            source,
                            installed_at_ms: fact.time_ms,
                            enabled: false,
                            granted_permissions: BTreeMap::new(),
                            denied_permissions: BTreeSet::new(),
                            installed_hash,
                            artifact_sha256,
                            source_type,
                            signature_status,
                            publisher,
                            conclusion,
                            standard_version,
                            auto_update,
                        },
                    );
                }
                "plugin.enabled" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    if let Some(plugin) = projection.plugins.get_mut(id) {
                        plugin.enabled = true;
                    }
                }
                "plugin.disabled" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    if let Some(plugin) = projection.plugins.get_mut(id) {
                        plugin.enabled = false;
                    }
                }
                "plugin.uninstalled" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    projection.plugins.remove(id);
                    projection.pending_updates.remove(id);
                    for profile in projection.profiles.values_mut() {
                        profile.plugin_ids.retain(|plugin_id| plugin_id != id);
                        for patch in profile.patches.iter_mut() {
                            patch.rows.remove(id);
                        }
                        profile.patches.retain(|patch| !patch.rows.is_empty());
                    }
                }
                "plugin.update.staged" => {
                    let manifest_value =
                        fact.payload.get("manifest").cloned().ok_or_else(|| {
                            KernelError::Validation("plugin.update.staged 缺少 manifest".into())
                        })?;
                    let manifest: Manifest = serde_json::from_value(manifest_value)?;
                    manifest
                        .validate_installed_legacy_compatible()
                        .map_err(KernelError::Validation)?;
                    if !projection.plugins.contains_key(&manifest.id) {
                        return Err(KernelError::Validation(format!(
                            "plugin.update.staged 指向未安装插件：{}",
                            manifest.id
                        )));
                    }
                    let source = fact
                        .payload
                        .get("source")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let installed_hash = fact
                        .payload
                        .get("installedSha256")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let permissions_added = string_list(&fact.payload, "permissionsAdded")?;
                    let permissions_removed = string_list(&fact.payload, "permissionsRemoved")?;
                    let trust: Option<TrustChange> = match fact.payload.get("trust") {
                        Some(Value::Null) | None => None,
                        Some(value) => {
                            Some(serde_json::from_value(value.clone()).map_err(|e| {
                                KernelError::Validation(format!(
                                    "plugin.update.staged 的 trust 字段不合法：{e}"
                                ))
                            })?)
                        }
                    };
                    projection.pending_updates.insert(
                        manifest.id.clone(),
                        PendingUpdate {
                            manifest,
                            source,
                            staged_at_ms: fact.time_ms,
                            installed_hash,
                            signature: fact
                                .payload
                                .get("signature")
                                .cloned()
                                .unwrap_or(Value::Null),
                            permissions_added,
                            permissions_removed,
                            trust,
                        },
                    );
                }
                "plugin.updated" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    let manifest_value =
                        fact.payload.get("manifest").cloned().ok_or_else(|| {
                            KernelError::Validation("plugin.updated 缺少 manifest".into())
                        })?;
                    let manifest: Manifest = serde_json::from_value(manifest_value)?;
                    manifest
                        .validate_installed_legacy_compatible()
                        .map_err(KernelError::Validation)?;
                    let trust_reset = fact
                        .payload
                        .get("trustReset")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let allowed: BTreeSet<String> = manifest
                        .permissions
                        .iter()
                        .map(|permission| permission.id.clone())
                        .collect();
                    if let Some(plugin) = projection.plugins.get_mut(id) {
                        plugin.manifest = manifest;
                        plugin.source = fact
                            .payload
                            .get("source")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_string();
                        plugin.installed_hash = fact
                            .payload
                            .get("installedSha256")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        plugin.enabled = false;
                        if trust_reset {
                            plugin.granted_permissions.clear();
                            plugin.denied_permissions.clear();
                        } else {
                            plugin
                                .granted_permissions
                                .retain(|perm, _| allowed.contains(perm));
                            plugin
                                .denied_permissions
                                .retain(|perm| allowed.contains(perm));
                        }
                        let signature = fact
                            .payload
                            .get("signature")
                            .cloned()
                            .unwrap_or(Value::Null);
                        if fact
                            .payload
                            .get("sourceType")
                            .and_then(Value::as_str)
                            .is_some()
                        {
                            plugin.source_type = fact.payload["sourceType"]
                                .as_str()
                                .unwrap_or("official")
                                .to_string();
                        }
                        if fact.payload.get("signature").is_some() {
                            plugin.signature_status = signature_status_of(&signature).to_string();
                            plugin.publisher = signature
                                .get("publisherId")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                        }
                        plugin.conclusion = fact
                            .payload
                            .get("conclusion")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| conclusion_for_signature(&signature));
                        if let Some(sv) =
                            fact.payload.get("standardVersion").and_then(Value::as_str)
                        {
                            plugin.standard_version = Some(sv.to_string());
                        }
                        if let Some(au) = fact.payload.get("autoUpdate").and_then(Value::as_bool) {
                            plugin.auto_update = au;
                        }
                        let new_artifact = fact
                            .payload
                            .get("origin")
                            .and_then(|origin| origin.get("artifactSha256"))
                            .and_then(Value::as_str)
                            .or_else(|| signature.get("artifactSha256").and_then(Value::as_str))
                            .map(str::to_string);
                        if let Some(hash) = new_artifact {
                            plugin.artifact_sha256 = Some(hash);
                        }
                    }
                    projection.pending_updates.remove(id);
                }
                "plugin.update.discarded" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    projection.pending_updates.remove(id);
                }
                "permission.granted" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    let perm = payload_str(&fact.payload, "permission")?;
                    let tier = match fact.payload.get("tier").and_then(Value::as_str) {
                        None => PermissionTier::Permanent,
                        Some(raw) => PermissionTier::parse(raw).ok_or_else(|| {
                            KernelError::Validation(format!(
                                "permission.granted 的 tier 非法：{raw}"
                            ))
                        })?,
                    };
                    if let Some(plugin) = projection.plugins.get_mut(id) {
                        plugin.granted_permissions.insert(perm.to_string(), tier);
                        plugin.denied_permissions.remove(perm);
                    }
                }
                "permission.revoked" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    let perm = payload_str(&fact.payload, "permission")?;
                    if let Some(plugin) = projection.plugins.get_mut(id) {
                        plugin.granted_permissions.remove(perm);
                    }
                }
                "permission.denied" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    let perm = payload_str(&fact.payload, "permission")?;
                    if let Some(plugin) = projection.plugins.get_mut(id) {
                        plugin.denied_permissions.insert(perm.to_string());
                        plugin.granted_permissions.remove(perm);
                    }
                }
                "permission.consumed" => {
                    let id = payload_str(&fact.payload, "pluginId")?;
                    let perm = payload_str(&fact.payload, "permission")?;
                    if let Some(plugin) = projection.plugins.get_mut(id) {
                        if plugin.granted_tier(perm) == Some(PermissionTier::Once) {
                            plugin.granted_permissions.remove(perm);
                        }
                    }
                }
                "profile.created" => {
                    let profile_id = payload_str(&fact.payload, "profileId")?.to_string();
                    let name = payload_str(&fact.payload, "name")?.to_string();
                    if projection.profiles.contains_key(&profile_id) {
                        return Err(KernelError::Validation(format!(
                            "事实日志出现重复组合：{profile_id}"
                        )));
                    }
                    projection.profiles.insert(
                        profile_id.clone(),
                        ProfileState {
                            id: profile_id,
                            name,
                            created_at_ms: fact.time_ms,
                            plugin_ids: Vec::new(),
                            patches: Vec::new(),
                            layouts: BTreeMap::new(),
                        },
                    );
                }
                "profile.plugin.added" => {
                    let profile_id = payload_str(&fact.payload, "profileId")?;
                    let plugin_id = payload_str(&fact.payload, "pluginId")?;
                    if let Some(profile) = projection.profiles.get_mut(profile_id) {
                        if !profile.plugin_ids.iter().any(|id| id == plugin_id) {
                            profile.plugin_ids.push(plugin_id.to_string());
                        }
                    }
                }
                "profile.plugin.removed" => {
                    let profile_id = payload_str(&fact.payload, "profileId")?;
                    let plugin_id = payload_str(&fact.payload, "pluginId")?;
                    if let Some(profile) = projection.profiles.get_mut(profile_id) {
                        profile.plugin_ids.retain(|id| id != plugin_id);
                    }
                }
                "patch.applied" => {
                    let profile_id = payload_str(&fact.payload, "profileId")?;
                    let patch_id = payload_str(&fact.payload, "patchId")?.to_string();
                    let label = payload_str(&fact.payload, "label")?.to_string();
                    let source = payload_str(&fact.payload, "source")?.to_string();
                    let rows_value =
                        fact.payload.get("rows").cloned().ok_or_else(|| {
                            KernelError::Validation("patch.applied 缺少 rows".into())
                        })?;
                    let rows: PatchRows = serde_json::from_value(rows_value)?;
                    validate_patch_rows(&rows, None).map_err(KernelError::Validation)?;
                    if let Some(profile) = projection.profiles.get_mut(profile_id) {
                        profile.patches.push(PatchView {
                            patch_id,
                            label,
                            source,
                            rows,
                        });
                    }
                }
                "layout.committed" => {
                    let profile_id = payload_str(&fact.payload, "profileId")?;
                    let layout_value = fact.payload.get("layout").cloned().ok_or_else(|| {
                        KernelError::Validation("layout.committed 缺少 layout".into())
                    })?;
                    let layout: Layout = serde_json::from_value(layout_value)?;
                    layout.validate().map_err(KernelError::Validation)?;
                    let sha256 = payload_str(&fact.payload, "sha256")?.to_string();
                    if let Some(profile) = projection.profiles.get_mut(profile_id) {
                        let form = layout.form.clone();
                        profile.layouts.insert(
                            form,
                            ProfileLayoutView {
                                layout,
                                sha256,
                                committed_at_ms: fact.time_ms,
                            },
                        );
                    }
                }
                "action.requested" => {
                    let action_id = payload_str(&fact.payload, "actionId")?.to_string();
                    if projection.actions.contains_key(&action_id) {
                        return Err(KernelError::Validation(format!(
                            "事实日志出现重复动作：{action_id}"
                        )));
                    }
                    let actor_value = fact.payload.get("actor").cloned().ok_or_else(|| {
                        KernelError::Validation("action.requested 缺少 actor".into())
                    })?;
                    let actor: crate::action::ActorContext = serde_json::from_value(actor_value)?;
                    let kind = payload_str(&fact.payload, "kind")?.to_string();
                    let intent = payload_str(&fact.payload, "intent")?.to_string();
                    let target = payload_str(&fact.payload, "target")?.to_string();
                    let consequence = payload_str(&fact.payload, "consequence")?.to_string();
                    let plugin_id = payload_str(&fact.payload, "pluginId")?.to_string();
                    let tier = payload_str(&fact.payload, "tier")?.to_string();
                    let expires_at_ms = fact
                        .payload
                        .get("expiresAtMs")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            KernelError::Validation("action.requested 缺少 expiresAtMs".into())
                        })?;
                    let payload_sha256 = fact
                        .payload
                        .get("payloadSha256")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let payload_bytes = fact.payload.get("payloadBytes").and_then(Value::as_u64);
                    let source_untrusted = fact
                        .payload
                        .get("sourceUntrusted")
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| actor.source.is_untrusted());
                    let requires_confirmation = fact
                        .payload
                        .get("requiresConfirmation")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    projection.actions.insert(
                        action_id.clone(),
                        ActionView {
                            action_id,
                            status: ActionStatus::PendingConfirmation,
                            actor,
                            plugin_id,
                            permission: kind.clone(),
                            kind,
                            intent,
                            target,
                            consequence,
                            payload_sha256,
                            payload_bytes,
                            source_untrusted,
                            requires_confirmation,
                            tier,
                            requested_at_ms: fact.time_ms,
                            expires_at_ms,
                            decided_at_ms: None,
                            decided_by: None,
                            decision_reason: None,
                            completed_at_ms: None,
                            failure: None,
                            receipt: None,
                            reversed_at_ms: None,
                            reversal_reason: None,
                        },
                    );
                }
                "action.approved" => {
                    let action_id = payload_str(&fact.payload, "actionId")?;
                    if let Some(view) = projection.actions.get_mut(action_id) {
                        view.status = ActionStatus::Approved;
                        view.decided_at_ms = Some(fact.time_ms);
                        view.decided_by = fact
                            .payload
                            .get("decider")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        view.decision_reason = fact
                            .payload
                            .get("note")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                }
                "action.denied" => {
                    let action_id = payload_str(&fact.payload, "actionId")?;
                    if let Some(view) = projection.actions.get_mut(action_id) {
                        view.status = ActionStatus::Denied;
                        view.decided_at_ms = Some(fact.time_ms);
                        view.decided_by = fact
                            .payload
                            .get("by")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        view.decision_reason = fact
                            .payload
                            .get("reason")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                }
                "action.executed" => {
                    let action_id = payload_str(&fact.payload, "actionId")?;
                    let receipt = fact
                        .payload
                        .get("receipt")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .map(serde_json::from_value::<crate::action::ActionReceipt>)
                        .transpose()
                        .map_err(|_| {
                            KernelError::Validation("action.executed 的 receipt 形状非法".into())
                        })?;
                    if let Some(view) = projection.actions.get_mut(action_id) {
                        view.status = ActionStatus::Executed;
                        view.completed_at_ms = Some(fact.time_ms);
                        view.receipt = receipt;
                    }
                }
                "action.failed" => {
                    let action_id = payload_str(&fact.payload, "actionId")?;
                    if let Some(view) = projection.actions.get_mut(action_id) {
                        view.status = ActionStatus::Failed;
                        view.completed_at_ms = Some(fact.time_ms);
                        view.failure = fact
                            .payload
                            .get("error")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                }
                "action.reversed" => {
                    let action_id = payload_str(&fact.payload, "actionId")?;
                    if let Some(view) = projection.actions.get_mut(action_id) {
                        view.status = ActionStatus::Reversed;
                        view.reversed_at_ms = Some(fact.time_ms);
                        view.reversal_reason = fact
                            .payload
                            .get("reason")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                }
                "review.submitted" => {
                    let submission_id = payload_str(&fact.payload, "submissionId")?.to_string();
                    if projection.review_submissions.contains_key(&submission_id) {
                        return Err(KernelError::Validation(format!(
                            "事实日志出现重复审核提交：{submission_id}"
                        )));
                    }
                    let checks_value = fact.payload.get("checks").cloned().ok_or_else(|| {
                        KernelError::Validation("review.submitted 缺少 checks".into())
                    })?;
                    let checks: ReviewChecksView = serde_json::from_value(checks_value)?;
                    let eligible = fact
                        .payload
                        .get("eligible")
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| checks.eligible());
                    projection.review_submissions.insert(
                        submission_id.clone(),
                        ReviewSubmissionView {
                            submission_id,
                            status: "pending".to_string(),
                            plugin_id: payload_str(&fact.payload, "pluginId")?.to_string(),
                            plugin_name: payload_str(&fact.payload, "pluginName")?.to_string(),
                            version: payload_str(&fact.payload, "version")?.to_string(),
                            artifact_sha256: payload_str(&fact.payload, "artifactSha256")?
                                .to_string(),
                            path: payload_str(&fact.payload, "path")?.to_string(),
                            submitted_by: payload_str(&fact.payload, "submittedBy")?.to_string(),
                            submitted_at_ms: fact.time_ms,
                            note: fact
                                .payload
                                .get("note")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                            checks,
                            eligible,
                            decided_at_ms: None,
                            decided_by: None,
                            decision_reason: None,
                            evaluation_recorded: false,
                            evaluation: None,
                        },
                    );
                }
                "review.approved" => {
                    let submission_id = payload_str(&fact.payload, "submissionId")?;
                    let registry_updated = fact
                        .payload
                        .get("registryUpdated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let evaluation = fact
                        .payload
                        .get("evaluation")
                        .filter(|value| !value.is_null())
                        .cloned();
                    if let Some(view) = projection.review_submissions.get_mut(submission_id) {
                        view.status = "approved".to_string();
                        view.decided_at_ms = Some(fact.time_ms);
                        view.decided_by = fact
                            .payload
                            .get("by")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        view.decision_reason = fact
                            .payload
                            .get("note")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        view.evaluation_recorded = registry_updated;
                        view.evaluation = evaluation;
                    }
                }
                "review.rejected" => {
                    let submission_id = payload_str(&fact.payload, "submissionId")?;
                    if let Some(view) = projection.review_submissions.get_mut(submission_id) {
                        view.status = "rejected".to_string();
                        view.decided_at_ms = Some(fact.time_ms);
                        view.decided_by = fact
                            .payload
                            .get("by")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        view.decision_reason = fact
                            .payload
                            .get("reason")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                }
                "capability.requested" => {
                    let invocation_id = payload_str(&fact.payload, "invocationId")?.to_string();
                    if projection
                        .capability_invocations
                        .contains_key(&invocation_id)
                    {
                        return Err(KernelError::Validation(format!(
                            "事实日志出现重复能力调用：{invocation_id}"
                        )));
                    }
                    let caller_value = fact.payload.get("caller").cloned().ok_or_else(|| {
                        KernelError::Validation("capability.requested 缺少 caller".into())
                    })?;
                    let caller: CapabilityCaller = serde_json::from_value(caller_value)?;
                    let plugin_id = payload_str(&fact.payload, "pluginId")?.to_string();
                    let action_id = payload_str(&fact.payload, "actionId")?.to_string();
                    let title = payload_str(&fact.payload, "title")?.to_string();
                    let purpose = payload_str(&fact.payload, "purpose")?.to_string();
                    let side_effect = payload_str(&fact.payload, "sideEffect")?.to_string();
                    let permission = fact
                        .payload
                        .get("permission")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let input_sha256 = payload_str(&fact.payload, "inputSha256")?.to_string();
                    let input_bytes = fact
                        .payload
                        .get("inputBytes")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            KernelError::Validation("capability.requested 缺少 inputBytes".into())
                        })?;
                    let expires_at_ms = fact
                        .payload
                        .get("expiresAtMs")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            KernelError::Validation("capability.requested 缺少 expiresAtMs".into())
                        })?;
                    let reason = fact
                        .payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let source_untrusted = fact
                        .payload
                        .get("sourceUntrusted")
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| caller.source.is_untrusted());
                    let requires_confirmation = fact
                        .payload
                        .get("requiresConfirmation")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    projection.capability_invocations.insert(
                        invocation_id.clone(),
                        CapabilityInvocationView {
                            invocation_id,
                            status: CapabilityInvocationStatus::PendingConfirmation,
                            plugin_id,
                            action_id,
                            title,
                            purpose,
                            permission,
                            side_effect,
                            requires_confirmation,
                            caller,
                            source_untrusted,
                            input_sha256,
                            input_bytes,
                            reason,
                            requested_at_ms: fact.time_ms,
                            expires_at_ms,
                            decided_at_ms: None,
                            decided_by: None,
                            decision_reason: None,
                            executed_at_ms: None,
                            failure: None,
                            output_sha256: None,
                            output_bytes: None,
                        },
                    );
                }
                "capability.approved" => {
                    let invocation_id = payload_str(&fact.payload, "invocationId")?;
                    if let Some(view) = projection.capability_invocations.get_mut(invocation_id) {
                        view.status = CapabilityInvocationStatus::Approved;
                        view.decided_at_ms = Some(fact.time_ms);
                        view.decided_by = fact
                            .payload
                            .get("by")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        view.decision_reason = fact
                            .payload
                            .get("note")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                }
                "capability.denied" => {
                    let invocation_id = payload_str(&fact.payload, "invocationId")?;
                    if let Some(view) = projection.capability_invocations.get_mut(invocation_id) {
                        view.status = CapabilityInvocationStatus::Denied;
                        view.decided_at_ms = Some(fact.time_ms);
                        view.decided_by = fact
                            .payload
                            .get("by")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        view.decision_reason = fact
                            .payload
                            .get("reason")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                }
                "capability.executed" => {
                    let invocation_id = payload_str(&fact.payload, "invocationId")?;
                    let output_sha256 = payload_str(&fact.payload, "outputSha256")?.to_string();
                    let output_bytes = fact
                        .payload
                        .get("outputBytes")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            KernelError::Validation("capability.executed 缺少 outputBytes".into())
                        })?;
                    if let Some(view) = projection.capability_invocations.get_mut(invocation_id) {
                        view.status = CapabilityInvocationStatus::Executed;
                        view.executed_at_ms = Some(fact.time_ms);
                        view.failure = None;
                        view.output_sha256 = Some(output_sha256);
                        view.output_bytes = Some(output_bytes);
                    }
                }
                "capability.failed" => {
                    let invocation_id = payload_str(&fact.payload, "invocationId")?;
                    let error = payload_str(&fact.payload, "error")?.to_string();
                    if let Some(view) = projection.capability_invocations.get_mut(invocation_id) {
                        view.status = CapabilityInvocationStatus::Failed;
                        view.executed_at_ms = Some(fact.time_ms);
                        view.failure = Some(error);
                    }
                }
                "action.gate.frozen" => {
                    projection.action_gate_frozen = true;
                }
                "action.gate.resumed" => {
                    projection.action_gate_frozen = false;
                }
                "job.paused" => {
                    let plugin_id = payload_str(&fact.payload, "pluginId")?.to_string();
                    let job_id = payload_str(&fact.payload, "jobId")?.to_string();
                    projection.job_pauses.insert((plugin_id, job_id));
                }
                "job.resumed" => {
                    let plugin_id = payload_str(&fact.payload, "pluginId")?.to_string();
                    let job_id = payload_str(&fact.payload, "jobId")?.to_string();
                    projection.job_pauses.remove(&(plugin_id, job_id));
                }
                "job.authorization.granted" => {
                    let plugin_id = payload_str(&fact.payload, "pluginId")?.to_string();
                    let job_id = payload_str(&fact.payload, "jobId")?.to_string();
                    let permission = payload_str(&fact.payload, "permission")?.to_string();
                    let granted_by = payload_str(&fact.payload, "grantedBy")?.to_string();
                    let expires_at_ms = fact
                        .payload
                        .get("expiresAtMs")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            KernelError::Validation(
                                "job.authorization.granted 缺少 expiresAtMs".into(),
                            )
                        })?;
                    let max_runs = fact
                        .payload
                        .get("maxRuns")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            KernelError::Validation("job.authorization.granted 缺少 maxRuns".into())
                        })? as u32;
                    projection.job_authorizations.insert(
                        (plugin_id, job_id),
                        JobAuthorizationState {
                            permission,
                            granted_by,
                            granted_at_ms: fact.time_ms,
                            expires_at_ms,
                            max_runs,
                            runs_used: 0,
                            revoked_by: None,
                            revoked_at_ms: None,
                            revoked_reason: None,
                        },
                    );
                }
                "job.authorization.revoked" => {
                    let plugin_id = payload_str(&fact.payload, "pluginId")?.to_string();
                    let job_id = payload_str(&fact.payload, "jobId")?.to_string();
                    let by = payload_str(&fact.payload, "by")?.to_string();
                    let reason = fact
                        .payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(auth) = projection.job_authorizations.get_mut(&(plugin_id, job_id))
                    {
                        if auth.revoked_at_ms.is_none() {
                            auth.revoked_at_ms = Some(fact.time_ms);
                            auth.revoked_by = Some(by);
                            auth.revoked_reason = reason;
                        }
                    }
                }
                "job.run.started" => {
                    let run_id = payload_str(&fact.payload, "runId")?.to_string();
                    let plugin_id = payload_str(&fact.payload, "pluginId")?.to_string();
                    let job_id = payload_str(&fact.payload, "jobId")?.to_string();
                    let auth_key = (plugin_id.clone(), job_id.clone());
                    projection.job_runs.insert(
                        run_id.clone(),
                        BackgroundRunView {
                            run_id,
                            plugin_id,
                            job_id,
                            status: BackgroundRunStatus::Running,
                            started_at_ms: fact.time_ms,
                            finished_at_ms: None,
                            duration_ms: None,
                            output_bytes: None,
                            error: None,
                        },
                    );
                    if let Some(auth) = projection.job_authorizations.get_mut(&auth_key) {
                        if auth.revoked_at_ms.is_none() {
                            auth.runs_used = auth.runs_used.saturating_add(1);
                        }
                    }
                }
                "job.run.finished" => {
                    let run_id = payload_str(&fact.payload, "runId")?;
                    let duration_ms = fact
                        .payload
                        .get("durationMs")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            KernelError::Validation("job.run.finished 缺少 durationMs".into())
                        })?;
                    let output_bytes = fact
                        .payload
                        .get("outputBytes")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            KernelError::Validation("job.run.finished 缺少 outputBytes".into())
                        })?;
                    if let Some(run) = projection.job_runs.get_mut(run_id) {
                        run.status = BackgroundRunStatus::Finished;
                        run.finished_at_ms = Some(fact.time_ms);
                        run.duration_ms = Some(duration_ms);
                        run.output_bytes = Some(output_bytes);
                        run.error = None;
                    }
                }
                "job.run.failed" => {
                    let run_id = payload_str(&fact.payload, "runId")?;
                    let error = payload_str(&fact.payload, "error")?.to_string();
                    if let Some(run) = projection.job_runs.get_mut(run_id) {
                        run.status = BackgroundRunStatus::Failed;
                        run.finished_at_ms = Some(fact.time_ms);
                        run.error = Some(error);
                    }
                }
                _ => {}
            }
        }
        Ok(projection)
    }

    fn view_for(
        &self,
        plugin: &InstalledPlugin,
        pending: Option<&PendingUpdate>,
        registry: Option<&PublisherRegistry>,
    ) -> PluginView {
        let missing_required_needs = plugin
            .manifest
            .missing_required_needs(&self.host.capabilities);
        let optional_missing_needs = plugin
            .manifest
            .optional_missing_needs(&self.host.capabilities);
        let granted_set: BTreeSet<String> = plugin.granted_permissions.keys().cloned().collect();
        let missing_permissions = plugin.manifest.missing_permissions(&granted_set);
        let degraded = plugin.enabled && !missing_permissions.is_empty();
        let features = self.feature_gates_for(plugin);
        let status = if !missing_required_needs.is_empty() {
            "blocked_host"
        } else if plugin.enabled {
            "enabled"
        } else {
            "disabled"
        };
        let policy_sha = plugin
            .artifact_sha256
            .as_deref()
            .or(plugin.installed_hash.as_deref());
        let (delisted, advisories, evaluation) = match registry {
            Some(registry) => {
                let delisted = if matches!(plugin.source_type.as_str(), "official" | "market") {
                    registry
                        .active_delist(&plugin.manifest.id, &plugin.manifest.version, policy_sha)
                        .map(delist_view)
                } else {
                    None
                };
                let advisories = registry
                    .advisories_for(&plugin.manifest.id, &plugin.manifest.version, policy_sha)
                    .into_iter()
                    .map(advisory_view)
                    .collect();
                let evaluation = registry
                    .evaluation_for(&plugin.manifest.id, &plugin.manifest.version, policy_sha)
                    .map(evaluation_view);
                (delisted, advisories, evaluation)
            }
            None => (None, Vec::new(), None),
        };
        PluginView {
            manifest: plugin.manifest.clone(),
            source: plugin.source.clone(),
            installed_at_ms: plugin.installed_at_ms,
            enabled: plugin.enabled,
            granted_permissions: plugin.granted_permissions.keys().cloned().collect(),
            permission_tiers: plugin
                .granted_permissions
                .iter()
                .map(|(perm, tier)| (perm.clone(), tier.as_str().to_string()))
                .collect(),
            denied_permissions: plugin.denied_permissions.iter().cloned().collect(),
            missing_permissions,
            missing_required_needs,
            optional_missing_needs,
            has_panel: plugin.manifest.panel.is_some(),
            has_engine: plugin.manifest.engine.is_some(),
            has_app: plugin.manifest.main.is_some(),
            data_dir: data_rel_dir(&plugin.manifest),
            status: status.into(),
            pending_update: pending.map(|update| PendingUpdateView {
                manifest: update.manifest.clone(),
                source: update.source.clone(),
                staged_at_ms: update.staged_at_ms,
                signature: update.signature.clone(),
                permissions_added: update.permissions_added.clone(),
                permissions_removed: update.permissions_removed.clone(),
                trust: update.trust.clone(),
            }),
            degraded,
            features,
            source_type: plugin.source_type.clone(),
            publisher: plugin.publisher.clone(),
            artifact_sha256: plugin.artifact_sha256.clone(),
            signature_status: plugin.signature_status.clone(),
            standard_version: plugin.standard_version.clone(),
            conclusion: plugin.conclusion.clone(),
            auto_update: plugin.auto_update,
            delisted,
            advisories,
            evaluation,
        }
    }

    /// 入口运行前策略检查（`SRC-05`）：打开面板 / 运行引擎 / 运行应用前按当前注册表复核。
    fn ensure_runtime_policy(
        &self,
        plugin: &InstalledPlugin,
        action: &str,
    ) -> Result<(), KernelError> {
        let registry = self.current_registry()?;
        let policy_sha = plugin
            .artifact_sha256
            .as_deref()
            .or(plugin.installed_hash.as_deref());
        check_runtime_policy(
            registry.as_ref(),
            &plugin.manifest.id,
            &plugin.manifest.version,
            policy_sha,
            &plugin.source_type,
            action,
        )
    }

    /// 功能级门控（ADR 0069）：按当前清单与授权计算 panel / engine / app 各入口是否可用。
    fn feature_gates_for(&self, plugin: &InstalledPlugin) -> Vec<FeatureGateView> {
        let manifest = &plugin.manifest;
        let missing_required_needs = !manifest
            .missing_required_needs(&self.host.capabilities)
            .is_empty();
        let remote = manifest.runs == "remote-entry";
        let all_declared: Vec<String> = manifest
            .permissions
            .iter()
            .map(|perm| perm.id.clone())
            .collect();
        let read_local_requires: Vec<String> = if manifest.declares_permission("read-local") {
            vec!["read-local".to_string()]
        } else {
            Vec::new()
        };
        let mut entries: Vec<(&str, &str, &str, bool)> = Vec::new();
        if manifest.panel.is_some() {
            entries.push(("panel", "打开面板", "panel", true));
        }
        if manifest.engine.is_some() {
            entries.push(("engine", "运行引擎", "engine", false));
        }
        if manifest.main.is_some() {
            entries.push(("app", "运行应用插件", "app", false));
        }
        entries
            .into_iter()
            .map(|(id, label, _kind, is_panel)| {
                let requires = if remote {
                    all_declared.clone()
                } else if is_panel {
                    Vec::new()
                } else {
                    read_local_requires.clone()
                };
                let missing: Vec<String> = requires
                    .iter()
                    .filter(|perm| plugin.granted_tier(perm).is_none())
                    .cloned()
                    .collect();
                let denied: Vec<String> = missing
                    .iter()
                    .filter(|perm| plugin.denied_permissions.contains(*perm))
                    .cloned()
                    .collect();
                let unavailable_reason = if missing_required_needs {
                    Some("host-capability".to_string())
                } else if !plugin.enabled {
                    Some("plugin-disabled".to_string())
                } else if !missing.is_empty() {
                    Some("missing-permissions".to_string())
                } else if remote && !self.host.network_available {
                    Some("remote-offline".to_string())
                } else {
                    None
                };
                FeatureGateView {
                    id: id.to_string(),
                    label: label.to_string(),
                    requires,
                    missing,
                    denied,
                    unavailable_reason,
                }
            })
            .collect()
    }

    pub fn available_sources(&self) -> Vec<AvailablePlugin> {
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&self.sources_dir) else {
            return out;
        };
        let mut dirs: Vec<_> = entries
            .flatten()
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .collect();
        dirs.sort_by_key(|e| e.file_name());
        for entry in dirs {
            let source_id = entry.file_name().to_string_lossy().to_string();
            let manifest_path = entry.path().join("plugin.json");
            match Manifest::from_file(&manifest_path) {
                Ok(manifest) => out.push(AvailablePlugin {
                    source_id,
                    manifest: Some(manifest),
                    error: None,
                }),
                Err(e) => out.push(AvailablePlugin {
                    source_id,
                    manifest: None,
                    error: Some(e.to_string()),
                }),
            }
        }
        out
    }

    pub fn available_bundles(&self) -> Vec<AvailableBundle> {
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&self.bundles_dir) else {
            return out;
        };
        let mut dirs: Vec<_> = entries
            .flatten()
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .collect();
        dirs.sort_by_key(|e| e.file_name());
        for entry in dirs {
            let source_id = entry.file_name().to_string_lossy().to_string();
            let dir = entry.path();
            let self_contained =
                dir.join("plugins").is_dir() && dir.join(crate::bundle::BUNDLE_LOCK_FILE).is_file();
            let has_layout = dir.join("layout.json").is_file();
            let manifest_path = dir.join("bundle.json");
            match BundleManifest::from_file(&manifest_path) {
                Ok(manifest) => out.push(AvailableBundle {
                    source_id,
                    manifest: Some(manifest),
                    self_contained,
                    has_layout,
                    error: None,
                }),
                Err(e) => out.push(AvailableBundle {
                    source_id,
                    manifest: None,
                    self_contained,
                    has_layout,
                    error: Some(e.to_string()),
                }),
            }
        }
        out
    }

    fn load_bundle(&self, bundle_id: &str) -> Result<BundleManifest, KernelError> {
        if !is_valid_plugin_id(bundle_id) {
            return Err(KernelError::Validation(format!(
                "非法产品包 id：{bundle_id}"
            )));
        }
        let path = self.bundles_dir.join(bundle_id).join("bundle.json");
        if !path.is_file() {
            return Err(KernelError::NotFound(format!("找不到产品包：{bundle_id}")));
        }
        BundleManifest::from_file(&path)
    }

    pub fn apply_bundle(&mut self, bundle_id: &str) -> Result<String, KernelError> {
        let bundle = self.load_bundle(bundle_id)?;
        if !bundle.host_version_ok(&self.host.version) {
            return Err(KernelError::Validation(format!(
                "产品包要求宿主版本 {}，当前宿主 {}",
                bundle.host_version, self.host.version
            )));
        }
        let bundle_dir = self.bundles_dir.join(bundle_id);
        let registry_now = self.current_registry()?;
        // 配置信任根时先验套件签名：套件摘要覆盖其目录内全部文件（含自包含的内嵌插件）。
        let bundle_verified = match registry_now.as_ref() {
            Some(registry) => Some(verify_package(&bundle_dir, PackageKind::Bundle, registry)?),
            None => None,
        };
        // 自包含 / 引用型判定与完整性校验：再验 lock，最后才谈安装。
        let _lock = crate::bundle::verify_bundle_lock(&bundle_dir, &bundle)?;
        let self_contained = bundle_dir.join("plugins").is_dir();
        let projected = self.project()?;

        let already_applied = self.log.facts().iter().any(|fact| {
            fact.kind == "bundle.applied"
                && fact.payload.get("bundleId").and_then(Value::as_str) == Some(bundle.id.as_str())
                && fact.payload.get("version").and_then(Value::as_str)
                    == Some(bundle.version.as_str())
                && fact.payload.get("profileId").and_then(Value::as_str)
                    == Some(bundle.profile.id.as_str())
        });
        if already_applied && projected.profiles.contains_key(&bundle.profile.id) {
            return Ok(bundle.profile.id);
        }

        let layout_path = bundle_dir.join("layout.json");
        let bundle_layout = if layout_path.is_file() {
            let raw = fs::read_to_string(&layout_path)?;
            Some(Layout::from_json_str(&raw)?)
        } else {
            None
        };

        // 先全量校验，再落事实，避免装到一半才发现宿主给不出能力。
        let mut resolved: Vec<(String, std::path::PathBuf, String, Manifest)> = Vec::new();
        for source_id in &bundle.plugins {
            let (source_dir, source_label) = if self_contained {
                let dir = bundle_dir.join("plugins").join(source_id);
                if !dir.join("plugin.json").is_file() {
                    return Err(KernelError::NotFound(format!(
                        "自包含产品包缺少插件：{source_id}"
                    )));
                }
                (dir, format!("bundle:{bundle_id}/{source_id}"))
            } else {
                (self.sources_dir.join(source_id), source_id.clone())
            };
            if !is_valid_plugin_id(source_id) {
                return Err(KernelError::Validation(format!(
                    "非法插件包来源：{source_id}"
                )));
            }
            let manifest_path = source_dir.join("plugin.json");
            if !manifest_path.is_file() {
                return Err(KernelError::NotFound(format!("找不到插件包：{source_id}")));
            }
            let manifest = Manifest::from_file(&manifest_path)?;
            // 引用型套件只按 id 引用外部插件：每个被引用插件都必须独立通过验签
            // （`BND-02`），即使它已经装过也不能跳过复核。
            if !self_contained {
                if let Some(registry) = &registry_now {
                    verify_package(&source_dir, PackageKind::Plugin, registry)?;
                }
            }
            if !manifest.host_version_ok(&self.host.version) {
                return Err(KernelError::Validation(format!(
                    "产品包里的插件 {} 要求宿主版本 {}，当前宿主 {}",
                    manifest.id, manifest.host_version, self.host.version
                )));
            }
            let missing = manifest.missing_required_needs(&self.host.capabilities);
            if !missing.is_empty() {
                return Err(KernelError::NotAllowed(format!(
                    "宿主给不出插件 {} 的必需能力：{}",
                    manifest.id,
                    missing.join(", ")
                )));
            }
            resolved.push((source_id.clone(), source_dir, source_label, manifest));
        }

        for (_, source_dir, source_label, manifest) in &resolved {
            if !projected.plugins.contains_key(&manifest.id) {
                let trust = match (self_contained, &bundle_verified) {
                    (true, Some(verified)) => InstallTrust::Bundle(verified),
                    _ => InstallTrust::Direct,
                };
                self.install_from_dir(source_dir, source_label, trust, None)?;
            }
        }
        if !projected.profiles.contains_key(&bundle.profile.id) {
            self.create_profile(&bundle.profile.name, Some(&bundle.profile.id))?;
        }
        for (_, _, _, manifest) in &resolved {
            self.add_plugin_to_profile(&bundle.profile.id, &manifest.id)?;
        }

        let plugin_ids: Vec<String> = resolved.iter().map(|(_, _, _, m)| m.id.clone()).collect();
        let bundle_signature_fact = match &bundle_verified {
            Some(verified) => verified_fact(verified, "bundle"),
            None => unverified_fact(),
        };
        self.log.append(
            "bundle.applied",
            "user",
            json!({
                "bundleId": bundle.id,
                "name": bundle.name,
                "version": bundle.version,
                "profileId": bundle.profile.id,
                "plugins": plugin_ids,
                "selfContained": self_contained,
                "signature": bundle_signature_fact,
                "standardVersion": crate::acceptance::STANDARD_VERSION,
            }),
        )?;
        if !bundle.patch.is_empty() {
            self.log.append(
                "patch.applied",
                "user",
                json!({
                    "profileId": bundle.profile.id,
                    "patchId": format!("bundle:{}", bundle.id),
                    "label": format!("产品包默认补丁 · {}", bundle.name),
                    "source": "bundle",
                    "rows": bundle.patch,
                }),
            )?;
        }
        if let Some(layout) = bundle_layout {
            if !self.host.components.is_empty() {
                self.commit_layout(&bundle.profile.id, layout)?;
            }
        }
        Ok(bundle.profile.id)
    }

    /// 把某个产品包导出为自包含目录：
    /// bundle.json + plugins/<source_id>/...（内嵌插件产物）+ bundle.lock.json（SHA-256 锁）。
    pub fn export_bundle(
        &self,
        bundle_id: &str,
        dest_dir: &Path,
    ) -> Result<crate::bundle::BundleExportReport, KernelError> {
        let bundle = self.load_bundle(bundle_id)?;
        let bundle_dir = self.bundles_dir.join(bundle_id);
        if dest_dir.exists() {
            let mut entries = fs::read_dir(dest_dir)?;
            if entries.next().is_some() {
                return Err(KernelError::Conflict(format!(
                    "导出目标已存在且非空：{}",
                    dest_dir.display()
                )));
            }
        }
        fs::create_dir_all(dest_dir)?;
        let dest_plugins = dest_dir.join("plugins");
        fs::create_dir_all(&dest_plugins)?;

        let bundle_json_bytes = fs::read(bundle_dir.join("bundle.json"))?;
        let bundle_sha256 = crate::bundle::sha256_bytes(&bundle_json_bytes);
        fs::write(dest_dir.join("bundle.json"), &bundle_json_bytes)?;
        // 分发元数据一并导出：导出后的套件补签名即可被信任根验签（不导出则永远缺 listing）。
        let listing_path = bundle_dir.join("listing.json");
        if listing_path.is_file() {
            fs::write(dest_dir.join("listing.json"), fs::read(&listing_path)?)?;
        }

        let layout_path = bundle_dir.join("layout.json");
        let layout_sha256 = if layout_path.is_file() {
            let bytes = fs::read(&layout_path)?;
            let sha = crate::bundle::sha256_bytes(&bytes);
            fs::write(dest_dir.join("layout.json"), &bytes)?;
            Some(sha)
        } else {
            None
        };

        let mut locked_plugins = Vec::new();
        for source_id in &bundle.plugins {
            let vendored = bundle_dir.join("plugins").join(source_id);
            let src = if vendored.join("plugin.json").is_file() {
                vendored
            } else {
                self.sources_dir.join(source_id)
            };
            let manifest_path = src.join("plugin.json");
            if !manifest_path.is_file() {
                return Err(KernelError::NotFound(format!(
                    "导出失败：找不到插件 {source_id}"
                )));
            }
            let manifest = Manifest::from_file(&manifest_path)?;
            let dst = dest_plugins.join(source_id);
            copy_dir_recursive(&src, &dst)?;
            let (sha256, files) = crate::bundle::dir_stats(&dst)?;
            locked_plugins.push(crate::bundle::LockedPlugin {
                id: manifest.id,
                name: manifest.name,
                version: manifest.version,
                path: format!("plugins/{source_id}"),
                sha256,
                files,
            });
        }

        let lock = crate::bundle::BundleLock {
            schema: 1,
            bundle_id: bundle.id.clone(),
            version: bundle.version.clone(),
            bundle_sha256: bundle_sha256.clone(),
            layout_sha256,
            plugins: locked_plugins.clone(),
        };
        fs::write(
            dest_dir.join(crate::bundle::BUNDLE_LOCK_FILE),
            serde_json::to_string_pretty(&lock)? + "\n",
        )?;

        Ok(crate::bundle::BundleExportReport {
            bundle_id: bundle.id,
            version: bundle.version,
            profile_id: bundle.profile.id,
            dest: dest_dir.to_string_lossy().to_string(),
            bundle_sha256,
            plugins: locked_plugins,
        })
    }

    /// 提交前校验（只读、不落事实）：组合存在、桌面单形态、宿主有组件且布局通过严格校验。
    fn check_layout_commit(&self, profile_id: &str, layout: &Layout) -> Result<(), KernelError> {
        let projected = self.project()?;
        if !projected.profiles.contains_key(profile_id) {
            return Err(KernelError::NotFound(format!("组合不存在：{profile_id}")));
        }
        if layout.form != layout::DESKTOP_FORM {
            return Err(KernelError::Validation(format!(
                "当前宿主只提供 {} 形态前台，不支持布局 form={}",
                layout::DESKTOP_FORM,
                layout.form
            )));
        }
        let serialized_len = serde_json::to_string(layout)?.len();
        if serialized_len > layout::MAX_LAYOUT_BYTES {
            return Err(KernelError::Validation(format!(
                "布局数据过大（最多 {} 字节）",
                layout::MAX_LAYOUT_BYTES
            )));
        }
        let components: BTreeSet<String> = self.host.components.iter().cloned().collect();
        if components.is_empty() {
            return Err(KernelError::NotAllowed(
                "当前宿主没有可用的前台组件，不能提交布局".into(),
            ));
        }
        layout
            .validate_against_host(&components)
            .map_err(KernelError::Validation)?;
        Ok(())
    }

    /// 只校验草稿布局、不写事实：供编辑器预览用；最终保存仍以 `commit_layout` 校验为准。
    pub fn validate_layout(&self, profile_id: &str, layout: &Layout) -> Result<(), KernelError> {
        self.check_layout_commit(profile_id, layout)
    }

    /// 提交一份布局数据到 Profile（按形态独立一份；第一版桌面宿主只接收 desktop 形态）。
    pub fn commit_layout(
        &mut self,
        profile_id: &str,
        layout: Layout,
    ) -> Result<ProfileLayoutView, KernelError> {
        self.check_layout_commit(profile_id, &layout)?;
        let layout_value = serde_json::to_value(&layout)?;
        let sha256 = crate::bundle::sha256_bytes(serde_json::to_string(&layout)?.as_bytes());
        let fact = self.log.append(
            "layout.committed",
            "user",
            json!({
                "profileId": profile_id,
                "layoutId": &layout.id,
                "name": &layout.name,
                "form": &layout.form,
                "layout": layout_value,
                "sha256": sha256,
            }),
        )?;
        Ok(ProfileLayoutView {
            layout,
            sha256,
            committed_at_ms: fact.time_ms,
        })
    }

    pub fn add_patch(
        &mut self,
        profile_id: &str,
        label: &str,
        rows: PatchRows,
    ) -> Result<String, KernelError> {
        let projected = self.project()?;
        let profile = projected
            .profiles
            .get(profile_id)
            .ok_or_else(|| KernelError::NotFound(format!("组合不存在：{profile_id}")))?;
        validate_patch_rows(&rows, Some(&profile.plugin_ids)).map_err(KernelError::Validation)?;
        let label = label.trim();
        if label.chars().count() > 100 {
            return Err(KernelError::Validation(
                "补丁标签过长（最多 100 字符）".into(),
            ));
        }
        let label = if label.is_empty() {
            "用户补丁"
        } else {
            label
        };

        let mut n = 1u64;
        let patch_id = loop {
            let candidate = format!("user-{n}");
            let exists = projected
                .profiles
                .values()
                .any(|p| p.patches.iter().any(|patch| patch.patch_id == candidate));
            if !exists {
                break candidate;
            }
            n += 1;
        };

        self.log.append(
            "patch.applied",
            "user",
            json!({
                "profileId": profile_id,
                "patchId": patch_id,
                "label": label,
                "source": "user",
                "rows": rows,
            }),
        )?;
        Ok(patch_id)
    }

    pub fn state(&self) -> Result<StateView, KernelError> {
        self.purge_expired_action_payloads();
        self.purge_expired_capability_payloads();
        let projected = self.project()?;
        let registry = self.current_registry()?;
        let vault_health = self.recovery_health()?;
        let installed = projected
            .plugins
            .values()
            .map(|p| {
                self.view_for(
                    p,
                    projected.pending_updates.get(&p.manifest.id),
                    registry.as_ref(),
                )
            })
            .collect();
        let mut profiles = Vec::new();
        for profile in projected.profiles.values() {
            let (disabled, effective_config) = profile_effects(profile);
            let effective_plugin_ids: Vec<String> = profile
                .plugin_ids
                .iter()
                .filter(|id| !disabled.contains(id.as_str()))
                .cloned()
                .collect();
            let disabled_by_patch: Vec<String> = profile
                .plugin_ids
                .iter()
                .filter(|id| disabled.contains(id.as_str()))
                .cloned()
                .collect();
            let total_plugins = effective_plugin_ids.len();
            let enabled_count = effective_plugin_ids
                .iter()
                .filter(|id| {
                    projected
                        .plugins
                        .get(id.as_str())
                        .map(|p| p.enabled)
                        .unwrap_or(false)
                })
                .count();
            let ready = total_plugins > 0 && enabled_count == total_plugins;
            profiles.push(ProfileView {
                id: profile.id.clone(),
                name: profile.name.clone(),
                created_at_ms: profile.created_at_ms,
                plugin_ids: profile.plugin_ids.clone(),
                effective_plugin_ids,
                disabled_by_patch,
                patches: profile.patches.clone(),
                effective_config,
                layouts: profile.layouts.clone(),
                enabled_count,
                total_plugins,
                ready,
            });
        }
        Ok(StateView {
            host: self.host_info(),
            vault: vault_health,
            available: self.available_sources(),
            bundles: self.available_bundles(),
            installed,
            profiles,
            facts: self.log.facts().to_vec(),
        })
    }

    pub fn create_profile(
        &mut self,
        name: &str,
        requested_id: Option<&str>,
    ) -> Result<String, KernelError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(KernelError::Validation("组合名称不能为空".into()));
        }
        if name.chars().count() > 80 {
            return Err(KernelError::Validation(
                "组合名称过长（最多 80 字符）".into(),
            ));
        }
        let projected = self.project()?;
        let profile_id = match requested_id {
            Some(id) => {
                if !is_valid_plugin_id(id) {
                    return Err(KernelError::Validation(
                        "组合 id 只能是小写字母、数字、连字符，1–64 字符".into(),
                    ));
                }
                id.to_string()
            }
            None => {
                let mut n = 1u64;
                loop {
                    let candidate = format!("profile-{n}");
                    if !projected.profiles.contains_key(&candidate) {
                        break candidate;
                    }
                    n += 1;
                }
            }
        };
        if projected.profiles.contains_key(&profile_id) {
            return Err(KernelError::Conflict(format!(
                "组合 id 已存在：{profile_id}"
            )));
        }
        self.log.append(
            "profile.created",
            "user",
            json!({ "profileId": profile_id, "name": name }),
        )?;
        Ok(profile_id)
    }

    pub fn add_plugin_to_profile(
        &mut self,
        profile_id: &str,
        plugin_id: &str,
    ) -> Result<(), KernelError> {
        let projected = self.project()?;
        let profile = projected
            .profiles
            .get(profile_id)
            .ok_or_else(|| KernelError::NotFound(format!("组合不存在：{profile_id}")))?;
        if !projected.plugins.contains_key(plugin_id) {
            return Err(KernelError::NotFound(format!(
                "插件未安装，不能加入组合：{plugin_id}"
            )));
        }
        if profile.plugin_ids.iter().any(|id| id == plugin_id) {
            return Ok(());
        }
        self.log.append(
            "profile.plugin.added",
            "user",
            json!({ "profileId": profile_id, "pluginId": plugin_id }),
        )?;
        Ok(())
    }

    pub fn remove_plugin_from_profile(
        &mut self,
        profile_id: &str,
        plugin_id: &str,
    ) -> Result<(), KernelError> {
        let projected = self.project()?;
        let profile = projected
            .profiles
            .get(profile_id)
            .ok_or_else(|| KernelError::NotFound(format!("组合不存在：{profile_id}")))?;
        if !profile.plugin_ids.iter().any(|id| id == plugin_id) {
            return Ok(());
        }
        self.log.append(
            "profile.plugin.removed",
            "user",
            json!({ "profileId": profile_id, "pluginId": plugin_id }),
        )?;
        Ok(())
    }

    /// sideload 确认页预检（`SRC-01` / `SRC-02` / `SRC-04` / `SRC-08`）：
    /// 只读检查目录、清单、入口、宿主能力、信任根与高风险能力，不落任何文件、不写事实。
    pub fn sideload_preview(&self, dir: &Path) -> Result<SideloadPreview, KernelError> {
        if !dir.is_dir() {
            return Err(KernelError::coded(
                "sideload.not-found",
                format!("找不到侧载目录：{}", dir.display()),
            ));
        }
        let manifest_path = dir.join("plugin.json");
        if !manifest_path.is_file() {
            return Err(KernelError::coded(
                "sideload.not-found",
                format!("侧载目录缺少 plugin.json：{}", dir.display()),
            ));
        }
        let manifest = Manifest::from_file(&manifest_path).map_err(|e| {
            KernelError::coded(
                "sideload.invalid-manifest",
                format!("插件清单校验失败：{e}"),
            )
        })?;
        let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        // Windows canonicalize 返回 `\\?\C://...` 扩展前缀；展示与记录时去掉前缀，保留可读路径。
        let path_label = canonical
            .display()
            .to_string()
            .strip_prefix(r"\\?\")
            .map(str::to_string)
            .unwrap_or_else(|| canonical.display().to_string());
        let (_dir_digest, files) = crate::bundle::dir_stats(dir)?;
        let artifact_sha256 = crate::publish::compute_artifact_sha256(dir)?;

        let mut blockers: Vec<SideloadBlocker> = Vec::new();
        // SRC-08：sideload 只放本机插件与纯主题；远程入口与外部服务器应用一律走审核。
        if manifest.runs != "local" {
            blockers.push(SideloadBlocker {
                code: "sideload.remote-entry-forbidden".into(),
                message: "SRC-08：sideload 只放本机插件与纯主题；runs=remote-entry 的应用与外部服务器应用不得侧载直装，一律走应用审核。".into(),
            });
        }
        if !matches!(
            manifest.data.where_.as_str(),
            "local-vault" | "local-vault+cloud-cipher"
        ) {
            blockers.push(SideloadBlocker {
                code: "sideload.remote-data-forbidden".into(),
                message: format!(
                    "SRC-08：数据位置 {} 属于平台数据库或运营者远端，不是本机插件；外部服务器应用不得侧载直装，一律走应用审核。",
                    manifest.data.where_
                ),
            });
        }
        if !manifest.host_version_ok(&self.host.version) {
            blockers.push(SideloadBlocker {
                code: "sideload.host-version".into(),
                message: format!(
                    "插件要求宿主版本 {}，当前宿主 {}。",
                    manifest.host_version, self.host.version
                ),
            });
        }
        let missing_needs = manifest.missing_required_needs(&self.host.capabilities);
        if !missing_needs.is_empty() {
            blockers.push(SideloadBlocker {
                code: "sideload.missing-host-need".into(),
                message: format!("宿主给不出必需能力：{}。", missing_needs.join(", ")),
            });
        }
        for (label, rel) in [
            ("panel", manifest.panel.as_deref()),
            ("engine", manifest.engine.as_deref()),
            ("main", manifest.main.as_deref()),
        ] {
            if let Some(rel) = rel {
                if !dir.join(rel).is_file() {
                    blockers.push(SideloadBlocker {
                        code: "sideload.entry-missing".into(),
                        message: format!("清单声明了 {label} 入口 {rel}，但包内缺少该文件。"),
                    });
                }
            }
        }

        // 验签规则同 PLG-15：配置信任根时强制验签；未配置信任根时如实标未验证放行。
        let registry_now = self.current_registry()?;
        let mut signature_status = "unverified".to_string();
        let mut signature_reason: Option<String> = None;
        let mut publisher: Option<String> = None;
        match &registry_now {
            None => {
                signature_reason = Some("trust-root-not-configured".into());
            }
            Some(registry) => match verify_package(dir, PackageKind::Plugin, registry) {
                Ok(verified) => {
                    signature_status = "verified".into();
                    publisher = Some(verified.publisher_id.clone());
                }
                Err(e) => {
                    let code = e.code().unwrap_or("signature.invalid").to_string();
                    signature_status = if code == "signature.missing" {
                        "unverified".into()
                    } else {
                        "invalid".into()
                    };
                    signature_reason = Some(code.clone());
                    blockers.push(SideloadBlocker {
                        code,
                        message: format!("宿主已配置发布者信任根，侧载包必须通过验签：{e}"),
                    });
                }
            },
        }

        // 安全公告：按 id + 版本 + 产物哈希匹配；critical 进 blockers（`SRC-05`）。
        let advisories: Vec<AdvisoryView> = match registry_now.as_ref() {
            Some(registry) => registry
                .advisories_for(&manifest.id, &manifest.version, Some(&artifact_sha256))
                .into_iter()
                .map(advisory_view)
                .collect(),
            None => Vec::new(),
        };
        for advisory in advisories.iter().filter(|item| item.severity == "critical") {
            blockers.push(SideloadBlocker {
                code: "advisory.blocked".into(),
                message: format!(
                    "安全公告（critical）：{} —— {}（{}）",
                    advisory.title, advisory.message, advisory.at
                ),
            });
        }
        let high_risk = sideload_risks(&manifest);
        let permissions: Vec<SideloadPermissionView> = manifest
            .permissions
            .iter()
            .map(|perm| SideloadPermissionView {
                id: perm.id.clone(),
                why: perm.why.clone(),
                high_risk: high_risk.iter().any(|risk| risk.id == perm.id),
            })
            .collect();
        let local_check_passed = blockers.is_empty();
        let conclusion = if local_check_passed {
            "未验证 · 本地检查通过".to_string()
        } else {
            "未验证 · 本地检查未通过".to_string()
        };
        let projected = self.project()?;
        let existing = projected.plugins.get(&manifest.id);
        let already_installed = existing.is_some();
        let same_as_installed = existing
            .and_then(|plugin| {
                plugin
                    .artifact_sha256
                    .as_deref()
                    .or(plugin.installed_hash.as_deref())
            })
            .map(|hash| hash == artifact_sha256)
            .unwrap_or(false);
        Ok(SideloadPreview {
            path: path_label,
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            runs: manifest.runs.clone(),
            host_version: manifest.host_version.clone(),
            publisher,
            artifact_sha256,
            files,
            signature_status,
            signature_reason,
            conclusion,
            local_check_passed,
            eligible: blockers.is_empty() && !already_installed,
            blockers,
            permissions,
            high_risk,
            already_installed,
            same_as_installed,
            auto_update: false,
            remote_endpoint: manifest.remote_endpoint.clone(),
            advisories,
        })
    }

    /// 显式侧载安装（`SRC-02` / `SRC-04` / `SRC-08`）：
    /// 由用户显式发起；必须携带预检页展示的产物哈希，哈希不符即拒绝；
    /// 高风险能力须在开发者模式下逐项确认；安装记录写来源类型 / 产物哈希 / 签名状态 / 标准版本 / 结论。
    pub fn install_sideload(
        &mut self,
        dir: &Path,
        expected_sha256: &str,
        developer_mode: bool,
        high_risk_confirmed: &[String],
    ) -> Result<(), KernelError> {
        self.require_full_control()?;
        let preview = self.sideload_preview(dir)?;
        if preview.already_installed {
            return Err(KernelError::coded(
                "sideload.already-installed",
                format!(
                    "插件已安装：{}；如需重新侧载请先卸载（卸载保留 keeps 数据）。",
                    preview.id
                ),
            ));
        }
        if let Some(blocker) = preview.blockers.iter().find(|item| {
            item.code == "sideload.remote-entry-forbidden"
                || item.code == "sideload.remote-data-forbidden"
        }) {
            let code = if blocker.code == "sideload.remote-entry-forbidden" {
                "sideload.remote-entry-forbidden"
            } else {
                "sideload.remote-data-forbidden"
            };
            return Err(KernelError::coded(code, blocker.message.clone()));
        }
        let expected = expected_sha256.trim().to_ascii_lowercase();
        if expected.is_empty() {
            return Err(KernelError::coded(
                "sideload.artifact-mismatch",
                "确认页缺少产物哈希（artifactSha256），拒绝侧载。",
            ));
        }
        if expected != preview.artifact_sha256 {
            return Err(KernelError::coded(
                "sideload.artifact-mismatch",
                format!(
                    "确认页哈希 {} 与当前目录摘要 {} 不一致（预检后包内容发生变化），已拒绝侧载。",
                    expected, preview.artifact_sha256
                ),
            ));
        }
        if let Some(blocker) = preview.blockers.first() {
            let code = match blocker.code.as_str() {
                "sideload.remote-entry-forbidden" => "sideload.remote-entry-forbidden",
                "sideload.remote-data-forbidden" => "sideload.remote-data-forbidden",
                "sideload.host-version" => "sideload.host-version",
                "sideload.missing-host-need" => "sideload.missing-host-need",
                "sideload.entry-missing" => "sideload.entry-missing",
                "advisory.blocked" => "advisory.blocked",
                "signature.missing" => "signature.missing",
                "signature.invalid" => "signature.invalid",
                "signature.revoked-key" => "signature.revoked-key",
                "signature.unknown-publisher" => "signature.unknown-publisher",
                "signature.listing-mismatch" => "signature.listing-mismatch",
                "publish.listing-invalid" => "publish.listing-invalid",
                "publish.listing-mismatch" => "publish.listing-mismatch",
                _ => "signature.invalid",
            };
            return Err(KernelError::coded(code, blocker.message.clone()));
        }
        let mut confirmed: Vec<String> = Vec::new();
        if !preview.high_risk.is_empty() {
            if !developer_mode {
                let labels = preview
                    .high_risk
                    .iter()
                    .map(|risk| format!("{}（{}）", risk.label, risk.id))
                    .collect::<Vec<_>>()
                    .join("、");
                return Err(KernelError::coded(
                    "sideload.high-risk-permission",
                    format!(
                        "该侧载插件声明高风险能力：{labels}；须在开发者模式下逐项确认后才能安装。"
                    ),
                ));
            }
            let missing: Vec<String> = preview
                .high_risk
                .iter()
                .filter(|risk| !high_risk_confirmed.iter().any(|item| item == &risk.id))
                .map(|risk| format!("{}（{}）", risk.label, risk.id))
                .collect();
            if !missing.is_empty() {
                return Err(KernelError::coded(
                    "sideload.high-risk-permission",
                    format!("以下高风险能力尚未逐项确认：{}。", missing.join("、")),
                ));
            }
            confirmed = preview
                .high_risk
                .iter()
                .map(|risk| risk.id.clone())
                .collect();
        }
        let origin = SideloadOrigin {
            path: preview.path.clone(),
            artifact_sha256: preview.artifact_sha256.clone(),
            conclusion: preview.conclusion.clone(),
            signature_status: preview.signature_status.clone(),
            publisher: preview.publisher.clone(),
            developer_mode,
            high_risk_confirmed: confirmed,
        };
        let source_label = format!("sideload:{}", preview.path);
        self.install_from_dir(dir, &source_label, InstallTrust::Direct, Some(&origin))
    }

    /// 只读校验本地插件源包（安装向导预检，ADR 0110 §4.2）：包存在、清单合法、
    /// 宿主版本/能力满足、已配置发布者信任根且验签通过、下架/公告策略允许。
    /// 不写入任何目录、状态或事实；与 `install` 的前置校验保持一致。
    pub fn precheck_source_install(&self, source_id: &str) -> Result<(), KernelError> {
        self.require_full_control()?;
        if !is_valid_plugin_id(source_id) {
            return Err(KernelError::coded(
                "plugin.shape",
                format!("非法插件包来源：{source_id}"),
            ));
        }
        let src = self.sources_dir.join(source_id);
        if !src.join("plugin.json").is_file() {
            return Err(KernelError::coded(
                "plugin.not-found",
                format!("找不到插件包：{source_id}"),
            ));
        }
        let manifest = Manifest::from_file(&src.join("plugin.json"))?;
        if !manifest.host_version_ok(&self.host.version) {
            return Err(KernelError::coded(
                "plugin.compat",
                format!(
                    "插件要求宿主版本 {}，当前宿主 {}",
                    manifest.host_version, self.host.version
                ),
            ));
        }
        let missing_needs = manifest.missing_required_needs(&self.host.capabilities);
        if !missing_needs.is_empty() {
            return Err(KernelError::coded(
                "plugin.compat",
                format!("宿主给不出必需能力：{}", missing_needs.join(", ")),
            ));
        }
        let Some(registry) = self.current_registry()? else {
            return Err(KernelError::coded(
                "signature.trust-root-missing",
                "未配置发布者信任根，无法验签插件包",
            ));
        };
        let verified = verify_package(&src, PackageKind::Plugin, &registry)?;
        check_install_policy(
            Some(&registry),
            &manifest.id,
            &manifest.version,
            Some(&verified.artifact_sha256),
            "official",
        )?;
        Ok(())
    }

    pub fn install(&mut self, source_id: &str) -> Result<(), KernelError> {
        self.require_full_control()?;
        if !is_valid_plugin_id(source_id) {
            return Err(KernelError::Validation(format!(
                "非法插件包来源：{source_id}"
            )));
        }
        let src = self.sources_dir.join(source_id);
        if !src.join("plugin.json").is_file() {
            return Err(KernelError::NotFound(format!("找不到插件包：{source_id}")));
        }
        self.install_from_dir(&src, source_id, InstallTrust::Direct, None)
    }

    fn install_from_dir(
        &mut self,
        src: &Path,
        source_label: &str,
        trust: InstallTrust<'_>,
        origin: Option<&SideloadOrigin>,
    ) -> Result<(), KernelError> {
        let manifest_path = src.join("plugin.json");
        if !manifest_path.is_file() {
            return Err(KernelError::NotFound(format!(
                "插件包缺少 plugin.json：{source_label}"
            )));
        }
        let manifest = Manifest::from_file(&manifest_path)?;

        // 验签在一切状态判断与落盘之前：验不过的包不碰用户目录、不写任何事实。
        let registry_now = self.current_registry()?;
        let mut expected_artifact_sha256: Option<String> =
            origin.map(|item| item.artifact_sha256.clone());
        let signature_fact: Value = match trust {
            InstallTrust::Direct => match registry_now.as_ref() {
                Some(registry) => {
                    let verified = verify_package(src, PackageKind::Plugin, registry)?;
                    expected_artifact_sha256 = Some(verified.artifact_sha256.clone());
                    verified_fact(&verified, "source")
                }
                None => unverified_fact(),
            },
            InstallTrust::Bundle(bundle_verified) => bundle_inherited_fact(bundle_verified),
        };

        let projected = self.project()?;
        if projected.plugins.contains_key(&manifest.id) {
            return Err(KernelError::Conflict(format!(
                "插件已安装：{}",
                manifest.id
            )));
        }
        if !manifest.host_version_ok(&self.host.version) {
            return Err(KernelError::Validation(format!(
                "插件要求宿主版本 {}，当前宿主 {}",
                manifest.host_version, self.host.version
            )));
        }
        let missing_needs = manifest.missing_required_needs(&self.host.capabilities);
        if !missing_needs.is_empty() {
            return Err(KernelError::NotAllowed(format!(
                "宿主给不出必需能力，插件不能安装：{}",
                missing_needs.join(", ")
            )));
        }
        // 下架 / critical 安全公告在落盘前拦截（`SRC-05`）；sideload 只消费安全公告，不消费下架表。
        let policy_sha = expected_artifact_sha256
            .clone()
            .or_else(|| crate::publish::compute_artifact_sha256(src).ok());
        let policy_source_type = if origin.is_some() {
            "sideload"
        } else {
            "official"
        };
        check_install_policy(
            registry_now.as_ref(),
            &manifest.id,
            &manifest.version,
            policy_sha.as_deref(),
            policy_source_type,
        )?;

        let dest_root = self.data_dir.join("plugins");
        fs::create_dir_all(&dest_root)?;
        let dest = dest_root.join(&manifest.id);
        if dest.exists() {
            return Err(KernelError::Conflict(format!(
                "插件目录已存在：{}",
                manifest.id
            )));
        }
        copy_dir_recursive(src, &dest)?;
        // 复制后复核摘要：防止验签与落盘之间内容漂移（TOCTOU）。
        if let Some(expected) = &expected_artifact_sha256 {
            let actual = crate::publish::compute_artifact_sha256(&dest);
            if actual.as_deref().ok() != Some(expected.as_str()) {
                let _ = fs::remove_dir_all(&dest);
                return Err(KernelError::coded(
                    "signature.invalid",
                    format!(
                        "复制后的插件包摘要与验签结果不一致，已中止安装：{}",
                        manifest.id
                    ),
                ));
            }
        }
        let (installed_sha256, installed_files) = crate::bundle::dir_stats(&dest)?;
        let is_sideload = origin.is_some();
        let conclusion = origin
            .map(|item| item.conclusion.clone())
            .unwrap_or_else(|| conclusion_for_signature(&signature_fact));
        let mut payload = json!({
            "source": source_label,
            "manifest": manifest,
            "installedSha256": installed_sha256,
            "installedFiles": installed_files,
            "signature": signature_fact,
            "standardVersion": crate::acceptance::STANDARD_VERSION,
            "sourceType": if is_sideload { "sideload" } else { "official" },
            "conclusion": conclusion,
            "autoUpdate": !is_sideload,
        });
        if let Some(record) = origin {
            let mut origin_payload = json!({
                "type": "sideload",
                "path": record.path,
                "artifactSha256": record.artifact_sha256,
                "conclusion": record.conclusion,
                "signatureStatus": record.signature_status,
                "autoUpdate": false,
                "developerMode": record.developer_mode,
            });
            if let Some(publisher) = &record.publisher {
                origin_payload["publisher"] = json!(publisher);
            }
            payload["origin"] = origin_payload;
            payload["developerMode"] = json!(record.developer_mode);
            if !record.high_risk_confirmed.is_empty() {
                payload["highRiskConfirmed"] = json!(record.high_risk_confirmed);
            }
        }
        if let Err(e) = self.log.append("plugin.installed", "user", payload) {
            let _ = fs::remove_dir_all(&dest);
            return Err(e);
        }
        Ok(())
    }

    /// 暂存一次插件更新（`PLG-13`）：先验签（配置信任根时）、检查版本必须递增、算权限差分与
    /// 控制权变化（`GEN-06`），把新版本放进 `plugins-pending/<id>` 并写 `plugin.update.staged`。
    /// 当前生效版本与数据不受影响，直到 `confirm_update` 明确确认。
    pub fn update(&mut self, source_id: &str) -> Result<(), KernelError> {
        self.require_full_control()?;
        if !is_valid_plugin_id(source_id) {
            return Err(KernelError::Validation(format!(
                "非法插件包来源：{source_id}"
            )));
        }
        let src = self.sources_dir.join(source_id);
        if !src.join("plugin.json").is_file() {
            return Err(KernelError::NotFound(format!("找不到插件包：{source_id}")));
        }
        self.stage_update_from_dir(&src, source_id)
    }

    /// 按包目录暂存更新（ADR 0072 / P1-A 前的最小入口）：外部发布者可直接把已签名新版本目录交给宿主，
    /// 不必先复制进宿主 `sourcesDir`；验签、版本递增、权限差分、信任变更与策略检查复用同一路径。
    pub fn stage_update_from_path(&mut self, dir: &Path) -> Result<(), KernelError> {
        if !dir.is_dir() || !dir.join("plugin.json").is_file() {
            return Err(KernelError::NotFound(format!(
                "找不到更新包目录或 plugin.json：{}",
                dir.display()
            )));
        }
        let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        self.stage_update_from_dir(dir, &format!("path:{}", canonical.display()))
    }

    fn stage_update_from_dir(&mut self, src: &Path, source_label: &str) -> Result<(), KernelError> {
        let manifest_path = src.join("plugin.json");
        if !manifest_path.is_file() {
            return Err(KernelError::NotFound(format!(
                "插件包缺少 plugin.json：{source_label}"
            )));
        }
        let manifest = Manifest::from_file(&manifest_path)?;
        let projected = self.project()?;
        let current = projected
            .plugins
            .get(&manifest.id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装，不能更新：{}", manifest.id)))?
            .clone();
        let old_version =
            crate::manifest::parse_semver(&current.manifest.version).ok_or_else(|| {
                KernelError::Validation(format!(
                    "已安装插件 {} 的版本号无法解析：{}",
                    manifest.id, current.manifest.version
                ))
            })?;
        let new_version = crate::manifest::parse_semver(&manifest.version).ok_or_else(|| {
            KernelError::Validation(format!("更新包版本号无法解析：{}", manifest.version))
        })?;
        if new_version <= old_version {
            return Err(KernelError::Validation(format!(
                "更新版本必须高于已安装版本：{} ≤ {}（版本不可变，改内容必须升版本）",
                manifest.version, current.manifest.version
            )));
        }
        if !manifest.host_version_ok(&self.host.version) {
            return Err(KernelError::Validation(format!(
                "插件要求宿主版本 {}，当前宿主 {}",
                manifest.host_version, self.host.version
            )));
        }
        let missing_needs = manifest.missing_required_needs(&self.host.capabilities);
        if !missing_needs.is_empty() {
            return Err(KernelError::NotAllowed(format!(
                "宿主给不出必需能力，插件不能更新：{}",
                missing_needs.join(", ")
            )));
        }

        // 验签在所有落盘与状态变化之前（同 install）；未配置信任根时如实标 unverified。
        let registry_now = self.current_registry()?;
        let mut expected_artifact_sha256: Option<String> = None;
        let signature_fact: Value = match &registry_now {
            Some(registry) => {
                let verified = verify_package(src, PackageKind::Plugin, registry)?;
                expected_artifact_sha256 = Some(verified.artifact_sha256.clone());
                verified_fact(&verified, "source")
            }
            None => unverified_fact(),
        };
        // 下架 / critical 安全公告阻止更新暂存（`SRC-05`）。
        let policy_sha = expected_artifact_sha256
            .clone()
            .or_else(|| crate::publish::compute_artifact_sha256(src).ok());
        check_install_policy(
            registry_now.as_ref(),
            &manifest.id,
            &manifest.version,
            policy_sha.as_deref(),
            &current.source_type,
        )?;
        let trust = self.detect_trust_change(&manifest.id, &signature_fact);

        let old_perms: BTreeSet<String> = current
            .manifest
            .permissions
            .iter()
            .map(|p| p.id.clone())
            .collect();
        let new_perms: BTreeSet<String> =
            manifest.permissions.iter().map(|p| p.id.clone()).collect();
        let permissions_added: Vec<String> = new_perms.difference(&old_perms).cloned().collect();
        let permissions_removed: Vec<String> = old_perms.difference(&new_perms).cloned().collect();

        let pending_root = self.data_dir.join("plugins-pending");
        fs::create_dir_all(&pending_root)?;
        let dest = pending_root.join(&manifest.id);
        if dest.exists() {
            fs::remove_dir_all(&dest)?;
        }
        copy_dir_recursive(src, &dest)?;
        if let Some(expected) = &expected_artifact_sha256 {
            let actual = crate::publish::compute_artifact_sha256(&dest);
            if actual.as_deref().ok() != Some(expected.as_str()) {
                let _ = fs::remove_dir_all(&dest);
                return Err(KernelError::coded(
                    "signature.invalid",
                    format!(
                        "复制后的更新包摘要与验签结果不一致，已中止暂存：{}",
                        manifest.id
                    ),
                ));
            }
        }
        let (installed_sha256, installed_files) = crate::bundle::dir_stats(&dest)?;
        let payload = json!({
            "pluginId": manifest.id,
            "fromVersion": current.manifest.version,
            "toVersion": manifest.version,
            "manifest": manifest,
            "source": source_label,
            "installedSha256": installed_sha256,
            "installedFiles": installed_files,
            "signature": signature_fact,
            "standardVersion": crate::acceptance::STANDARD_VERSION,
            "permissionsAdded": permissions_added,
            "permissionsRemoved": permissions_removed,
            "trust": trust,
        });
        if let Err(e) = self.log.append("plugin.update.staged", "user", payload) {
            let _ = fs::remove_dir_all(&dest);
            return Err(e);
        }
        Ok(())
    }

    /// 确认并应用暂存更新：复核暂存文件摘要 → 停用旧版本 → 替换目录 → 写 `plugin.updated`。
    /// 信任重置时清空授权与拒绝状态（用户需重新授权）；权限扩张时新权限未授予，启用前必须补授。
    /// 插件数据（`keeps`）与插件 id 原样保留。
    pub fn confirm_update(&mut self, plugin_id: &str) -> Result<(), KernelError> {
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?
            .clone();
        let pending = projected
            .pending_updates
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件没有待确认的更新：{plugin_id}")))?
            .clone();
        let pending_dir = self.data_dir.join("plugins-pending").join(plugin_id);
        if !pending_dir.is_dir() {
            return Err(KernelError::NotFound(format!(
                "暂存的更新目录不存在：{plugin_id}"
            )));
        }
        if let Some(expected) = pending.installed_hash.as_deref() {
            let (actual, _files) = crate::bundle::dir_stats(&pending_dir)?;
            if actual != expected {
                return Err(KernelError::coded(
                    "update.staged-tampered",
                    format!("暂存的更新文件已被改动，拒绝应用：{plugin_id}"),
                ));
            }
        }
        // 暂存后、确认前也可能出现新的下架或 critical 公告：确认时按当前注册表再复核一次。
        let registry_now = self.current_registry()?;
        let policy_sha = pending
            .signature
            .get("artifactSha256")
            .and_then(Value::as_str)
            .or(pending.installed_hash.as_deref())
            .or(plugin.artifact_sha256.as_deref());
        check_install_policy(
            registry_now.as_ref(),
            &pending.manifest.id,
            &pending.manifest.version,
            policy_sha,
            &plugin.source_type,
        )?;
        let active_dir = self.data_dir.join("plugins").join(plugin_id);
        if plugin.enabled {
            self.log.append(
                "plugin.disabled",
                "user",
                json!({ "pluginId": plugin_id, "reason": "update" }),
            )?;
        }
        self.fail_active_job_runs_for_plugin(plugin_id, "plugin-updated")?;
        self.revoke_job_authorizations_for_plugin(plugin_id, "host", Some("plugin-updated"))?;
        if active_dir.exists() {
            fs::remove_dir_all(&active_dir)?;
        }
        fs::rename(&pending_dir, &active_dir)?;
        let trust_reset = pending.trust.as_ref().map(|t| t.reset).unwrap_or(false);
        let payload = json!({
            "pluginId": plugin_id,
            "fromVersion": plugin.manifest.version,
            "toVersion": pending.manifest.version,
            "manifest": pending.manifest,
            "source": pending.source,
            "installedSha256": pending.installed_hash,
            "signature": pending.signature,
            "standardVersion": crate::acceptance::STANDARD_VERSION,
            "permissionsAdded": pending.permissions_added,
            "permissionsRemoved": pending.permissions_removed,
            "trust": pending.trust,
            "trustReset": trust_reset,
        });
        self.log.append("plugin.updated", "user", payload)?;
        Ok(())
    }

    /// 丢弃暂存的更新：当前版本继续可用。
    pub fn discard_update(&mut self, plugin_id: &str) -> Result<(), KernelError> {
        let projected = self.project()?;
        if !projected.pending_updates.contains_key(plugin_id) {
            return Err(KernelError::NotFound(format!(
                "插件没有待确认的更新：{plugin_id}"
            )));
        }
        let pending_dir = self.data_dir.join("plugins-pending").join(plugin_id);
        if pending_dir.exists() {
            fs::remove_dir_all(&pending_dir)?;
        }
        self.log.append(
            "plugin.update.discarded",
            "user",
            json!({ "pluginId": plugin_id, "reason": "user" }),
        )?;
        Ok(())
    }

    /// 读当前已安装版本（最近一次 install / update）的验签记录摘要，用于判断控制权是否变化。
    fn previous_verified_signature(
        &self,
        plugin_id: &str,
    ) -> Option<(String, Option<u64>, Option<String>)> {
        for fact in self.log.facts().iter().rev() {
            if fact.kind != "plugin.installed" && fact.kind != "plugin.updated" {
                continue;
            }
            let matches = fact
                .payload
                .get("manifest")
                .and_then(|manifest| manifest.get("id"))
                .and_then(Value::as_str)
                == Some(plugin_id);
            if !matches {
                continue;
            }
            let sig = fact.payload.get("signature")?;
            if sig.get("conclusion").and_then(Value::as_str) != Some("verified") {
                return None;
            }
            let publisher_id = sig.get("publisherId").and_then(Value::as_str)?.to_string();
            let epoch = sig.get("publisherControlEpoch").and_then(Value::as_u64);
            let key = sig
                .get("keyFingerprint")
                .and_then(Value::as_str)
                .map(str::to_string);
            return Some((publisher_id, epoch, key));
        }
        None
    }

    fn detect_trust_change(&self, plugin_id: &str, new_signature: &Value) -> Option<TrustChange> {
        if new_signature.get("conclusion").and_then(Value::as_str) != Some("verified") {
            return None;
        }
        let publisher_id = new_signature.get("publisherId")?.as_str()?.to_string();
        let epoch = new_signature.get("publisherControlEpoch")?.as_u64()?;
        let key = new_signature.get("keyFingerprint")?.as_str()?.to_string();
        let (prev_pub, prev_epoch, prev_key) = self.previous_verified_signature(plugin_id)?;
        let publisher_changed = prev_pub != publisher_id;
        let epoch_advanced = prev_epoch.map(|e| epoch > e).unwrap_or(false);
        let reset = publisher_changed || epoch_advanced;
        let reason = if publisher_changed {
            "publisher-changed"
        } else if epoch_advanced {
            "control-changed"
        } else if prev_key.as_deref() != Some(key.as_str()) {
            "key-rotated"
        } else {
            return None;
        };
        Some(TrustChange {
            reset,
            reason: reason.to_string(),
            previous_publisher_id: prev_pub,
            publisher_id,
            previous_control_epoch: prev_epoch,
            publisher_control_epoch: epoch,
            previous_key_fingerprint: prev_key,
            key_fingerprint: key,
        })
    }

    pub fn grant(&mut self, plugin_id: &str, permission: &str) -> Result<(), KernelError> {
        self.grant_with_tier(plugin_id, permission, None)
    }

    pub fn grant_with_tier(
        &mut self,
        plugin_id: &str,
        permission: &str,
        tier: Option<PermissionTier>,
    ) -> Result<(), KernelError> {
        self.require_full_control()?;
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if !plugin.manifest.declares_permission(permission) {
            return Err(KernelError::Validation(format!(
                "插件 {plugin_id} 未声明权限 {permission}"
            )));
        }
        if permission == "write-public-ledger" {
            let operator_ok = plugin
                .manifest
                .data
                .operator
                .as_deref()
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            if !operator_ok {
                return Err(KernelError::NotAllowed(format!(
                    "插件 {plugin_id} 未写清运营者（operator），不给「写公账」权限"
                )));
            }
        }
        let resolved = if plugin.manifest.runs == "remote-entry" {
            match tier {
                Some(PermissionTier::Once) => PermissionTier::Once,
                Some(PermissionTier::Permanent) => {
                    return Err(KernelError::NotAllowed(format!(
                        "远程入口 {plugin_id} 没有默认档，每次操作都要用户确认（只能授予仅这一次）"
                    )));
                }
                None => {
                    return Err(KernelError::Validation(format!(
                        "远程入口 {plugin_id} 没有默认档，授予时必须显式选择「仅这一次」"
                    )));
                }
            }
        } else {
            tier.or_else(|| plugin.manifest.recommended_tier(permission))
                .unwrap_or(PermissionTier::Permanent)
        };
        if plugin.granted_tier(permission) == Some(resolved) {
            return Ok(());
        }
        self.log.append(
            "permission.granted",
            "user",
            json!({
                "pluginId": plugin_id,
                "permission": permission,
                "tier": resolved.as_str(),
            }),
        )?;
        Ok(())
    }

    pub fn revoke(&mut self, plugin_id: &str, permission: &str) -> Result<(), KernelError> {
        self.require_full_control()?;
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if !plugin.manifest.declares_permission(permission) {
            return Err(KernelError::Validation(format!(
                "插件 {plugin_id} 未声明权限 {permission}"
            )));
        }
        if plugin.granted_tier(permission).is_none() {
            return Ok(());
        }
        self.log.append(
            "permission.revoked",
            "user",
            json!({ "pluginId": plugin_id, "permission": permission }),
        )?;
        // ADR 0069：撤销单项权限不再停用整个插件；只收尾依赖该权限的后台任务授权与活动 run。
        self.invalidate_job_dependents_for_permission(plugin, permission)?;
        Ok(())
    }

    /// 权限被撤销 / 拒绝时，只收尾依赖该权限的后台任务：
    /// 1) 对应 job 的活动 run 立即记失败（`permission.revoked`）；
    /// 2) 对应 job 尚未撤销的任务授权写 `job.authorization.revoked`（`reason=permission-revoked`）。
    fn invalidate_job_dependents_for_permission(
        &mut self,
        plugin: &InstalledPlugin,
        permission: &str,
    ) -> Result<(), KernelError> {
        let job_ids: Vec<String> = plugin
            .manifest
            .background_jobs
            .iter()
            .filter(|job| job.permission == permission)
            .map(|job| job.id.clone())
            .collect();
        if job_ids.is_empty() {
            return Ok(());
        }
        for job_id in &job_ids {
            self.fail_active_job_runs_for_job(&plugin.manifest.id, job_id, "permission.revoked")?;
        }
        let projected = self.project()?;
        for job_id in job_ids {
            let active = projected
                .job_authorizations
                .get(&(plugin.manifest.id.clone(), job_id.clone()))
                .map(|auth| auth.revoked_at_ms.is_none())
                .unwrap_or(false);
            if active {
                self.log.append(
                    "job.authorization.revoked",
                    "user",
                    json!({
                        "pluginId": plugin.manifest.id,
                        "jobId": job_id,
                        "by": "user",
                        "reason": "permission-revoked",
                    }),
                )?;
            }
        }
        Ok(())
    }

    /// 用户拒绝权限：记录拒绝事实（之后插件不能主动再问），并撤销已有授予。
    pub fn deny(&mut self, plugin_id: &str, permission: &str) -> Result<(), KernelError> {
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if !plugin.manifest.declares_permission(permission) {
            return Err(KernelError::Validation(format!(
                "插件 {plugin_id} 未声明权限 {permission}"
            )));
        }
        let had_grant = plugin.granted_tier(permission).is_some();
        if had_grant {
            self.log.append(
                "permission.revoked",
                "user",
                json!({ "pluginId": plugin_id, "permission": permission, "reason": "denied" }),
            )?;
            // ADR 0069：拒绝单项权限同样只降级对应功能，不停用整个插件。
            self.invalidate_job_dependents_for_permission(plugin, permission)?;
        }
        if !plugin.denied_permissions.contains(permission) {
            self.log.append(
                "permission.denied",
                "user",
                json!({ "pluginId": plugin_id, "permission": permission, "by": "user" }),
            )?;
        }
        Ok(())
    }

    /// 权限申请入口：插件主动再问在用户拒绝后会被拒绝（不落新请求事实），只有用户重新发起才可再弹窗。
    pub fn request_permission(
        &mut self,
        plugin_id: &str,
        permission: &str,
        initiated_by: &str,
    ) -> Result<PermissionRequestView, KernelError> {
        if !matches!(initiated_by, "plugin" | "user") {
            return Err(KernelError::Validation(
                "initiated_by 只能是 plugin 或 user".into(),
            ));
        }
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        let why = plugin
            .manifest
            .permissions
            .iter()
            .find(|p| p.id == permission)
            .map(|p| p.why.clone())
            .ok_or_else(|| {
                KernelError::Validation(format!("插件 {plugin_id} 未声明权限 {permission}"))
            })?;
        if initiated_by == "plugin" && plugin.denied_permissions.contains(permission) {
            return Err(KernelError::coded(
                "permission.denied",
                format!("用户已拒绝 {plugin_id} 的权限 {permission}，插件不能主动再问（需用户重新发起）"),
            ));
        }
        let recommended = plugin.manifest.recommended_tier(permission);
        let base = PermissionRequestView {
            plugin_id: plugin_id.to_string(),
            permission: permission.to_string(),
            why,
            recommended_tier: recommended.map(|t| t.as_str().to_string()),
            no_default_tier: plugin.manifest.runs == "remote-entry",
            granted: plugin.granted_tier(permission).is_some(),
            requested_at_ms: now_ms(),
        };
        if base.granted {
            return Ok(base);
        }
        let fact = self.log.append(
            "permission.requested",
            if initiated_by == "user" {
                "user"
            } else {
                "plugin"
            },
            json!({
                "pluginId": plugin_id,
                "permission": permission,
                "initiatedBy": initiated_by,
                "noDefaultTier": plugin.manifest.runs == "remote-entry",
            }),
        )?;
        Ok(PermissionRequestView {
            requested_at_ms: fact.time_ms,
            ..base
        })
    }

    pub fn enable(&mut self, plugin_id: &str) -> Result<(), KernelError> {
        self.require_full_control()?;
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if plugin.enabled {
            return Ok(());
        }
        let missing_needs = plugin
            .manifest
            .missing_required_needs(&self.host.capabilities);
        if !missing_needs.is_empty() {
            return Err(KernelError::NotAllowed(format!(
                "宿主给不出必需能力：{}",
                missing_needs.join(", ")
            )));
        }
        // ADR 0069：启用与权限解耦——权限是功能级门控；缺权时插件仍可启用，
        // 依赖缺失权限的功能在运行期返回 `permission.required` / `permission.denied`。
        self.log
            .append("plugin.enabled", "user", json!({ "pluginId": plugin_id }))?;
        Ok(())
    }

    pub fn disable(&mut self, plugin_id: &str, reason: &str) -> Result<(), KernelError> {
        self.require_full_control()?;
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if !plugin.enabled {
            return Ok(());
        }
        self.log.append(
            "plugin.disabled",
            "user",
            json!({ "pluginId": plugin_id, "reason": reason }),
        )?;
        self.fail_active_job_runs_for_plugin(plugin_id, "plugin-disabled")?;
        Ok(())
    }

    /// 通用插件卸载生命周期（所有插件共用，不是布局器专属）：
    /// 停用 → 撤销已授予权限 → 从所有 Profile 移出 → 删除数据目录里的插件副本 →
    /// 写 `plugin.uninstalled` 事实。插件业务数据目录按 `keeps` 保留（数据归用户），
    /// 重装走普通的 `install` 即可。
    pub fn uninstall(&mut self, plugin_id: &str) -> Result<(), KernelError> {
        self.require_full_control()?;
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?
            .clone();
        let manifest = plugin.manifest.clone();
        if plugin.enabled {
            self.log.append(
                "plugin.disabled",
                "user",
                json!({ "pluginId": plugin_id, "reason": "uninstalled" }),
            )?;
        }
        self.fail_active_job_runs_for_plugin(plugin_id, "plugin-removed")?;
        self.revoke_job_authorizations_for_plugin(plugin_id, "host", Some("plugin-uninstalled"))?;
        let granted: Vec<String> = plugin.granted_permissions.keys().cloned().collect();
        for permission in granted {
            self.log.append(
                "permission.revoked",
                "user",
                json!({
                    "pluginId": plugin_id,
                    "permission": permission,
                    "reason": "uninstalled",
                }),
            )?;
        }
        let mut cleaned_profiles = Vec::new();
        for profile in projected.profiles.values() {
            if profile.plugin_ids.iter().any(|id| id == plugin_id) {
                self.log.append(
                    "profile.plugin.removed",
                    "user",
                    json!({
                        "profileId": profile.id,
                        "pluginId": plugin_id,
                        "reason": "plugin-uninstalled",
                    }),
                )?;
                cleaned_profiles.push(profile.id.clone());
            }
        }
        let plugin_dir = self.data_dir.join("plugins").join(plugin_id);
        if plugin_dir.exists() {
            fs::remove_dir_all(&plugin_dir)?;
        }
        let pending_dir = self.data_dir.join("plugins-pending").join(plugin_id);
        if pending_dir.exists() {
            fs::remove_dir_all(&pending_dir)?;
        }
        let data_rel = data_rel_dir(&manifest);
        let data_retained = data_rel
            .as_ref()
            .map(|rel| self.data_dir.join(rel).is_dir())
            .unwrap_or(false);
        self.log.append(
            "plugin.uninstalled",
            "user",
            json!({
                "pluginId": plugin_id,
                "version": manifest.version,
                "keeps": manifest.keeps,
                "dataWhere": manifest.data.where_,
                "dataDir": data_rel,
                "dataRetained": data_retained,
                "profiles": cleaned_profiles,
            }),
        )?;
        Ok(())
    }

    fn verify_installed_files(&self, plugin: &InstalledPlugin) -> Result<(), KernelError> {
        let Some(expected) = plugin.installed_hash.as_deref() else {
            return Ok(());
        };
        let dir = self.data_dir.join("plugins").join(&plugin.manifest.id);
        let (actual, _files) = crate::bundle::dir_stats(&dir)?;
        if actual != expected {
            return Err(KernelError::NotAllowed(format!(
                "插件 {} 的安装文件已被改动，拒绝执行",
                plugin.manifest.id
            )));
        }
        Ok(())
    }

    fn consume_once_grants(&mut self, plugin_id: &str, action: &str) -> Result<(), KernelError> {
        self.consume_once_grants_except(plugin_id, action, &BTreeSet::new())
    }

    /// 消耗一次性权限；`reserved` 中的权限由已成功提议的动作占用，留到动作执行成功后按
    /// 动作闸规则消耗（ADR 0056 修正 once 档在 app.run 入口提前消耗的语义缺口）。
    fn consume_once_grants_except(
        &mut self,
        plugin_id: &str,
        action: &str,
        reserved: &BTreeSet<String>,
    ) -> Result<(), KernelError> {
        let once_permissions: Vec<String> = {
            let projected = self.project()?;
            let Some(plugin) = projected.plugins.get(plugin_id) else {
                return Ok(());
            };
            plugin
                .granted_permissions
                .iter()
                .filter(|(permission, tier)| {
                    **tier == PermissionTier::Once && !reserved.contains(permission.as_str())
                })
                .map(|(permission, _)| permission.clone())
                .collect()
        };
        for permission in once_permissions {
            self.log.append(
                "permission.consumed",
                "host",
                json!({
                    "pluginId": plugin_id,
                    "permission": permission,
                    "action": action,
                }),
            )?;
        }
        Ok(())
    }

    fn record_permission_used(
        &mut self,
        plugin_id: &str,
        permission: &str,
        tier: PermissionTier,
        action: &str,
        extra: Value,
    ) -> Result<(), KernelError> {
        let mut payload = json!({
            "pluginId": plugin_id,
            "permission": permission,
            "action": action,
            "tier": tier.as_str(),
        });
        if let (Some(base), Some(extras)) = (payload.as_object_mut(), extra.as_object()) {
            for (key, value) in extras {
                base.insert(key.clone(), value.clone());
            }
        }
        self.log.append("permission.used", "host", payload)?;
        Ok(())
    }

    fn apply_host_call(
        &mut self,
        plugin: &InstalledPlugin,
        action: &str,
        call: &crate::js_runtime::HostOpCall,
        run_actor: Option<(&str, &str)>,
    ) -> Result<Option<crate::capability::PublishedPluginEvent>, KernelError> {
        let plugin_id = plugin.manifest.id.as_str();
        match call.op.as_str() {
            "write-local-file" => {
                if !plugin.manifest.needs.contains_key("pick-write") {
                    return Err(KernelError::NotAllowed(format!(
                        "插件 {plugin_id} 未声明 needs.pick-write，宿主未提供写本机文件注入点"
                    )));
                }
                let tier = plugin.require_permission("write-local-file", action)?;
                let rel = safe_relative_target(call.name.as_deref().unwrap_or(""))?;
                let content = call.content.as_deref().unwrap_or("");
                let root = self.data_dir.join("host-outbox").join(plugin_id);
                let dest = root.join(&rel);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&dest, content.as_bytes())?;
                let rel_display = format!(
                    "host-outbox/{plugin_id}/{}",
                    rel.to_string_lossy().replace('\\', "/")
                );
                self.record_permission_used(
                    plugin_id,
                    "write-local-file",
                    tier,
                    action,
                    json!({
                        "op": "host.writeLocalFile",
                        "file": rel_display,
                        "bytes": content.len(),
                    }),
                )?;
                Ok(None)
            }
            "write-public-ledger" => {
                let operator_ok = plugin
                    .manifest
                    .data
                    .operator
                    .as_deref()
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
                if !operator_ok {
                    return Err(KernelError::NotAllowed(format!(
                        "插件 {plugin_id} 未写清运营者（operator），不能写公账"
                    )));
                }
                let tier = plugin.require_permission("write-public-ledger", action)?;
                let entry = call.content.as_deref().unwrap_or("");
                let ledger_dir = self.data_dir.join("public-ledger");
                fs::create_dir_all(&ledger_dir)?;
                let ledger_path = ledger_dir.join("ledger.jsonl");
                let mut file = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&ledger_path)?;
                let record = json!({
                    "timeMs": now_ms(),
                    "pluginId": plugin_id,
                    "operator": &plugin.manifest.data.operator,
                    "entry": entry,
                });
                writeln!(file, "{record}")?;
                self.record_permission_used(
                    plugin_id,
                    "write-public-ledger",
                    tier,
                    action,
                    json!({
                        "op": "host.appendPublicLedger",
                        "operator": &plugin.manifest.data.operator,
                        "bytes": entry.len(),
                    }),
                )?;
                Ok(None)
            }
            "export-external" => {
                if plugin.manifest.runs == "remote-entry" {
                    return Err(KernelError::NotAllowed(format!(
                        "远程入口 {plugin_id} 不能使用「导出到外部位置」（硬约束 6）"
                    )));
                }
                let tier = plugin.require_permission("export-external", action)?;
                let rel = safe_relative_target(call.target.as_deref().unwrap_or(""))?;
                let content = call.content.as_deref().unwrap_or("");
                let root = self.data_dir.join("external-exports").join(plugin_id);
                let dest = root.join(&rel);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&dest, content.as_bytes())?;
                let rel_display = format!(
                    "external-exports/{plugin_id}/{}",
                    rel.to_string_lossy().replace('\\', "/")
                );
                self.record_permission_used(
                    plugin_id,
                    "export-external",
                    tier,
                    action,
                    json!({
                        "op": "host.exportExternal",
                        "target": rel_display,
                        "bytes": content.len(),
                    }),
                )?;
                Ok(None)
            }
            "network" => {
                if !plugin.manifest.needs.contains_key("network") {
                    return Err(KernelError::NotAllowed(format!(
                        "插件 {plugin_id} 未声明 needs.network，宿主未提供联网注入点"
                    )));
                }
                let tier = plugin.require_permission("network", action)?;
                if !self.host.network_available {
                    return Err(KernelError::coded(
                        "remote.offline",
                        format!("当前离线：联网注入点如实不可用（{action}）"),
                    ));
                }
                let target = validate_network_target(call.target.as_deref().unwrap_or(""))?;
                let payload = call.content.as_deref().unwrap_or("");
                self.record_permission_used(
                    plugin_id,
                    "network",
                    tier,
                    action,
                    json!({
                        "op": "host.networkRequest",
                        "target": target,
                        "bytes": payload.len(),
                    }),
                )?;
                Ok(None)
            }
            "device-hardware" => {
                let tier = plugin.require_permission("device-hardware", action)?;
                let kind = call.target.as_deref().unwrap_or("").trim();
                if kind.is_empty() || kind.len() > 64 {
                    return Err(KernelError::Validation(
                        "硬件类型不能为空（最多 64 字符）".into(),
                    ));
                }
                self.record_permission_used(
                    plugin_id,
                    "device-hardware",
                    tier,
                    action,
                    json!({
                        "op": "host.useHardware",
                        "target": kind,
                    }),
                )?;
                Ok(None)
            }
            "propose-action" => {
                let raw = call.content.as_deref().unwrap_or("");
                let spec = precheck_action_proposal(raw, call.payload.as_deref())?;
                let (user_id, run_id) = run_actor
                    .ok_or_else(|| KernelError::Validation("动作提议缺少运行上下文".into()))?;
                let actor = ActorContext {
                    user_id: user_id.to_string(),
                    agent_run_id: run_id.to_string(),
                    plugin_id: plugin_id.to_string(),
                    source: crate::action::ActionSource::Plugin,
                    delegation_chain: vec![user_id.to_string(), run_id.to_string()],
                };
                let request = ActionRequest {
                    actor,
                    plugin_id: plugin_id.to_string(),
                    kind: spec.kind,
                    intent: spec.intent,
                    target: spec.target,
                    payload_sha256: spec.payload_sha256,
                    ttl_ms: spec.ttl_ms,
                };
                // 只提议：走完整动作闸前置校验并写 action.requested，批准/执行仍归用户与宿主。
                // 可选载荷由宿主暂存 action-payloads/（ADR 0056），不进入事实或运行输出。
                self.request_action_with_payload(
                    request,
                    call.payload.as_deref().map(str::as_bytes),
                )?;
                Ok(None)
            }
            "publish-event" => {
                let plugin_id = plugin.manifest.id.as_str();
                let event_id = call.name.as_deref().unwrap_or("").trim();
                let raw = call.content.as_deref().unwrap_or("");
                let payload: Value = if raw.trim().is_empty() {
                    json!({})
                } else {
                    serde_json::from_str(raw)
                        .map_err(|_| KernelError::coded("event.payload", "事件载荷不是合法 JSON"))?
                };
                let published = self.plan_plugin_event_publish(plugin_id, event_id, &payload)?;
                Ok(Some(published))
            }
            other => Err(KernelError::Validation(format!("未知宿主注入点：{other}"))),
        }
    }

    /// 宿主打开插件面板的统一入口：
    /// - `console-section` 槽位插件是只读控制台界面，读取面板 HTML 不写事实、不建数据目录、不触发权限；
    /// - 其他插件仍走 `open_panel` 的完整生命周期（写 `panel.opened`、远程入口权限与一次性授权消耗）。
    pub fn open_panel_for_host(&mut self, plugin_id: &str) -> Result<PanelResponse, KernelError> {
        if self.plugin_provides_role(plugin_id, "console-section") {
            self.read_console_section_panel(plugin_id)
        } else {
            self.open_panel(plugin_id)
        }
    }

    fn read_console_section_panel(&self, plugin_id: &str) -> Result<PanelResponse, KernelError> {
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if !plugin.enabled {
            return Err(plugin.blocked_error("打开面板"));
        }
        self.ensure_runtime_policy(plugin, "打开面板")?;
        if !plugin.manifest.provides_role("console-section") {
            return Err(KernelError::NotAllowed(format!(
                "插件不是控制台槽位提供者：{plugin_id}"
            )));
        }
        self.verify_installed_files(plugin)?;
        let panel_rel =
            plugin.manifest.panel.as_ref().ok_or_else(|| {
                KernelError::NotAllowed(format!("插件没有 panel 入口：{plugin_id}"))
            })?;
        let plugin_dir = self.data_dir.join("plugins").join(plugin_id);
        let canonical_root = fs::canonicalize(&plugin_dir)?;
        let panel_path = plugin_dir.join(panel_rel);
        let canonical_panel = fs::canonicalize(&panel_path)
            .map_err(|_| KernelError::NotFound(format!("面板文件不存在：{panel_rel}")))?;
        if !canonical_panel.starts_with(&canonical_root) {
            return Err(KernelError::NotAllowed("面板路径越出插件目录".into()));
        }
        let html = inject_panel_csp(&fs::read_to_string(&canonical_panel)?);
        Ok(PanelResponse {
            plugin_id: plugin_id.to_string(),
            html,
        })
    }

    pub fn open_panel(&mut self, plugin_id: &str) -> Result<PanelResponse, KernelError> {
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if !plugin.enabled {
            return Err(plugin.blocked_error("打开面板"));
        }
        self.ensure_runtime_policy(plugin, "打开面板")?;
        plugin.require_remote_entry_ready(self.host.network_available, "panel.open")?;
        self.verify_installed_files(plugin)?;
        let data_dir = self.ensure_plugin_data_dir(plugin)?;
        let panel_rel =
            plugin.manifest.panel.as_ref().ok_or_else(|| {
                KernelError::NotAllowed(format!("插件没有 panel 入口：{plugin_id}"))
            })?;
        let plugin_dir = self.data_dir.join("plugins").join(plugin_id);
        let canonical_root = fs::canonicalize(&plugin_dir)?;
        let panel_path = plugin_dir.join(panel_rel);
        let canonical_panel = fs::canonicalize(&panel_path)
            .map_err(|_| KernelError::NotFound(format!("面板文件不存在：{panel_rel}")))?;
        if !canonical_panel.starts_with(&canonical_root) {
            return Err(KernelError::NotAllowed("面板路径越出插件目录".into()));
        }
        let html = inject_panel_csp(&fs::read_to_string(&canonical_panel)?);
        if plugin.manifest.runs == "remote-entry" {
            let tier = plugin.require_permission("network", "panel.open")?;
            self.record_permission_used(
                plugin_id,
                "network",
                tier,
                "panel.open",
                json!({
                    "op": "remote.service",
                    "target": plugin.manifest.remote_endpoint,
                }),
            )?;
        }
        self.log.append(
            "panel.opened",
            "user",
            json!({
                "pluginId": plugin_id,
                "panel": panel_rel,
                "runs": &plugin.manifest.runs,
                "dataWhere": &plugin.manifest.data.where_,
                "dataOperator": &plugin.manifest.data.operator,
                "remoteEndpoint": &plugin.manifest.remote_endpoint,
                "dataDir": &data_dir,
            }),
        )?;
        if plugin.manifest.runs == "remote-entry" {
            self.consume_once_grants(plugin_id, "panel.open")?;
        }
        Ok(PanelResponse {
            plugin_id: plugin_id.to_string(),
            html,
        })
    }

    /// 在 Wasmtime 沙箱内运行插件的 WIT 引擎入口（不绑定组合，使用空配置）。
    /// 只有清单声明了 wasm-engine / crypto-sha256、插件已启用、引擎路径在插件目录内才放行。
    pub fn run_engine(
        &mut self,
        plugin_id: &str,
        label: &str,
        input: &str,
    ) -> Result<EngineRunResult, KernelError> {
        self.run_engine_with(plugin_id, label, input, &json!({}), None, false)
    }

    /// 工作区插件作用域引擎运行（S1 2C）：与 `run_app_workspace_scoped` 相同的边界——
    /// `engine.ran` 事实不落 label/hostLogs，不消耗实例级一次性授权；权限/启用门控由平台路由前置校验。
    pub fn run_engine_workspace_scoped(
        &mut self,
        plugin_id: &str,
        label: &str,
        input: &str,
    ) -> Result<EngineRunResult, KernelError> {
        self.run_engine_with(plugin_id, label, input, &json!({}), None, true)
    }

    /// 按某个 Profile 的生效配置运行引擎插件；插件必须在该组合的生效插件里。
    pub fn run_engine_in_profile(
        &mut self,
        profile_id: &str,
        plugin_id: &str,
        label: &str,
        input: &str,
    ) -> Result<EngineRunResult, KernelError> {
        let projected = self.project()?;
        let profile = projected
            .profiles
            .get(profile_id)
            .ok_or_else(|| KernelError::NotFound(format!("组合不存在：{profile_id}")))?;
        let (disabled, effective_config) = profile_effects(profile);
        if disabled.contains(plugin_id) || !profile.plugin_ids.iter().any(|id| id == plugin_id) {
            return Err(KernelError::NotAllowed(format!(
                "插件 {plugin_id} 不在组合 {profile_id} 的生效插件里（可能被补丁停用或未加入）"
            )));
        }
        let config = effective_config
            .get(plugin_id)
            .cloned()
            .unwrap_or_else(|| json!({}));
        self.run_engine_with(plugin_id, label, input, &config, Some(profile_id), false)
    }

    fn run_engine_with(
        &mut self,
        plugin_id: &str,
        label: &str,
        input: &str,
        config: &Value,
        profile_id: Option<&str>,
        workspace_scoped: bool,
    ) -> Result<EngineRunResult, KernelError> {
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if !plugin.enabled {
            return Err(plugin.blocked_error("运行引擎"));
        }
        self.ensure_runtime_policy(plugin, "运行引擎")?;
        let engine_rel =
            plugin.manifest.engine.as_ref().ok_or_else(|| {
                KernelError::NotAllowed(format!("插件没有 engine 入口：{plugin_id}"))
            })?;
        if !plugin.manifest.needs.contains_key("wasm-engine")
            || !plugin.manifest.needs.contains_key("crypto-sha256")
        {
            return Err(KernelError::NotAllowed(
                "插件清单未声明 wasm-engine / crypto-sha256，宿主不提供对应导入能力".into(),
            ));
        }
        self.verify_installed_files(plugin)?;
        plugin.require_remote_entry_ready(self.host.network_available, "engine.run")?;
        let read_tier = plugin.require_permission("read-local", "engine.run")?;
        let data_dir = self.ensure_plugin_data_dir(plugin)?;
        let plugin_dir = self.data_dir.join("plugins").join(plugin_id);
        let canonical_root = fs::canonicalize(&plugin_dir)?;
        let wasm_path = plugin_dir.join(engine_rel);
        let canonical_wasm = fs::canonicalize(&wasm_path)
            .map_err(|_| KernelError::NotFound(format!("引擎文件不存在：{engine_rel}")))?;
        if !canonical_wasm.starts_with(&canonical_root) {
            return Err(KernelError::NotAllowed("引擎路径越出插件目录".into()));
        }

        let label = {
            let trimmed = label.trim();
            if trimmed.is_empty() {
                "input.txt"
            } else {
                trimmed
            }
        };
        self.record_permission_used(plugin_id, "read-local", read_tier, "engine.run", json!({}))?;
        if plugin.manifest.runs == "remote-entry" {
            let net_tier = plugin.require_permission("network", "engine.run")?;
            self.record_permission_used(
                plugin_id,
                "network",
                net_tier,
                "engine.run",
                json!({
                    "op": "remote.service",
                    "target": &plugin.manifest.remote_endpoint,
                }),
            )?;
        }
        let output_res = crate::engine::run_engine_with_config(
            &canonical_wasm,
            label,
            input.as_bytes(),
            &config_to_string_map(config),
        );
        let consume_res = if workspace_scoped {
            Ok(())
        } else {
            self.consume_once_grants(plugin_id, "engine.run")
        };
        let output = output_res?;
        consume_res?;
        let mut payload = if workspace_scoped {
            // 工作区插件作用域：事实只落元信息，不落 label/hostLogs（防跨工作区/服务端可读泄露）。
            json!({
                "pluginId": plugin_id,
                "workspaceScoped": true,
                "outputRedacted": true,
                "bytes": output.bytes,
                "digest": output.digest,
                "verified": output.verified,
                "config": config,
                "dataWhere": &plugin.manifest.data.where_,
                "dataDir": &data_dir,
            })
        } else {
            json!({
                "pluginId": plugin_id,
                "label": label,
                "bytes": output.bytes,
                "digest": output.digest,
                "verified": output.verified,
                "hostLogs": output.host_logs,
                "config": config,
                "dataWhere": &plugin.manifest.data.where_,
                "dataDir": &data_dir,
            })
        };
        if let Some(profile_id) = profile_id {
            payload["profileId"] = json!(profile_id);
        }
        self.log.append("engine.ran", "user", payload)?;
        Ok(EngineRunResult {
            plugin_id: plugin_id.to_string(),
            profile_id: profile_id.map(str::to_string),
            label: label.to_string(),
            bytes: output.bytes,
            digest: output.digest,
            verified: output.verified,
            host_logs: output.host_logs,
        })
    }

    /// 在受限 QuickJS 沙箱内运行 TS/JS 应用插件的 `main` 入口（不绑定组合，使用空配置）。
    /// 必须声明 `js-runtime`；`crypto-sha256` 决定是否注入 `host.sha256`，未声明时调用会失败。
    pub fn run_app(&mut self, plugin_id: &str, input: &str) -> Result<AppRunResult, KernelError> {
        self.run_app_with(
            plugin_id,
            input,
            &json!({}),
            None,
            "local",
            None,
            false,
            false,
            true,
        )
    }

    /// 以指定宿主用户身份运行 JS 应用插件（HTTP 入口传会话用户名，ADR 0055）。
    pub fn run_app_as_user(
        &mut self,
        plugin_id: &str,
        input: &str,
        user_id: &str,
    ) -> Result<AppRunResult, KernelError> {
        self.run_app_with(
            plugin_id,
            input,
            &json!({}),
            None,
            user_id,
            None,
            false,
            false,
            true,
        )
    }

    /// 工作区插件作用域执行（S1 2C）：在共享内核上只做计算型运行——
    /// 不注入任何宿主副作用注入点（写文件/公账/导出/联网/硬件/动作提议/读上下文），
    /// `app.ran` 事实不落 `output`/`hostLogs`（防跨工作区或服务端可读泄露），
    /// 且不消耗实例级一次性授权。调用方（平台工作区路由）负责先行校验工作区启用/授权与实例级权限。
    pub fn run_app_workspace_scoped(
        &mut self,
        plugin_id: &str,
        input: &str,
        user_id: &str,
    ) -> Result<AppRunResult, KernelError> {
        self.run_app_with(
            plugin_id,
            input,
            &json!({}),
            None,
            user_id,
            None,
            false,
            true,
            true,
        )
    }

    fn app_config_for_profile(
        &self,
        profile_id: &str,
        plugin_id: &str,
    ) -> Result<Value, KernelError> {
        let projected = self.project()?;
        let profile = projected
            .profiles
            .get(profile_id)
            .ok_or_else(|| KernelError::NotFound(format!("组合不存在：{profile_id}")))?;
        let (disabled, effective_config) = profile_effects(profile);
        if disabled.contains(plugin_id) || !profile.plugin_ids.iter().any(|id| id == plugin_id) {
            return Err(KernelError::NotAllowed(format!(
                "插件 {plugin_id} 不在组合 {profile_id} 的生效插件里（可能被补丁停用或未加入）"
            )));
        }
        Ok(effective_config
            .get(plugin_id)
            .cloned()
            .unwrap_or_else(|| json!({})))
    }

    /// 按某个 Profile 的生效配置运行应用插件；插件必须在该组合的生效插件里。
    pub fn run_app_in_profile(
        &mut self,
        profile_id: &str,
        plugin_id: &str,
        input: &str,
    ) -> Result<AppRunResult, KernelError> {
        let config = self.app_config_for_profile(profile_id, plugin_id)?;
        self.run_app_with(
            plugin_id,
            input,
            &config,
            Some(profile_id),
            "local",
            None,
            false,
            false,
            true,
        )
    }

    /// 按某个 Profile 的生效配置以指定宿主用户身份运行应用插件（ADR 0055）。
    pub fn run_app_in_profile_as_user(
        &mut self,
        profile_id: &str,
        plugin_id: &str,
        input: &str,
        user_id: &str,
    ) -> Result<AppRunResult, KernelError> {
        let config = self.app_config_for_profile(profile_id, plugin_id)?;
        self.run_app_with(
            plugin_id,
            input,
            &config,
            Some(profile_id),
            user_id,
            None,
            false,
            false,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_app_with(
        &mut self,
        plugin_id: &str,
        input: &str,
        config: &Value,
        profile_id: Option<&str>,
        user_id: &str,
        bridge_password: Option<&str>,
        redact_output: bool,
        workspace_scoped: bool,
        record_facts: bool,
    ) -> Result<AppRunResult, KernelError> {
        let projected = self.project()?;
        let plugin = projected
            .plugins
            .get(plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?;
        if !plugin.enabled {
            return Err(plugin.blocked_error("运行应用插件"));
        }
        self.ensure_runtime_policy(plugin, "运行应用插件")?;
        let main_rel =
            plugin.manifest.main.as_ref().ok_or_else(|| {
                KernelError::NotAllowed(format!("插件没有 main 入口：{plugin_id}"))
            })?;
        if !plugin.manifest.needs.contains_key("js-runtime") {
            return Err(KernelError::NotAllowed(
                "插件清单未声明 js-runtime，宿主不提供 JS 运行时".into(),
            ));
        }
        self.verify_installed_files(plugin)?;
        plugin.require_remote_entry_ready(self.host.network_available, "app.run")?;
        let read_tier = plugin.require_permission("read-local", "app.run")?;
        let data_dir = if record_facts {
            self.ensure_plugin_data_dir(plugin)?
        } else {
            None
        };
        let plugin_dir = self.data_dir.join("plugins").join(plugin_id);
        let canonical_root = fs::canonicalize(&plugin_dir)?;
        let main_path = plugin_dir.join(main_rel);
        let canonical_main = fs::canonicalize(&main_path)
            .map_err(|_| KernelError::NotFound(format!("应用入口文件不存在：{main_rel}")))?;
        if !canonical_main.starts_with(&canonical_root) {
            return Err(KernelError::NotAllowed("应用入口路径越出插件目录".into()));
        }
        let source = fs::read_to_string(&canonical_main)?;

        let mut caps: Vec<&str> = Vec::new();
        if plugin.manifest.needs.contains_key("crypto-sha256") {
            caps.push("crypto-sha256");
        }
        let host_ops: Vec<&str> = if workspace_scoped {
            // 工作区插件作用域（S1 2C）：共享内核上仅计算型运行，不注入任何宿主副作用注入点。
            Vec::new()
        } else {
            plugin.allowed_host_ops()
        };
        if record_facts {
            self.record_permission_used(plugin_id, "read-local", read_tier, "app.run", json!({}))?;
            if plugin.manifest.runs == "remote-entry" {
                let net_tier = plugin.require_permission("network", "app.run")?;
                self.record_permission_used(
                    plugin_id,
                    "network",
                    net_tier,
                    "app.run",
                    json!({
                        "op": "remote.service",
                        "target": &plugin.manifest.remote_endpoint,
                    }),
                )?;
            }
        }
        let run_seq = self.log.facts().len() as u64 + 1;
        let run_id = format!("app-{run_seq:06}");
        let clean_user = {
            let raw = user_id.trim();
            let raw = if raw.is_empty() { "local" } else { raw };
            action::clean_text(raw, "userId", 64)?
        };
        let bridge_requested = bridge_password.is_some();
        let mut app_run_session: Option<Box<dyn AppRunSession>> = None;
        if let Some(password) = bridge_password {
            // 未注入扩展时 fail-closed：不启用扩展桥，也不静默降级成普通运行。
            let extension = self.app_run_extension.clone().ok_or_else(|| {
                KernelError::coded(
                    "domain.service-unavailable",
                    "未注入应用运行扩展服务，带桥运行入口不可用（fail-closed）",
                )
            })?;
            let request = AppRunRequest {
                plugin_id,
                user_id: &clean_user,
                run_id: &run_id,
                password,
                host_ops: host_ops.as_slice(),
            };
            app_run_session = Some(extension.begin_app_run(self, request)?);
        }
        let reader = app_run_session
            .as_ref()
            .and_then(|session| session.reader());
        let output_res = crate::js_runtime::run_js_with_host_ops_and_hook(
            &source, input, &caps, config, &host_ops, reader,
        );
        let mut host_err: Option<KernelError> = None;
        let mut published_events: Vec<crate::capability::PublishedPluginEvent> = Vec::new();
        let mut reserved_once: BTreeSet<String> = BTreeSet::new();
        if let Ok(out) = &output_res {
            // 动作提议先整体预检（数量/长度/形状/载荷上限与摘要），不通过时不应用本次运行的任何宿主操作（ADR 0055/0056）。
            let proposals: Vec<&crate::js_runtime::HostOpCall> = out
                .host_calls
                .iter()
                .filter(|call| call.op == "propose-action")
                .collect();
            let mut precheck_err: Option<KernelError> = None;
            if proposals.len() > MAX_ACTION_PROPOSALS_PER_RUN {
                precheck_err = Some(KernelError::coded(
                    "action.shape",
                    format!("每次运行最多提议 {MAX_ACTION_PROPOSALS_PER_RUN} 个动作"),
                ));
            } else {
                for call in &proposals {
                    let raw = call.content.as_deref().unwrap_or("");
                    if let Err(e) = precheck_action_proposal(raw, call.payload.as_deref()) {
                        precheck_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = precheck_err {
                host_err = Some(e);
            } else {
                for call in &out.host_calls {
                    match self.apply_host_call(
                        plugin,
                        "app.run",
                        call,
                        Some((&clean_user, &run_id)),
                    ) {
                        Ok(Some(published)) => published_events.push(published),
                        Ok(None) => {}
                        Err(e) => {
                            host_err = Some(e);
                            break;
                        }
                    }
                }
                // ADR 0056：本次运行成功提议、尚未在本次运行内直接使用的 once 档权限，
                // 不在 app.run 入口消耗，留给动作成功执行时按动作闸规则消耗。
                if host_err.is_none() && !workspace_scoped {
                    let direct_used: BTreeSet<&str> = out
                        .host_calls
                        .iter()
                        .filter(|call| call.op != "propose-action")
                        .filter_map(|call| match call.op.as_str() {
                            "write-local-file" => Some("write-local-file"),
                            "write-public-ledger" => Some("write-public-ledger"),
                            "export-external" => Some("export-external"),
                            "network" => Some("network"),
                            "device-hardware" => Some("device-hardware"),
                            _ => None,
                        })
                        .collect();
                    let projected_now = self.project()?;
                    for action in projected_now.actions.values() {
                        if action.plugin_id == plugin_id
                            && action.actor.agent_run_id == run_id
                            && action.tier == "once"
                            && action.kind != "read-local"
                            && !direct_used.contains(action.kind.as_str())
                        {
                            reserved_once.insert(action.kind.clone());
                        }
                    }
                }
            }
        }
        // 扩展会话在 JS 运行后补记审计（即使 JS 后续抛错/超时，已交付到插件内存的读取仍需留痕）。
        if let Some(session) = &app_run_session {
            session.audit(self)?;
        }
        let consume_res = if workspace_scoped || !record_facts {
            // 工作区作用域 / 只读事件投递不消耗实例级一次性授权，避免跨工作区影响全局权限状态。
            Ok(())
        } else {
            self.consume_once_grants_except(plugin_id, "app.run", &reserved_once)
        };
        let output = output_res?;
        if let Some(e) = host_err {
            return Err(e);
        }
        consume_res?;
        let parsed: Value = serde_json::from_str(&output.output_json)
            .unwrap_or_else(|_| Value::String(output.output_json.clone()));

        if record_facts {
            let mut payload = if workspace_scoped {
                // 工作区插件作用域：事实只落元信息，不落 output/hostLogs（防跨工作区/服务端可读泄露）。
                json!({
                    "pluginId": plugin_id,
                    "workspaceScoped": true,
                    "outputRedacted": true,
                    "config": config,
                    "dataWhere": &plugin.manifest.data.where_,
                    "dataDir": &data_dir,
                })
            } else if bridge_requested {
                // 带桥运行不得把 output/hostLogs 写进 app.ran（可能含正文）；扩展字段由注入会话提供。
                let mut fields = serde_json::Map::new();
                fields.insert("pluginId".to_string(), json!(plugin_id));
                if let Some(session) = &app_run_session {
                    if let Some(Value::Object(extra)) = session.fact_fields() {
                        for (key, value) in extra {
                            fields.insert(key, value);
                        }
                    }
                }
                fields.insert("config".to_string(), json!(config));
                fields.insert("dataWhere".to_string(), json!(&plugin.manifest.data.where_));
                fields.insert("dataDir".to_string(), json!(&data_dir));
                Value::Object(fields)
            } else {
                json!({
                    "pluginId": plugin_id,
                    "output": parsed,
                    "hostLogs": output.host_logs,
                    "config": config,
                    "dataWhere": &plugin.manifest.data.where_,
                    "dataDir": &data_dir,
                })
            };
            if redact_output {
                if let Some(obj) = payload.as_object_mut() {
                    obj.remove("output");
                    obj.remove("hostLogs");
                    obj.insert("capabilityRun".to_string(), json!(true));
                }
            }
            if let Some(profile_id) = profile_id {
                payload["profileId"] = json!(profile_id);
            }
            self.log.append("app.ran", "user", payload)?;
        }
        Ok(AppRunResult {
            plugin_id: plugin_id.to_string(),
            profile_id: profile_id.map(str::to_string),
            output: parsed,
            host_logs: output.host_logs,
            published_events,
        })
    }

    // ───────────── 动作待执行载荷托管（ADR 0056）─────────────

    fn action_payload_path(&self, action_id: &str) -> Option<PathBuf> {
        if action_id.is_empty()
            || action_id.len() > action::MAX_ACTION_ID_CHARS
            || !action_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        Some(
            self.data_dir
                .join("action-payloads")
                .join(format!("{action_id}.payload")),
        )
    }

    fn write_action_payload(&self, action_id: &str, bytes: &[u8]) -> Result<(), KernelError> {
        let path = self.action_payload_path(action_id).ok_or_else(|| {
            KernelError::Validation(format!("非法动作 id，不能托管载荷：{action_id}"))
        })?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("payload.tmp");
        fs::write(&tmp, bytes)?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    fn purge_action_payload(&self, action_id: &str) {
        if let Some(path) = self.action_payload_path(action_id) {
            let _ = fs::remove_file(path);
        }
    }

    fn purge_all_action_payloads(&self) {
        let dir = self.data_dir.join("action-payloads");
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// 顺带清理已过期动作的残留载荷（没有后台定时器，由动作/状态读取入口触发）。
    fn purge_expired_action_payloads(&self) {
        let Ok(projected) = self.project() else {
            return;
        };
        let now = now_ms();
        for action in projected.actions.values() {
            if now > action.expires_at_ms {
                self.purge_action_payload(&action.action_id);
            }
        }
    }

    // ───────────── 代理动作闸（ADR 0041）─────────────

    fn projected_action(&self, action_id: &str) -> Result<ActionView, KernelError> {
        let projected = self.project()?;
        projected
            .actions
            .get(action_id)
            .cloned()
            .ok_or_else(|| KernelError::NotFound(format!("动作不存在：{action_id}")))
    }

    /// 提交一个结构化动作请求：只记待确认事实，不执行任何动作。
    /// 权限运行时先放行（插件已启用、已声明并已授予对应权限范围），再进动作闸。
    pub fn request_action(&mut self, request: ActionRequest) -> Result<ActionView, KernelError> {
        self.require_full_control()?;
        self.request_action_with_payload(request, None)
    }

    /// 与 `request_action` 相同，但可附带待执行载荷（ADR 0056）：
    /// 载荷校验通过后暂存 `<data-dir>/action-payloads/<actionId>.payload`，
    /// 事实与视图只记 `payloadSha256` 与字节数，不落正文。
    pub(crate) fn request_action_with_payload(
        &mut self,
        request: ActionRequest,
        request_payload: Option<&[u8]>,
    ) -> Result<ActionView, KernelError> {
        let plugin_id = request.plugin_id.trim().to_string();
        action::clean_text(&plugin_id, "pluginId", 64)?;
        action::validate_actor(&request.actor, &plugin_id)?;
        action::validate_kind(&request.kind)?;
        let intent = action::clean_text(&request.intent, "intent", 200)?;
        let mut target = action::clean_text(&request.target, "target", 300)?;
        if request.kind == "network" {
            target = validate_network_target(&target)?;
        }
        let payload_sha256 = action::validate_payload_sha(request.payload_sha256.as_deref())?;
        if let Some(bytes) = request_payload {
            if bytes.len() > action::MAX_ACTION_PAYLOAD_BYTES {
                return Err(KernelError::coded(
                    "action.payload-too-large",
                    format!(
                        "动作载荷不能超过 {} 字节（256 KiB）",
                        action::MAX_ACTION_PAYLOAD_BYTES
                    ),
                ));
            }
            let actual = crate::digest::content_sha256_hex(bytes);
            if payload_sha256.as_deref() != Some(actual.as_str()) {
                return Err(KernelError::coded(
                    "action.payload-mismatch",
                    "动作载荷摘要与 payloadSha256 不一致",
                ));
            }
        }
        let ttl_ms = action::resolve_ttl_ms(request.ttl_ms)?;
        let projected = self.project()?;
        if projected.action_gate_frozen {
            return Err(KernelError::coded(
                "action.gate-frozen",
                "动作闸已急停冻结：先恢复再提议新动作",
            ));
        }
        let plugin = projected
            .plugins
            .get(&plugin_id)
            .ok_or_else(|| KernelError::NotFound(format!("插件未安装：{plugin_id}")))?
            .clone();
        if !plugin.enabled {
            return Err(KernelError::coded(
                "action.plugin-disabled",
                format!("插件未启用，不能为它放行动作：{plugin_id}"),
            ));
        }
        let tier = plugin.require_permission(&request.kind, "action.request")?;
        let tier_text = action::tier_str(tier).to_string();
        let consequence = action::consequence(
            &request.kind,
            &target,
            plugin.manifest.data.operator.as_deref(),
        );
        let seq = self.log.facts().len() as u64 + 1;
        let action_id = format!("act-{seq:06}");
        let requested_at_ms = now_ms();
        let expires_at_ms = requested_at_ms.saturating_add(ttl_ms);
        let actor = request.actor.clone();
        let source_untrusted = actor.source.is_untrusted();
        let actor_fact = format!("agent:{}", actor.agent_run_id);
        let mut fact_payload = action::requested_payload(
            &action_id,
            &actor,
            &request.kind,
            &intent,
            &target,
            &consequence,
            payload_sha256.as_deref(),
            &tier_text,
            expires_at_ms,
        );
        let payload_bytes = request_payload.map(|bytes| bytes.len() as u64);
        if let Some(bytes) = payload_bytes {
            fact_payload["payloadBytes"] = json!(bytes);
        }
        if let Some(bytes) = request_payload {
            self.write_action_payload(&action_id, bytes)?;
        }
        let fact = match self.log.append_at(
            "action.requested",
            requested_at_ms,
            &actor_fact,
            fact_payload,
        ) {
            Ok(fact) => fact,
            Err(e) => {
                self.purge_action_payload(&action_id);
                return Err(e);
            }
        };
        Ok(ActionView {
            action_id,
            status: ActionStatus::PendingConfirmation,
            actor,
            plugin_id,
            permission: request.kind.clone(),
            kind: request.kind,
            intent,
            target,
            consequence,
            payload_sha256,
            payload_bytes,
            source_untrusted,
            requires_confirmation: true,
            tier: tier_text,
            requested_at_ms: fact.time_ms,
            expires_at_ms,
            decided_at_ms: None,
            decided_by: None,
            decision_reason: None,
            completed_at_ms: None,
            failure: None,
            receipt: None,
            reversed_at_ms: None,
            reversal_reason: None,
        })
    }

    /// 宿主确认/拒绝：批准是单次的，且绑定请求有效期；拒绝按用户拒绝落 `action.denied`。
    pub fn decide_action(
        &mut self,
        action_id: &str,
        approve: bool,
        decider: &str,
        note: Option<&str>,
    ) -> Result<ActionView, KernelError> {
        self.require_full_control()?;
        let action_id = action::clean_text(action_id, "actionId", action::MAX_ACTION_ID_CHARS)?;
        let decider = action::clean_text(decider, "decider", 64)?;
        let note = match note {
            Some(raw) if !raw.trim().is_empty() => Some(action::clean_text(raw, "note", 200)?),
            _ => None,
        };
        let action = self.projected_action(&action_id)?;
        let projected = self.project()?;
        if projected.action_gate_frozen {
            return Err(KernelError::coded(
                "action.gate-frozen",
                "动作闸已急停冻结：不能批准或拒绝动作",
            ));
        }
        if action.status != ActionStatus::PendingConfirmation {
            return Err(KernelError::coded(
                "action.state",
                format!("动作不在待确认状态：{}", action.status.as_str()),
            ));
        }
        if now_ms() > action.expires_at_ms {
            self.log.append(
                "action.denied",
                &decider,
                json!({
                    "actionId": action.action_id,
                    "pluginId": action.plugin_id,
                    "kind": action.kind,
                    "permission": action.permission,
                    "reason": "expired",
                    "by": decider,
                }),
            )?;
            self.purge_action_payload(&action.action_id);
            return Err(KernelError::coded("action.expired", "动作请求已过期"));
        }
        if approve {
            self.log.append(
                "action.approved",
                &decider,
                json!({
                    "actionId": action.action_id,
                    "pluginId": action.plugin_id,
                    "kind": action.kind,
                    "permission": action.permission,
                    "decider": decider,
                    "note": note,
                    "expiresAtMs": action.expires_at_ms,
                }),
            )?;
        } else {
            let reason = note.unwrap_or_else(|| "user-denied".to_string());
            self.log.append(
                "action.denied",
                &decider,
                json!({
                    "actionId": action.action_id,
                    "pluginId": action.plugin_id,
                    "kind": action.kind,
                    "permission": action.permission,
                    "reason": reason,
                    "by": decider,
                }),
            )?;
            self.purge_action_payload(&action.action_id);
        }
        self.projected_action(&action_id)
    }

    /// 宿主执行动作后回写结果；执行前再次核对插件仍启用、权限仍授予、未过期/未急停。
    /// 一次性权限在动作成功执行后消耗；失败或权限被撤销都不会消耗。
    pub fn complete_action(
        &mut self,
        action_id: &str,
        success: bool,
        error_code: Option<&str>,
    ) -> Result<ActionView, KernelError> {
        self.require_full_control()?;
        self.complete_action_inner(action_id, success, error_code, None)
    }

    fn complete_action_inner(
        &mut self,
        action_id: &str,
        success: bool,
        error_code: Option<&str>,
        receipt: Option<crate::action::ActionReceipt>,
    ) -> Result<ActionView, KernelError> {
        let action_id = action::clean_text(action_id, "actionId", action::MAX_ACTION_ID_CHARS)?;
        let error_code = match error_code {
            Some(raw) if !raw.trim().is_empty() => Some(action::clean_text(raw, "errorCode", 64)?),
            _ => None,
        };
        let action = self.projected_action(&action_id)?;
        let projected = self.project()?;
        if projected.action_gate_frozen {
            self.purge_action_payload(&action.action_id);
            return Err(KernelError::coded(
                "action.gate-frozen",
                "动作闸已急停冻结：批准已作废，不能执行动作",
            ));
        }
        if action.status != ActionStatus::Approved {
            return Err(KernelError::coded(
                "action.state",
                format!("动作不在已批准待执行状态：{}", action.status.as_str()),
            ));
        }
        if now_ms() > action.expires_at_ms {
            self.log.append(
                "action.failed",
                "host",
                json!({
                    "actionId": action.action_id,
                    "pluginId": action.plugin_id,
                    "kind": action.kind,
                    "permission": action.permission,
                    "error": "expired",
                }),
            )?;
            self.purge_action_payload(&action.action_id);
            return Err(KernelError::coded("action.expired", "动作批准已过期"));
        }
        let still_allowed = projected
            .plugins
            .get(&action.plugin_id)
            .map(|plugin| plugin.enabled && plugin.granted_tier(&action.kind).is_some())
            .unwrap_or(false);
        if !still_allowed {
            self.log.append(
                "action.failed",
                "host",
                json!({
                    "actionId": action.action_id,
                    "pluginId": action.plugin_id,
                    "kind": action.kind,
                    "permission": action.permission,
                    "error": "permission.revoked",
                }),
            )?;
            self.purge_action_payload(&action.action_id);
            return self.projected_action(&action_id);
        }
        if success {
            let mut fact_payload = json!({
                "actionId": action.action_id,
                "pluginId": action.plugin_id,
                "kind": action.kind,
                "permission": action.permission,
            });
            if let Some(receipt) = &receipt {
                fact_payload["receipt"] = json!(receipt);
            }
            self.log.append("action.executed", "host", fact_payload)?;
            if action.tier == "once" {
                self.log.append(
                    "permission.consumed",
                    "host",
                    json!({
                        "pluginId": action.plugin_id,
                        "permission": action.permission,
                        "action": "action.execute",
                        "actionId": action.action_id,
                    }),
                )?;
            }
        } else {
            let error = error_code.unwrap_or_else(|| "action.failed".to_string());
            self.log.append(
                "action.failed",
                "host",
                json!({
                    "actionId": action.action_id,
                    "pluginId": action.plugin_id,
                    "kind": action.kind,
                    "permission": action.permission,
                    "error": error,
                }),
            )?;
        }
        self.purge_action_payload(&action.action_id);
        self.projected_action(&action_id)
    }

    fn fail_action_execution(
        &mut self,
        action: &ActionView,
        error: &str,
    ) -> Result<(), KernelError> {
        self.log.append(
            "action.failed",
            "host",
            json!({
                "actionId": action.action_id,
                "pluginId": action.plugin_id,
                "kind": action.kind,
                "permission": action.permission,
                "error": error,
            }),
        )?;
        self.purge_action_payload(&action.action_id);
        Ok(())
    }

    /// 宿主参考动作执行器（ADR 0056）：仅对已批准/未冻结/未过期的 `write-local-file`
    /// 动作，校验托管载荷摘要后真实写入 `host-outbox/{pluginId}/…`，成功复用
    /// `complete_action` 状态机落 `action.executed` 回执并消耗 once 档；失败落 `action.failed`。
    /// 不是自动执行器：必须由宿主 API/控制台在用户批准后显式调用，且只处理这一种动作类型。
    pub fn execute_action_reference(
        &mut self,
        action_id: &str,
        executor: &str,
    ) -> Result<ActionView, KernelError> {
        self.require_full_control()?;
        let action_id = action::clean_text(action_id, "actionId", action::MAX_ACTION_ID_CHARS)?;
        let _executor = action::clean_text(executor, "executor", 64)?;
        let action = self.projected_action(&action_id)?;
        let projected = self.project()?;
        if projected.action_gate_frozen {
            self.purge_action_payload(&action.action_id);
            return Err(KernelError::coded(
                "action.gate-frozen",
                "动作闸已急停冻结：不能执行动作",
            ));
        }
        if action.status != ActionStatus::Approved {
            return Err(KernelError::coded(
                "action.state",
                format!("动作不在已批准待执行状态：{}", action.status.as_str()),
            ));
        }
        if now_ms() > action.expires_at_ms {
            self.log.append(
                "action.failed",
                "host",
                json!({
                    "actionId": action.action_id,
                    "pluginId": action.plugin_id,
                    "kind": action.kind,
                    "permission": action.permission,
                    "error": "expired",
                }),
            )?;
            self.purge_action_payload(&action.action_id);
            return Err(KernelError::coded("action.expired", "动作批准已过期"));
        }
        if action.kind != "write-local-file" {
            return Err(KernelError::coded(
                "action.unsupported",
                format!(
                    "参考执行器本切片只支持 write-local-file，不执行：{}",
                    action.kind
                ),
            ));
        }
        let Some(plugin) = projected.plugins.get(&action.plugin_id) else {
            self.fail_action_execution(&action, "plugin-disabled")?;
            return self.projected_action(&action_id);
        };
        match plugin.granted_tier(&action.kind) {
            None => {
                self.fail_action_execution(&action, "permission.revoked")?;
                return self.projected_action(&action_id);
            }
            Some(tier) if action::tier_str(tier) != action.tier => {
                self.fail_action_execution(&action, "permission.tier-changed")?;
                return self.projected_action(&action_id);
            }
            Some(_) => {}
        }
        if !plugin.enabled {
            self.fail_action_execution(&action, "plugin-disabled")?;
            return self.projected_action(&action_id);
        }
        let Some(expected_sha) = action.payload_sha256.as_deref() else {
            self.fail_action_execution(&action, "payload-missing")?;
            return Err(KernelError::coded(
                "action.payload-missing",
                "动作没有托管载荷（缺少 payloadSha256）",
            ));
        };
        let Some(payload_path) = self.action_payload_path(&action.action_id) else {
            self.fail_action_execution(&action, "invalid-action-id")?;
            return Err(KernelError::Validation("动作 id 非法".into()));
        };
        let bytes = match fs::read(&payload_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.fail_action_execution(&action, "payload-missing")?;
                return Err(KernelError::coded(
                    "action.payload-missing",
                    "待执行载荷不存在或已被清理",
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let actual_sha = crate::digest::content_sha256_hex(&bytes);
        if actual_sha != expected_sha {
            self.fail_action_execution(&action, "payload-mismatch")?;
            return Err(KernelError::coded(
                "action.payload-mismatch",
                "待执行载荷摘要校验失败，已作废并清理载荷",
            ));
        }
        let rel = match safe_relative_target(&action.target) {
            Ok(rel) => rel,
            Err(_) => {
                self.fail_action_execution(&action, "invalid-target")?;
                return Err(KernelError::coded(
                    "action.target",
                    "动作目标不是合法相对路径，拒绝写入",
                ));
            }
        };
        let root = self.data_dir.join("host-outbox").join(&action.plugin_id);
        let dest = root.join(&rel);
        if let Some(parent) = dest.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                self.fail_action_execution(&action, "io-error")?;
                return Err(e.into());
            }
        }
        if let Err(e) = fs::write(&dest, &bytes) {
            self.fail_action_execution(&action, "io-error")?;
            return Err(e.into());
        }
        let rel_display = rel.to_string_lossy().replace('\\', "/");
        let receipt = crate::action::ActionReceipt {
            path: format!("host-outbox/{}/{}", action.plugin_id, rel_display),
            bytes: bytes.len() as u64,
            sha256: actual_sha,
        };
        let result = self.complete_action_inner(&action_id, true, None, Some(receipt));
        self.purge_action_payload(&action.action_id);
        result
    }

    /// 宿主完成补偿后登记回滚；内核只记事实，不声称自动回滚外部副作用。
    pub fn reverse_action(
        &mut self,
        action_id: &str,
        by: &str,
        reason: &str,
    ) -> Result<ActionView, KernelError> {
        self.require_full_control()?;
        let action_id = action::clean_text(action_id, "actionId", action::MAX_ACTION_ID_CHARS)?;
        let by = action::clean_text(by, "by", 64)?;
        let reason = action::clean_text(reason, "reason", 200)?;
        let action = self.projected_action(&action_id)?;
        if action.status != ActionStatus::Executed {
            return Err(KernelError::coded(
                "action.state",
                format!("只有已执行的动作可登记回滚：{}", action.status.as_str()),
            ));
        }
        self.log.append(
            "action.reversed",
            &by,
            json!({
                "actionId": action.action_id,
                "pluginId": action.plugin_id,
                "kind": action.kind,
                "permission": action.permission,
                "reason": reason,
                "by": by,
            }),
        )?;
        self.projected_action(&action_id)
    }

    /// 全局急停：冻结闸门，作废所有待确认/已批准未执行的动作。
    pub fn freeze_actions(
        &mut self,
        by: &str,
        reason: &str,
    ) -> Result<ActionGateStatus, KernelError> {
        let by = action::clean_text(by, "by", 64)?;
        let reason = action::clean_text(reason, "reason", 200)?;
        let projected = self.project()?;
        if projected.action_gate_frozen {
            return self.action_gate_status();
        }
        let active: Vec<ActionView> = projected
            .actions
            .values()
            .filter(|item| {
                matches!(
                    item.status,
                    ActionStatus::PendingConfirmation | ActionStatus::Approved
                )
            })
            .cloned()
            .collect();
        let cancelled: Vec<String> = active.iter().map(|item| item.action_id.clone()).collect();
        self.log.append(
            "action.gate.frozen",
            &by,
            json!({ "by": by, "reason": reason, "cancelled": cancelled }),
        )?;
        for item in active {
            self.log.append(
                "action.denied",
                "gate",
                json!({
                    "actionId": item.action_id,
                    "pluginId": item.plugin_id,
                    "kind": item.kind,
                    "permission": item.permission,
                    "reason": "gate-frozen",
                    "by": "gate",
                }),
            )?;
        }
        // 急停同时作废待确认 / 已批准未执行的能力调用（ADR 0073）。
        let active_capabilities: Vec<CapabilityInvocationView> = projected
            .capability_invocations
            .values()
            .filter(|item| {
                matches!(
                    item.status,
                    CapabilityInvocationStatus::PendingConfirmation
                        | CapabilityInvocationStatus::Approved
                )
            })
            .cloned()
            .collect();
        for item in active_capabilities {
            self.log.append(
                "capability.denied",
                "gate",
                json!({
                    "invocationId": item.invocation_id,
                    "pluginId": item.plugin_id,
                    "actionId": item.action_id,
                    "by": "gate",
                    "reason": "gate-frozen",
                }),
            )?;
        }
        // 急停销毁全部待执行载荷（ADR 0056 / ADR 0073）。
        self.purge_all_action_payloads();
        self.purge_all_capability_payloads();
        self.action_gate_status()
    }

    pub fn resume_actions(&mut self, by: &str) -> Result<ActionGateStatus, KernelError> {
        let by = action::clean_text(by, "by", 64)?;
        let projected = self.project()?;
        if !projected.action_gate_frozen {
            return self.action_gate_status();
        }
        self.log
            .append("action.gate.resumed", &by, json!({ "by": by }))?;
        self.action_gate_status()
    }

    pub fn list_actions(&self) -> Result<Vec<ActionView>, KernelError> {
        self.purge_expired_action_payloads();
        let projected = self.project()?;
        Ok(projected.actions.values().cloned().collect())
    }

    pub fn action_gate_status(&self) -> Result<ActionGateStatus, KernelError> {
        self.purge_expired_action_payloads();
        let projected = self.project()?;
        let mut status = ActionGateStatus {
            frozen: projected.action_gate_frozen,
            pending_confirmation: 0,
            approved: 0,
            executed: 0,
            denied: 0,
            failed: 0,
            reversed: 0,
            total: projected.actions.len(),
        };
        for item in projected.actions.values() {
            match item.status {
                ActionStatus::PendingConfirmation => status.pending_confirmation += 1,
                ActionStatus::Approved => status.approved += 1,
                ActionStatus::Executed => status.executed += 1,
                ActionStatus::Denied => status.denied += 1,
                ActionStatus::Failed => status.failed += 1,
                ActionStatus::Reversed => status.reversed += 1,
            }
        }
        Ok(status)
    }

    // ───────────── 公开只读页（对外服务面最小纵切）─────────────

    /// 执行公开只读页：按声明路径匹配已启用且已授权的公开页面，以 `{"path": <route>}`
    /// 调用其只读动作（清单约束：`sideEffect = read`、`confirm = false`、`binding.entry = app`，
    /// 且声明了 `needs.public-entry`；调用前额外要求 `network` 权限已授予）。
    ///
    /// 未声明、插件未启用、宿主缺能力、策略拒绝或权限不足统一返回 `public.not-found`
    /// （对外 fail-closed，不泄露插件是否存在/被停用等细节）；输入校验或动作执行失败返回具体
    /// 内核错误，由公开服务层转成不泄露细节的通用错误页。
    pub fn run_public_page(&mut self, route_path: &str) -> Result<Value, KernelError> {
        let not_found = || KernelError::coded("public.not-found", "公开页面不存在或未公开");
        let (plugin_id, action_id, input) = {
            let projected = self.project()?;
            let mut matching: Vec<_> = projected
                .plugins
                .values()
                .filter_map(|plugin| {
                    plugin
                        .manifest
                        .public_pages
                        .iter()
                        .find(|page| page.path == route_path)
                        .map(|page| (plugin, page))
                })
                .collect();
            matching.sort_by(|left, right| left.0.manifest.id.cmp(&right.0.manifest.id));
            let mut chosen: Option<(String, String, Value)> = None;
            for (plugin, page) in matching {
                if !plugin.enabled {
                    continue;
                }
                if !plugin
                    .manifest
                    .missing_required_needs(&self.host.capabilities)
                    .is_empty()
                {
                    continue;
                }
                let Some(action) = plugin
                    .manifest
                    .actions
                    .iter()
                    .find(|action| action.id == page.action)
                    .cloned()
                else {
                    continue;
                };
                if plugin.manifest.runs != "local"
                    || action.side_effect != "read"
                    || action.confirm
                    || action
                        .binding
                        .as_ref()
                        .map(|binding| binding.entry.as_str())
                        != Some("app")
                {
                    continue;
                }
                let registry = self.current_registry()?;
                let policy_sha = plugin
                    .artifact_sha256
                    .as_deref()
                    .or(plugin.installed_hash.as_deref());
                if check_runtime_policy(
                    registry.as_ref(),
                    &plugin.manifest.id,
                    &plugin.manifest.version,
                    policy_sha,
                    &plugin.source_type,
                    "公开页",
                )
                .is_err()
                {
                    continue;
                }
                let mut required = Self::capability_required_permissions(plugin, &action);
                if !required.iter().any(|permission| permission == "network") {
                    required.push("network".to_string());
                }
                if required
                    .iter()
                    .any(|permission| plugin.require_permission(permission, "公开页").is_err())
                {
                    continue;
                }
                let candidate_input = json!({ "path": route_path });
                crate::capability::validate_input(&action.input, &candidate_input).map_err(
                    |message| {
                        KernelError::coded(
                            "public.invalid-input",
                            format!("公开页动作输入未通过校验：{message}"),
                        )
                    },
                )?;
                chosen = Some((plugin.manifest.id.clone(), action.id, candidate_input));
                break;
            }
            chosen.ok_or_else(not_found)?
        };
        let envelope = json!({ "action": action_id, "input": input }).to_string();
        let app = self.run_app_with(
            &plugin_id,
            &envelope,
            &json!({}),
            None,
            "public",
            None,
            true,
            true,
            true,
        )?;
        Ok(app.output)
    }

    // ───────────── 事件订阅契约（扩展契约 v2）─────────────

    /// 只读事件订阅与插件自定义事件目录：已安装插件清单 `events[]` 的订阅声明 +
    /// `publishEvents[]` 的可发布事件声明 + 可用性 / 权限 / 信任结论。
    pub fn event_catalog(&self) -> Result<CapabilityEventCatalogView, KernelError> {
        let projected = self.project()?;
        let registry = self.current_registry()?;
        let mut published_events = Vec::new();
        let mut subscriptions = Vec::new();
        for plugin in projected.plugins.values() {
            let missing_needs = plugin
                .manifest
                .missing_required_needs(&self.host.capabilities);
            let policy_sha = plugin
                .artifact_sha256
                .as_deref()
                .or(plugin.installed_hash.as_deref());
            let delisted = matches!(plugin.source_type.as_str(), "official" | "market")
                && registry
                    .as_ref()
                    .map(|registry| {
                        registry
                            .active_delist(
                                &plugin.manifest.id,
                                &plugin.manifest.version,
                                policy_sha,
                            )
                            .is_some()
                    })
                    .unwrap_or(false);
            let critical_advisory = registry
                .as_ref()
                .map(|registry| {
                    registry
                        .advisories_for(&plugin.manifest.id, &plugin.manifest.version, policy_sha)
                        .into_iter()
                        .any(|item| item.severity == "critical")
                })
                .unwrap_or(false);
            for published in &plugin.manifest.publish_events {
                let mut required = vec!["read-local".to_string()];
                if let Some(permission) = &published.permission {
                    if !required.contains(permission) {
                        required.push(permission.clone());
                    }
                }
                let missing: Vec<String> = required
                    .iter()
                    .filter(|permission| plugin.granted_tier(permission).is_none())
                    .cloned()
                    .collect();
                let denied: Vec<String> = missing
                    .iter()
                    .filter(|permission| plugin.denied_permissions.contains(*permission))
                    .cloned()
                    .collect();
                let unavailable_reason = if !missing_needs.is_empty() {
                    Some("host-capability")
                } else if delisted {
                    Some("plugin-delisted")
                } else if critical_advisory {
                    Some("advisory-blocked")
                } else if !plugin.enabled {
                    Some("plugin-disabled")
                } else if !missing.is_empty() {
                    Some("missing-permissions")
                } else {
                    None
                };
                published_events.push(CapabilityPluginEventView {
                    plugin_id: plugin.manifest.id.clone(),
                    plugin_name: plugin.manifest.name.clone(),
                    plugin_version: plugin.manifest.version.clone(),
                    event_id: published.id.clone(),
                    event: crate::manifest::plugin_event_kind(&plugin.manifest.id, &published.id),
                    title: published.title.clone(),
                    purpose: published.purpose.clone(),
                    available: unavailable_reason.is_none(),
                    unavailable_reason: unavailable_reason.map(str::to_string),
                    requires_permissions: required,
                    missing_permissions: missing,
                    denied_permissions: denied,
                    source_type: plugin.source_type.clone(),
                    publisher: plugin.publisher.clone(),
                    signature_status: plugin.signature_status.clone(),
                    conclusion: plugin.conclusion.clone(),
                });
            }
            for subscription in &plugin.manifest.events {
                let action = plugin
                    .manifest
                    .actions
                    .iter()
                    .find(|action| action.id == subscription.action);
                let executable = plugin.manifest.runs == "local"
                    && action.is_some_and(|action| {
                        action.side_effect == "read"
                            && !action.confirm
                            && action
                                .binding
                                .as_ref()
                                .map(|binding| binding.entry.as_str())
                                == Some("app")
                    });
                let parsed_plugin_event =
                    crate::manifest::parse_plugin_event_kind(&subscription.event);
                let (event_source, publisher_plugin_id, target_blocked) = match parsed_plugin_event
                {
                    Some((publisher_id, event_id)) => match projected.plugins.get(publisher_id) {
                        Some(publisher)
                            if publisher.manifest.published_event(event_id).is_some() =>
                        {
                            if publisher.enabled {
                                ("plugin".to_string(), Some(publisher_id.to_string()), None)
                            } else {
                                (
                                    "plugin".to_string(),
                                    Some(publisher_id.to_string()),
                                    Some("event-publisher-disabled"),
                                )
                            }
                        }
                        _ => (
                            "plugin".to_string(),
                            Some(publisher_id.to_string()),
                            Some("unknown-event"),
                        ),
                    },
                    None => ("host".to_string(), None, None),
                };
                let required = action
                    .map(|action| Self::capability_required_permissions(plugin, action))
                    .unwrap_or_default();
                let missing: Vec<String> = required
                    .iter()
                    .filter(|permission| plugin.granted_tier(permission).is_none())
                    .cloned()
                    .collect();
                let denied: Vec<String> = missing
                    .iter()
                    .filter(|permission| plugin.denied_permissions.contains(*permission))
                    .cloned()
                    .collect();
                let unavailable_reason = if action.is_none() {
                    Some("no-action")
                } else if !executable {
                    Some("not-readonly")
                } else if !missing_needs.is_empty() {
                    Some("host-capability")
                } else if delisted {
                    Some("plugin-delisted")
                } else if critical_advisory {
                    Some("advisory-blocked")
                } else if !plugin.enabled {
                    Some("plugin-disabled")
                } else if target_blocked.is_some() {
                    target_blocked
                } else if !missing.is_empty() {
                    Some("missing-permissions")
                } else {
                    None
                };
                subscriptions.push(CapabilityEventView {
                    plugin_id: plugin.manifest.id.clone(),
                    plugin_name: plugin.manifest.name.clone(),
                    plugin_version: plugin.manifest.version.clone(),
                    subscription_id: subscription.id.clone(),
                    event: subscription.event.clone(),
                    event_source,
                    publisher_plugin_id,
                    title: subscription.title.clone(),
                    purpose: subscription.purpose.clone(),
                    action_id: subscription.action.clone(),
                    executable,
                    available: unavailable_reason.is_none(),
                    unavailable_reason: unavailable_reason.map(str::to_string),
                    requires_permissions: required,
                    missing_permissions: missing,
                    denied_permissions: denied,
                    source_type: plugin.source_type.clone(),
                    publisher: plugin.publisher.clone(),
                    signature_status: plugin.signature_status.clone(),
                    conclusion: plugin.conclusion.clone(),
                });
            }
        }
        Ok(CapabilityEventCatalogView {
            standard_version: crate::acceptance::STANDARD_VERSION.to_string(),
            published_events,
            subscriptions,
        })
    }

    /// 事件投递：按宿主事件 kind 匹配已启用、策略通过且权限已授予的插件订阅声明，
    /// 以 `{"kind", "atMs", "payload"}` 调用对应的本机只读动作（只读、免确认、app 绑定）。
    ///
    /// 投递采用计算型只读运行（不注入宿主副作用注入点、不追加任何内核事实/权限使用记录），
    /// 因此可在跨进程事件分发（`open_read_only`）中安全执行；不可用/未授权的订阅静默跳过，
    /// 已尝试的订阅返回结果元信息（输出只记摘要与字节数，不保存正文）。
    pub fn dispatch_event(
        &mut self,
        event_kind: &str,
        payload: &Value,
        at_ms: u64,
    ) -> Result<Vec<EventDeliveryOutcome>, KernelError> {
        let projected = self.project()?;
        if let Some((publisher_id, event_id)) = crate::manifest::parse_plugin_event_kind(event_kind)
        {
            let publisher_ready = projected
                .plugins
                .get(publisher_id)
                .map(|plugin| plugin.enabled && plugin.manifest.published_event(event_id).is_some())
                .unwrap_or(false);
            if !publisher_ready {
                return Ok(Vec::new());
            }
        }
        let mut targets: Vec<(String, String, String, crate::manifest::ActionSpec)> = Vec::new();
        for plugin in projected.plugins.values() {
            for subscription in &plugin.manifest.events {
                if subscription.event != event_kind || !plugin.enabled {
                    continue;
                }
                if !plugin
                    .manifest
                    .missing_required_needs(&self.host.capabilities)
                    .is_empty()
                {
                    continue;
                }
                let Some(action) = plugin
                    .manifest
                    .actions
                    .iter()
                    .find(|action| action.id == subscription.action)
                    .cloned()
                else {
                    continue;
                };
                if plugin.manifest.runs != "local"
                    || action.side_effect != "read"
                    || action.confirm
                    || action
                        .binding
                        .as_ref()
                        .map(|binding| binding.entry.as_str())
                        != Some("app")
                {
                    continue;
                }
                let registry = self.current_registry()?;
                let policy_sha = plugin
                    .artifact_sha256
                    .as_deref()
                    .or(plugin.installed_hash.as_deref());
                if check_runtime_policy(
                    registry.as_ref(),
                    &plugin.manifest.id,
                    &plugin.manifest.version,
                    policy_sha,
                    &plugin.source_type,
                    "事件订阅",
                )
                .is_err()
                {
                    continue;
                }
                let required = Self::capability_required_permissions(plugin, &action);
                if required
                    .iter()
                    .any(|permission| plugin.require_permission(permission, "事件订阅").is_err())
                {
                    continue;
                }
                targets.push((
                    plugin.manifest.id.clone(),
                    subscription.id.clone(),
                    action.id.clone(),
                    action,
                ));
            }
        }
        targets.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
        let mut outcomes = Vec::with_capacity(targets.len());
        for (plugin_id, subscription_id, action_id, action) in targets {
            let started = std::time::Instant::now();
            let input = json!({
                "kind": event_kind,
                "atMs": at_ms,
                "payload": payload,
            });
            let mut outcome = EventDeliveryOutcome {
                plugin_id: plugin_id.clone(),
                subscription_id,
                action_id: action_id.clone(),
                event: event_kind.to_string(),
                status: "ok".to_string(),
                error_code: None,
                output_sha256: None,
                output_bytes: None,
                duration_ms: 0,
            };
            if let Err(_message) = crate::capability::validate_input(&action.input, &input) {
                outcome.status = "failed".to_string();
                outcome.error_code = Some("event.input-invalid".to_string());
            } else {
                let envelope = json!({ "action": action_id, "input": input }).to_string();
                match self.run_app_with(
                    &plugin_id,
                    &envelope,
                    &json!({}),
                    None,
                    "event",
                    None,
                    true,
                    true,
                    false,
                ) {
                    Ok(app) => match serde_json::to_vec(&app.output) {
                        Ok(bytes) => {
                            outcome.output_sha256 = Some(crate::digest::content_sha256_hex(&bytes));
                            outcome.output_bytes = Some(bytes.len() as u64);
                        }
                        Err(_) => {
                            outcome.status = "failed".to_string();
                            outcome.error_code = Some("event.output-invalid".to_string());
                        }
                    },
                    Err(error) => {
                        outcome.status = "failed".to_string();
                        outcome.error_code =
                            Some(error.code().unwrap_or("event.execution-failed").to_string());
                    }
                }
            }
            outcome.duration_ms = started.elapsed().as_millis() as u64;
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }

    /// 校验并规划一次插件自定义事件发布（宿主 API 与插件宿主注入点共用）：
    /// 载荷必须是 JSON 对象且不超过上限；发布插件必须已安装、已启用、宿主能力满足、
    /// 通过发布策略检查、在 `publishEvents[]` 声明该事件，并授予 read-local（及事件声明的额外权限）。
    pub fn plan_plugin_event_publish(
        &self,
        plugin_id: &str,
        event_id: &str,
        payload: &Value,
    ) -> Result<PublishedPluginEvent, KernelError> {
        let (payload, payload_sha256, payload_bytes) = normalize_plugin_event_payload(payload)?;
        let event_id = event_id.trim();
        if !jobs::is_valid_job_id(event_id) {
            return Err(KernelError::coded(
                "event.undeclared",
                format!("插件事件 id 非法：{event_id}"),
            ));
        }
        let projected = self.project()?;
        let plugin = projected.plugins.get(plugin_id).ok_or_else(|| {
            KernelError::coded(
                "event.plugin-not-found",
                format!("发布事件的插件未安装：{plugin_id}"),
            )
        })?;
        if !plugin.enabled {
            return Err(plugin.blocked_error("发布自定义事件"));
        }
        let missing_needs = plugin
            .manifest
            .missing_required_needs(&self.host.capabilities);
        if !missing_needs.is_empty() {
            return Err(KernelError::coded(
                "plugin.compat",
                format!("宿主缺少必需能力：{}", missing_needs.join("、")),
            ));
        }
        let registry = self.current_registry()?;
        let policy_sha = plugin
            .artifact_sha256
            .as_deref()
            .or(plugin.installed_hash.as_deref());
        check_runtime_policy(
            registry.as_ref(),
            &plugin.manifest.id,
            &plugin.manifest.version,
            policy_sha,
            &plugin.source_type,
            "发布自定义事件",
        )?;
        let Some(spec) = plugin.manifest.published_event(event_id) else {
            return Err(KernelError::coded(
                "event.undeclared",
                format!(
                    "插件 {} 未在 publishEvents 中声明事件：{event_id}",
                    plugin.manifest.id
                ),
            ));
        };
        plugin.require_permission("read-local", "发布自定义事件")?;
        if let Some(permission) = &spec.permission {
            plugin.require_permission(permission, "发布自定义事件")?;
        }
        Ok(PublishedPluginEvent {
            plugin_id: plugin.manifest.id.clone(),
            event_id: spec.id.clone(),
            event: crate::manifest::plugin_event_kind(&plugin.manifest.id, &spec.id),
            title: spec.title.clone(),
            payload,
            payload_sha256,
            payload_bytes,
        })
    }

    // ───────────── 模型无关能力面（ADR 0073 / P1-C）─────────────

    /// 只读能力目录：已安装插件的全部已声明动作 + 可用性 / 权限 / 信任与验收结论。
    pub fn capability_catalog(&self) -> Result<CapabilityCatalogView, KernelError> {
        let projected = self.project()?;
        let registry = self.current_registry()?;
        let mut actions = Vec::new();
        for plugin in projected.plugins.values() {
            for action in &plugin.manifest.actions {
                actions.push(self.capability_action_view(plugin, action, registry.as_ref()));
            }
        }
        Ok(CapabilityCatalogView {
            standard_version: crate::acceptance::STANDARD_VERSION.to_string(),
            actions,
        })
    }

    fn capability_required_permissions(
        plugin: &InstalledPlugin,
        action: &crate::manifest::ActionSpec,
    ) -> Vec<String> {
        let _ = plugin;
        let mut required: Vec<String> = Vec::new();
        if action.binding.is_some() {
            required.push("read-local".to_string());
        }
        if let Some(permission) = &action.permission {
            if !required.contains(permission) {
                required.push(permission.clone());
            }
        }
        required
    }

    fn capability_action_view(
        &self,
        plugin: &InstalledPlugin,
        action: &crate::manifest::ActionSpec,
        registry: Option<&PublisherRegistry>,
    ) -> CapabilityActionView {
        let missing_needs = plugin
            .manifest
            .missing_required_needs(&self.host.capabilities);
        let binding_entry = action.binding.as_ref().map(|binding| binding.entry.clone());
        let executable = action.binding.is_some() && plugin.manifest.runs == "local";
        let policy_sha = plugin
            .artifact_sha256
            .as_deref()
            .or(plugin.installed_hash.as_deref());
        let delisted = matches!(plugin.source_type.as_str(), "official" | "market")
            && registry
                .map(|registry| {
                    registry
                        .active_delist(&plugin.manifest.id, &plugin.manifest.version, policy_sha)
                        .is_some()
                })
                .unwrap_or(false);
        let critical_advisory = registry
            .map(|registry| {
                registry
                    .advisories_for(&plugin.manifest.id, &plugin.manifest.version, policy_sha)
                    .into_iter()
                    .any(|item| item.severity == "critical")
            })
            .unwrap_or(false);
        let required = Self::capability_required_permissions(plugin, action);
        let missing: Vec<String> = required
            .iter()
            .filter(|permission| plugin.granted_tier(permission).is_none())
            .cloned()
            .collect();
        let denied: Vec<String> = missing
            .iter()
            .filter(|permission| plugin.denied_permissions.contains(*permission))
            .cloned()
            .collect();
        let unavailable_reason = if action.binding.is_none() {
            Some("no-binding")
        } else if !executable {
            Some("remote-entry")
        } else if !missing_needs.is_empty() {
            Some("host-capability")
        } else if delisted {
            Some("plugin-delisted")
        } else if critical_advisory {
            Some("advisory-blocked")
        } else if !plugin.enabled {
            Some("plugin-disabled")
        } else if !missing.is_empty() {
            Some("missing-permissions")
        } else {
            None
        };
        CapabilityActionView {
            plugin_id: plugin.manifest.id.clone(),
            plugin_name: plugin.manifest.name.clone(),
            plugin_version: plugin.manifest.version.clone(),
            action_id: action.id.clone(),
            title: action.title.clone(),
            purpose: action.purpose.clone(),
            permission: action.permission.clone(),
            side_effect: action.side_effect.clone(),
            confirm: action.confirm,
            binding_entry,
            executable,
            available: unavailable_reason.is_none(),
            unavailable_reason: unavailable_reason.map(str::to_string),
            requires_permissions: required,
            missing_permissions: missing,
            denied_permissions: denied,
            requires_confirmation: true,
            input: action.input.clone(),
            output: action.output.clone(),
            source_type: plugin.source_type.clone(),
            publisher: plugin.publisher.clone(),
            signature_status: plugin.signature_status.clone(),
            conclusion: plugin.conclusion.clone(),
        }
    }

    fn projected_capability_invocation(
        &self,
        invocation_id: &str,
    ) -> Result<CapabilityInvocationView, KernelError> {
        let projected = self.project()?;
        projected
            .capability_invocations
            .get(invocation_id)
            .cloned()
            .ok_or_else(|| {
                KernelError::coded(
                    "capability.not-found",
                    format!("能力调用不存在：{invocation_id}"),
                )
            })
    }

    /// 登记一次能力调用（只写待确认请求与本地输入载荷，不执行任何动作）。
    /// 每次调用都必须由宿主机用户另行批准；外部模型 / 网页 / 插件调用一律按不可信来源记录。
    pub fn request_capability(
        &mut self,
        request: CapabilityInvocationRequest,
    ) -> Result<CapabilityInvocationView, KernelError> {
        self.require_full_control()?;
        let plugin_id = action::clean_text(request.plugin_id.trim(), "pluginId", 64)?;
        let action_id = action::clean_text(request.action_id.trim(), "actionId", 48)?;
        let caller = CapabilityCaller {
            user_id: action::clean_text(request.caller.user_id.trim(), "caller.userId", 64)?,
            client: action::clean_text(request.caller.client.trim(), "caller.client", 64)?,
            source: request.caller.source,
        };
        let reason = match request
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            Some(raw) => Some(action::clean_text(raw, "reason", 200)?),
            None => None,
        };
        let (input, input_bytes) = crate::capability::normalize_input(request.input)?;
        let ttl_ms = action::resolve_ttl_ms(request.ttl_ms)?;
        let projected = self.project()?;
        if projected.action_gate_frozen {
            return Err(KernelError::coded(
                "action.gate-frozen",
                "动作闸已急停冻结：先恢复再请求能力调用",
            ));
        }
        let plugin = projected.plugins.get(&plugin_id).ok_or_else(|| {
            KernelError::coded(
                "capability.not-found",
                format!(
                    "能力动作不存在：插件未安装或未找到声明的动作（{plugin_id} / {action_id}）"
                ),
            )
        })?;
        let action = plugin
            .manifest
            .actions
            .iter()
            .find(|item| item.id == action_id)
            .cloned()
            .ok_or_else(|| {
                KernelError::coded(
                    "capability.not-found",
                    format!(
                        "插件 {} 未声明动作 {action_id}（能力面只暴露清单里声明的 actions[]）",
                        plugin.manifest.id
                    ),
                )
            })?;
        if action.binding.is_none() {
            return Err(KernelError::coded(
                "capability.not-executable",
                format!(
                    "动作 {plugin_id}/{action_id} 只是声明，未绑定可执行入口（binding.entry=app）"
                ),
            ));
        }
        if plugin.manifest.runs != "local"
            || action
                .binding
                .as_ref()
                .map(|binding| binding.entry.as_str())
                != Some("app")
        {
            return Err(KernelError::coded(
                "capability.unavailable",
                format!(
                    "动作 {plugin_id}/{action_id} 不在本机能力面执行（仅支持本机应用的 app 绑定）"
                ),
            ));
        }
        let missing_needs = plugin
            .manifest
            .missing_required_needs(&self.host.capabilities);
        if !missing_needs.is_empty() {
            return Err(KernelError::coded(
                "capability.unavailable",
                format!("宿主缺少必需能力：{}", missing_needs.join("、")),
            ));
        }
        let registry = self.current_registry()?;
        let policy_sha = plugin
            .artifact_sha256
            .as_deref()
            .or(plugin.installed_hash.as_deref());
        check_runtime_policy(
            registry.as_ref(),
            &plugin.manifest.id,
            &plugin.manifest.version,
            policy_sha,
            &plugin.source_type,
            "能力动作",
        )?;
        if !plugin.enabled {
            return Err(plugin.blocked_error("调用能力动作"));
        }
        let required = Self::capability_required_permissions(plugin, &action);
        for permission in &required {
            plugin.require_permission(permission, &format!("能力动作「{}」", action.title))?;
        }
        crate::capability::validate_input(&action.input, &input).map_err(|message| {
            KernelError::coded(
                "capability.input-invalid",
                format!("输入不符合动作 {plugin_id}/{action_id} 的 input schema：{message}"),
            )
        })?;

        let seq = self.log.facts().len() as u64 + 1;
        let invocation_id = format!("cap-{seq:06}");
        let expires_at_ms = now_ms().saturating_add(ttl_ms);
        let input_sha256 = crate::digest::content_sha256_hex(&input_bytes);
        let input_len = input_bytes.len() as u64;
        let source_untrusted = caller.source.is_untrusted();
        let actor = format!("capability:{}:{}", caller.client, caller.user_id);
        self.write_capability_payload(&invocation_id, &input_bytes)?;
        let payload = json!({
            "invocationId": invocation_id,
            "pluginId": plugin_id,
            "actionId": action_id,
            "title": action.title,
            "purpose": action.purpose,
            "permission": action.permission,
            "sideEffect": action.side_effect,
            "requiresConfirmation": true,
            "caller": caller,
            "sourceUntrusted": source_untrusted,
            "inputSha256": input_sha256,
            "inputBytes": input_len,
            "reason": reason,
            "expiresAtMs": expires_at_ms,
        });
        if let Err(e) = self.log.append("capability.requested", &actor, payload) {
            self.purge_capability_payload(&invocation_id);
            return Err(e);
        }
        self.projected_capability_invocation(&invocation_id)
    }

    /// 宿主决定待确认的能力调用：批准或拒绝；拒绝立即清理输入载荷，批准保留到执行。
    pub fn decide_capability_invocation(
        &mut self,
        invocation_id: &str,
        approve: bool,
        decider: &str,
        note: Option<&str>,
    ) -> Result<CapabilityInvocationView, KernelError> {
        self.require_full_control()?;
        let invocation_id = action::clean_text(invocation_id, "invocationId", 64)?;
        let decider = action::clean_text(decider.trim(), "decider", 64)?;
        let note = match note.map(str::trim).filter(|v| !v.is_empty()) {
            Some(raw) => Some(action::clean_text(raw, "note", 200)?),
            None => None,
        };
        let invocation = self.projected_capability_invocation(&invocation_id)?;
        let projected = self.project()?;
        if projected.action_gate_frozen {
            return Err(KernelError::coded(
                "action.gate-frozen",
                "动作闸已急停冻结：不能批准或拒绝能力调用",
            ));
        }
        if invocation.status != CapabilityInvocationStatus::PendingConfirmation {
            return Err(KernelError::coded(
                "capability.state",
                format!("能力调用不在待确认状态：{}", invocation.status.as_str()),
            ));
        }
        if now_ms() > invocation.expires_at_ms {
            self.log.append(
                "capability.denied",
                &decider,
                json!({
                    "invocationId": invocation.invocation_id,
                    "pluginId": invocation.plugin_id,
                    "actionId": invocation.action_id,
                    "by": decider,
                    "reason": "expired",
                }),
            )?;
            self.purge_capability_payload(&invocation.invocation_id);
            return Err(KernelError::coded(
                "capability.expired",
                "能力调用请求已过期",
            ));
        }
        if approve {
            self.log.append(
                "capability.approved",
                &decider,
                json!({
                    "invocationId": invocation.invocation_id,
                    "pluginId": invocation.plugin_id,
                    "actionId": invocation.action_id,
                    "by": decider,
                    "note": note,
                }),
            )?;
        } else {
            let reason = note.unwrap_or_else(|| "user-denied".to_string());
            self.log.append(
                "capability.denied",
                &decider,
                json!({
                    "invocationId": invocation.invocation_id,
                    "pluginId": invocation.plugin_id,
                    "actionId": invocation.action_id,
                    "by": decider,
                    "reason": reason,
                }),
            )?;
            self.purge_capability_payload(&invocation.invocation_id);
        }
        self.projected_capability_invocation(&invocation_id)
    }

    fn fail_capability_invocation(
        &mut self,
        invocation: &CapabilityInvocationView,
        code: &str,
    ) -> Result<(), KernelError> {
        self.log.append(
            "capability.failed",
            "host",
            json!({
                "invocationId": invocation.invocation_id,
                "pluginId": invocation.plugin_id,
                "actionId": invocation.action_id,
                "error": code,
            }),
        )?;
        self.purge_capability_payload(&invocation.invocation_id);
        Ok(())
    }

    /// 执行已批准的能力调用：再次核对插件、策略、权限与输入摘要，然后调用插件 JS 应用的
    /// `run({"action":...,"input":...})`；输出写本地结果文件（事实只记摘要与字节数）。
    pub fn execute_capability_invocation(
        &mut self,
        invocation_id: &str,
        executor: &str,
    ) -> Result<CapabilityExecutionResult, KernelError> {
        self.require_full_control()?;
        let invocation_id = action::clean_text(invocation_id, "invocationId", 64)?;
        let _executor = action::clean_text(executor.trim(), "executor", 64)?;
        let invocation = self.projected_capability_invocation(&invocation_id)?;
        let projected = self.project()?;
        if projected.action_gate_frozen {
            self.purge_capability_payload(&invocation.invocation_id);
            return Err(KernelError::coded(
                "action.gate-frozen",
                "动作闸已急停冻结：不能执行能力调用",
            ));
        }
        if invocation.status != CapabilityInvocationStatus::Approved {
            return Err(KernelError::coded(
                "capability.state",
                format!(
                    "能力调用不在已批准待执行状态：{}",
                    invocation.status.as_str()
                ),
            ));
        }
        if now_ms() > invocation.expires_at_ms {
            self.fail_capability_invocation(&invocation, "expired")?;
            return Err(KernelError::coded(
                "capability.expired",
                "能力调用批准已过期",
            ));
        }
        let Some(plugin) = projected.plugins.get(&invocation.plugin_id) else {
            self.fail_capability_invocation(&invocation, "plugin.not-installed")?;
            return Err(KernelError::coded(
                "capability.unavailable",
                "插件已不存在或已卸载，无法执行能力动作",
            ));
        };
        let Some(action) = plugin
            .manifest
            .actions
            .iter()
            .find(|item| item.id == invocation.action_id)
            .cloned()
        else {
            self.fail_capability_invocation(&invocation, "capability.not-found")?;
            return Err(KernelError::coded(
                "capability.unavailable",
                "动作已不在插件清单里，无法执行能力调用",
            ));
        };
        if action
            .binding
            .as_ref()
            .map(|binding| binding.entry.as_str())
            != Some("app")
            || plugin.manifest.runs != "local"
        {
            self.fail_capability_invocation(&invocation, "capability.not-executable")?;
            return Err(KernelError::coded(
                "capability.unavailable",
                "动作绑定已变更或不是本机 app 入口",
            ));
        }
        let missing_needs = plugin
            .manifest
            .missing_required_needs(&self.host.capabilities);
        if !missing_needs.is_empty() {
            self.fail_capability_invocation(&invocation, "host-capability")?;
            return Err(KernelError::coded(
                "capability.unavailable",
                format!("宿主缺少必需能力：{}", missing_needs.join("、")),
            ));
        }
        let registry = self.current_registry()?;
        let policy_sha = plugin
            .artifact_sha256
            .as_deref()
            .or(plugin.installed_hash.as_deref());
        if let Err(e) = check_runtime_policy(
            registry.as_ref(),
            &plugin.manifest.id,
            &plugin.manifest.version,
            policy_sha,
            &plugin.source_type,
            "能力动作",
        ) {
            let code = e.code().unwrap_or("capability.unavailable").to_string();
            self.fail_capability_invocation(&invocation, &code)?;
            return Err(e);
        }
        if !plugin.enabled {
            let e = plugin.blocked_error("调用能力动作");
            self.fail_capability_invocation(&invocation, "plugin.disabled")?;
            return Err(e);
        }
        let required = Self::capability_required_permissions(plugin, &action);
        for permission in &required {
            if let Err(e) =
                plugin.require_permission(permission, &format!("能力动作「{}」", action.title))
            {
                let code = e.code().unwrap_or("permission.required").to_string();
                self.fail_capability_invocation(&invocation, &code)?;
                return Err(e);
            }
        }

        let payload_path = self
            .capability_payload_path(&invocation.invocation_id)
            .ok_or_else(|| {
                KernelError::coded("capability.input-missing", "能力调用输入载荷路径非法")
            })?;
        let bytes = match fs::read(&payload_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.fail_capability_invocation(&invocation, "capability.input-missing")?;
                return Err(KernelError::coded(
                    "capability.input-missing",
                    "待执行输入载荷不存在或已被清理",
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let actual_sha = crate::digest::content_sha256_hex(&bytes);
        if actual_sha != invocation.input_sha256 {
            self.fail_capability_invocation(&invocation, "capability.input-tampered")?;
            return Err(KernelError::coded(
                "capability.input-tampered",
                "待执行输入载荷摘要校验失败，已作废并清理",
            ));
        }
        let input: Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(_) => {
                self.fail_capability_invocation(&invocation, "capability.input-missing")?;
                return Err(KernelError::coded(
                    "capability.input-missing",
                    "待执行输入载荷不是合法 JSON",
                ));
            }
        };
        let envelope = json!({
            "action": action.id,
            "input": input,
        })
        .to_string();
        let user_id = invocation.caller.user_id.clone();
        let app = match self.run_app_with(
            &invocation.plugin_id,
            &envelope,
            &json!({}),
            None,
            &user_id,
            None,
            true,
            false,
            true,
        ) {
            Ok(result) => result,
            Err(e) => {
                let code = e
                    .code()
                    .unwrap_or("capability.execution-failed")
                    .to_string();
                self.fail_capability_invocation(&invocation, &code)?;
                return Err(e);
            }
        };
        let output = app.output;
        let output_vec = serde_json::to_vec(&output)?;
        let output_sha256 = crate::digest::content_sha256_hex(&output_vec);
        let output_bytes = output_vec.len() as u64;
        self.write_capability_output(&invocation.invocation_id, &output_vec)?;
        if let Err(e) = self.log.append(
            "capability.executed",
            "host",
            json!({
                "invocationId": invocation.invocation_id,
                "pluginId": invocation.plugin_id,
                "actionId": invocation.action_id,
                "outputSha256": output_sha256,
                "outputBytes": output_bytes,
            }),
        ) {
            self.purge_capability_payload(&invocation.invocation_id);
            return Err(e);
        }
        self.purge_capability_payload(&invocation.invocation_id);
        let updated = self.projected_capability_invocation(&invocation_id)?;
        Ok(CapabilityExecutionResult {
            invocation: updated,
            output: Some(output),
            output_sha256: Some(output_sha256),
            output_bytes: Some(output_bytes),
            published_events: app.published_events,
        })
    }

    pub fn list_capability_invocations(
        &self,
    ) -> Result<Vec<CapabilityInvocationView>, KernelError> {
        self.purge_expired_capability_payloads();
        let projected = self.project()?;
        Ok(projected.capability_invocations.values().cloned().collect())
    }

    pub fn capability_invocation(
        &self,
        invocation_id: &str,
    ) -> Result<CapabilityInvocationView, KernelError> {
        let invocation_id = action::clean_text(invocation_id, "invocationId", 64)?;
        self.projected_capability_invocation(&invocation_id)
    }

    /// 读取已执行能力调用的输出（本地结果文件）；未执行返回 None。
    pub fn read_capability_output(
        &self,
        invocation_id: &str,
    ) -> Result<Option<Value>, KernelError> {
        let invocation_id = action::clean_text(invocation_id, "invocationId", 64)?;
        let invocation = self.projected_capability_invocation(&invocation_id)?;
        if invocation.status != CapabilityInvocationStatus::Executed {
            return Ok(None);
        }
        let Some(path) = self.capability_output_path(&invocation_id) else {
            return Ok(None);
        };
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// 调用详情（控制台确认 / 测试用）：待确认或已批准时附输入（来自本地载荷），已执行时附输出。
    pub fn capability_invocation_detail(
        &self,
        invocation_id: &str,
    ) -> Result<CapabilityInvocationDetail, KernelError> {
        let invocation_id = action::clean_text(invocation_id, "invocationId", 64)?;
        let invocation = self.projected_capability_invocation(&invocation_id)?;
        let input = match invocation.status {
            CapabilityInvocationStatus::PendingConfirmation
            | CapabilityInvocationStatus::Approved => self
                .capability_payload_path(&invocation_id)
                .and_then(|path| fs::read(path).ok())
                .and_then(|bytes| serde_json::from_slice(&bytes).ok()),
            _ => None,
        };
        let output = if invocation.status == CapabilityInvocationStatus::Executed {
            self.capability_output_path(&invocation_id)
                .and_then(|path| fs::read(path).ok())
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        } else {
            None
        };
        Ok(CapabilityInvocationDetail {
            invocation,
            input,
            output,
        })
    }

    fn capability_payload_path(&self, invocation_id: &str) -> Option<PathBuf> {
        if invocation_id.is_empty()
            || invocation_id.len() > 64
            || !invocation_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        Some(
            self.data_dir
                .join("capability-payloads")
                .join(format!("{invocation_id}.payload")),
        )
    }

    fn capability_output_path(&self, invocation_id: &str) -> Option<PathBuf> {
        if invocation_id.is_empty()
            || invocation_id.len() > 64
            || !invocation_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        Some(
            self.data_dir
                .join("capability-outputs")
                .join(format!("{invocation_id}.json")),
        )
    }

    fn write_capability_payload(
        &self,
        invocation_id: &str,
        bytes: &[u8],
    ) -> Result<(), KernelError> {
        let path = self.capability_payload_path(invocation_id).ok_or_else(|| {
            KernelError::Validation(format!("非法能力调用 id，不能暂存输入：{invocation_id}"))
        })?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("payload.tmp");
        fs::write(&tmp, bytes)?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    fn write_capability_output(
        &self,
        invocation_id: &str,
        bytes: &[u8],
    ) -> Result<(), KernelError> {
        let path = self.capability_output_path(invocation_id).ok_or_else(|| {
            KernelError::Validation(format!("非法能力调用 id，不能暂存输出：{invocation_id}"))
        })?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes)?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    fn purge_capability_payload(&self, invocation_id: &str) {
        if let Some(path) = self.capability_payload_path(invocation_id) {
            let _ = fs::remove_file(path);
        }
    }

    fn purge_all_capability_payloads(&self) {
        let dir = self.data_dir.join("capability-payloads");
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// 清理已过期但尚未决断的能力调用残留输入载荷（由状态 / 列表读取入口触发）。
    fn purge_expired_capability_payloads(&self) {
        let Ok(projected) = self.project() else {
            return;
        };
        let now = now_ms();
        for item in projected.capability_invocations.values() {
            if matches!(
                item.status,
                CapabilityInvocationStatus::PendingConfirmation
                    | CapabilityInvocationStatus::Approved
            ) && now > item.expires_at_ms
            {
                self.purge_capability_payload(&item.invocation_id);
            }
        }
    }

    // ───────────── 发布者注册表快照与审核台最小版（ADR 0074 / P1-A）─────────────

    /// 当前有效发布者注册表快照（只读）：文件型信任根按当前文件热加载；
    /// `sha256` 为注册表规范 JSON 的 SHA-256（与在线同步 CLI 校验口径一致）。
    pub fn registry_snapshot(&self) -> Result<RegistrySnapshotView, KernelError> {
        let registry = self.current_registry()?;
        let sha256 = match &registry {
            Some(registry) => Some(crate::publisher::registry_sha256(registry)?),
            None => None,
        };
        Ok(RegistrySnapshotView {
            configured: registry.is_some(),
            sha256,
            registry,
        })
    }

    pub fn list_reviews(&self) -> Result<Vec<ReviewSubmissionView>, KernelError> {
        let projected = self.project()?;
        Ok(projected.review_submissions.values().cloned().collect())
    }

    pub fn review_submission(
        &self,
        submission_id: &str,
    ) -> Result<ReviewSubmissionView, KernelError> {
        let submission_id = action::clean_text(submission_id, "submissionId", 64)?;
        let projected = self.project()?;
        projected
            .review_submissions
            .get(&submission_id)
            .cloned()
            .ok_or_else(|| {
                KernelError::coded(
                    "review.not-found",
                    format!("审核提交不存在：{submission_id}"),
                )
            })
    }

    /// 提交插件包审核（ADR 0074）：只读预检 + 记录，不安装、不修改插件目录与注册表。
    /// 同一产物哈希只允许提交一次（`review.duplicate`）。
    pub fn submit_review(
        &mut self,
        path: &Path,
        submitted_by: &str,
        note: Option<&str>,
    ) -> Result<ReviewSubmissionView, KernelError> {
        let submitted_by = action::clean_text(submitted_by.trim(), "submittedBy", 64)?;
        let note = match note.map(str::trim).filter(|v| !v.is_empty()) {
            Some(raw) => Some(action::clean_text(raw, "note", 200)?),
            None => None,
        };
        if !path.is_dir() {
            return Err(KernelError::coded(
                "review.invalid-package",
                format!("提交路径不是目录：{}", path.display()),
            ));
        }
        let manifest_path = path.join("plugin.json");
        if !manifest_path.is_file() {
            return Err(KernelError::coded(
                "review.invalid-package",
                format!("提交目录缺少 plugin.json：{}", path.display()),
            ));
        }
        let manifest = Manifest::from_file(&manifest_path).map_err(|e| {
            KernelError::coded(
                "review.invalid-package",
                format!("清单校验失败，无法提交审核：{e}"),
            )
        })?;
        let artifact_sha256 = crate::publish::compute_artifact_sha256(path).map_err(|e| {
            KernelError::coded("review.invalid-package", format!("无法计算产物摘要：{e}"))
        })?;
        let projected = self.project()?;
        if let Some(existing) = projected
            .review_submissions
            .values()
            .find(|item| item.artifact_sha256 == artifact_sha256)
        {
            return Err(KernelError::coded(
                "review.duplicate",
                format!(
                    "同一产物（{}…）已提交过：{}（{}）",
                    &artifact_sha256[..12.min(artifact_sha256.len())],
                    existing.submission_id,
                    existing.status
                ),
            ));
        }
        let registry = self.current_registry()?;
        let report =
            crate::acceptance::check_plugin_package(path, &self.host.version, registry.as_ref());
        let checks = ReviewChecksView::from_report(&report);
        let eligible = checks.eligible();
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let raw_label = canonical.display().to_string();
        let path_label = raw_label
            .strip_prefix(r"\\?\")
            .map(str::to_string)
            .unwrap_or(raw_label);
        let seq = self.log.facts().len() as u64 + 1;
        let submission_id = format!("sub-{seq:06}");
        let payload = json!({
            "submissionId": submission_id,
            "pluginId": manifest.id,
            "pluginName": manifest.name,
            "version": manifest.version,
            "artifactSha256": artifact_sha256,
            "path": path_label,
            "submittedBy": submitted_by,
            "note": note,
            "checks": checks,
            "eligible": eligible,
        });
        self.log
            .append("review.submitted", &submitted_by, payload)?;
        self.review_submission(&submission_id)
    }

    /// 审核决定：仅预检无阻断项的提交可通过；通过时在配置文件型注册表的情况下
    /// 把评测记录（结论「已审核」）写入 `evaluations[]`（按 artifactSha256 绑定）。
    pub fn decide_review(
        &mut self,
        submission_id: &str,
        approve: bool,
        reviewer: &str,
        note: Option<&str>,
    ) -> Result<ReviewSubmissionView, KernelError> {
        let submission_id = action::clean_text(submission_id, "submissionId", 64)?;
        let reviewer = action::clean_text(reviewer.trim(), "reviewer", 64)?;
        let note = match note.map(str::trim).filter(|v| !v.is_empty()) {
            Some(raw) => Some(action::clean_text(raw, "note", 200)?),
            None => None,
        };
        let submission = self.review_submission(&submission_id)?;
        if submission.status != "pending" {
            return Err(KernelError::coded(
                "review.state",
                format!("审核提交不在待审核状态：{}", submission.status),
            ));
        }
        if approve {
            if !submission.eligible {
                return Err(KernelError::coded(
                    "review.blocked",
                    format!(
                        "预检存在 {} 项阻断失败，不能通过审核；可拒绝并让提交方修正后重新提交",
                        submission.checks.fail
                    ),
                ));
            }
            let record = crate::publisher::EvaluationRecord {
                id: submission.plugin_id.clone(),
                version: submission.version.clone(),
                artifact_sha256: Some(submission.artifact_sha256.clone()),
                standard_version: crate::acceptance::STANDARD_VERSION.to_string(),
                checker: "hivepost-acceptance".to_string(),
                result: "pass".to_string(),
                conclusion: "已审核".to_string(),
                evaluator: reviewer.clone(),
                evaluated_at: crate::publisher::utc_now_rfc3339(),
                expires_at: None,
                notes: Some(match &note {
                    Some(note) => {
                        format!("审核台通过提交 {}：{}", submission.submission_id, note)
                    }
                    None => format!("审核台通过提交 {}", submission.submission_id),
                }),
            };
            let mut registry_updated = false;
            let mut evaluation_value: Option<Value> = None;
            if let Some(registry_path) = self.publisher_registry_path.clone() {
                let mut registry = self.current_registry()?.ok_or_else(|| {
                    KernelError::coded(
                        "publisher.registry-missing",
                        "发布者注册表不存在，无法写入审核结论",
                    )
                })?;
                let saved = registry.add_evaluation(record).map_err(|e| {
                    KernelError::coded(
                        "review.registry-failed",
                        format!("写入注册表评测记录失败：{e}"),
                    )
                })?;
                registry.save(&registry_path).map_err(|e| {
                    KernelError::coded(
                        "review.registry-failed",
                        format!("保存发布者注册表失败：{e}"),
                    )
                })?;
                registry_updated = true;
                evaluation_value = serde_json::to_value(&saved).ok();
            }
            self.log.append(
                "review.approved",
                &reviewer,
                json!({
                    "submissionId": submission.submission_id,
                    "pluginId": submission.plugin_id,
                    "version": submission.version,
                    "artifactSha256": submission.artifact_sha256,
                    "by": reviewer,
                    "note": note,
                    "registryUpdated": registry_updated,
                    "evaluation": evaluation_value,
                }),
            )?;
        } else {
            let reason = note.unwrap_or_else(|| "rejected".to_string());
            self.log.append(
                "review.rejected",
                &reviewer,
                json!({
                    "submissionId": submission.submission_id,
                    "pluginId": submission.plugin_id,
                    "version": submission.version,
                    "artifactSha256": submission.artifact_sha256,
                    "by": reviewer,
                    "reason": reason,
                }),
            )?;
        }
        self.review_submission(&submission_id)
    }

    /// 按保险柜口令解锁并返回 VMK（不落盘、不进事实）。
    fn unlock_vmk_by_password(&self, password: &str) -> Result<[u8; 32], KernelError> {
        self.extension_unlock_vmk(password)
    }

    /// 扩展访问面：按口令解锁保险柜并取回 VMK（产品扩展 trait 使用）。
    pub fn extension_unlock_vmk(&self, password: &str) -> Result<[u8; 32], KernelError> {
        let vault = self
            .read_vault()?
            .ok_or_else(|| KernelError::NotAllowed("先初始化保险柜，再使用该功能".into()))?;
        vault::unlock_by_password(&vault, password)
    }

    // ───────────── 整柜加密备份（ADR 0043）─────────────

    /// 导出整柜内核真源备份（只读、无副作用、不写事实）；恢复走 `backup::restore_backup`。
    pub fn export_backup(&self, password: &str) -> Result<BackupExport, KernelError> {
        let vmk = self.unlock_vmk_by_password(password)?;
        crate::backup::export_backup_with_domains(
            &self.data_dir,
            self.log.facts(),
            &vmk,
            now_ms(),
            &self.backup_domains,
        )
    }

    // ───────────── 多设备同步第一刀（ADR 0044，承接 ADR 0010）─────────────

    pub fn sync_primary_init(
        &mut self,
        password: &str,
    ) -> Result<crate::sync::SyncDeviceView, KernelError> {
        let vmk = self.unlock_vmk_by_password(password)?;
        self.sync_primary_init_with_vmk(&vmk)
    }

    fn sync_primary_init_with_vmk(
        &mut self,
        vmk: &[u8; 32],
    ) -> Result<crate::sync::SyncDeviceView, KernelError> {
        self.require_full_control()?;
        let now = now_ms();
        let signer = identity_signer::require_signer(&self.identity_signer)?;
        let (identity, created) = signer.initialize(&self.data_dir, vmk, now)?;
        if created {
            if let Some((kind, payload)) = signer.created_fact(&identity) {
                self.log.append(kind, "user", payload)?;
            }
        }
        let (view, created_sync) = crate::sync::init_primary(&self.data_dir, vmk, &identity, now)?;
        self.log.attach_sync(&view.device_id);
        if created_sync {
            self.log.append(
                "sync.device.initialized",
                "user",
                json!({
                    "personId": view.person_id,
                    "deviceId": view.device_id,
                    "primaryDeviceId": view.primary_device_id,
                    "epoch": view.epoch,
                    "fingerprint": view.fingerprint,
                }),
            )?;
        }
        Ok(view)
    }

    pub fn sync_replica_begin(
        &mut self,
        password: &str,
    ) -> Result<crate::sync::SyncEnrollment, KernelError> {
        self.require_full_control()?;
        let vmk = self.unlock_vmk_by_password(password)?;
        let (view, enrollment, created) =
            crate::sync::begin_replica(&self.data_dir, &vmk, now_ms())?;
        self.log.attach_sync(&view.device_id);
        if created {
            self.log.append(
                "sync.enrollment.started",
                "user",
                json!({
                    "deviceId": view.device_id,
                    "fingerprint": view.fingerprint,
                }),
            )?;
        }
        Ok(enrollment)
    }

    pub fn sync_state_view(
        &self,
        password: &str,
    ) -> Result<crate::sync::SyncDeviceView, KernelError> {
        let vmk = self.unlock_vmk_by_password(password)?;
        let state = crate::sync::load_state_required(&self.data_dir, &vmk)?;
        Ok(crate::sync::state_view(&state))
    }

    pub fn sync_approve_device(
        &mut self,
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
        enrollment: &crate::sync::SyncEnrollment,
    ) -> Result<crate::sync::SyncApproveResult, KernelError> {
        let vmk = self.unlock_vmk_by_password(password)?;
        self.sync_approve_device_with_vmk(&vmk, transport, enrollment)
    }

    fn sync_approve_device_with_vmk(
        &mut self,
        vmk: &[u8; 32],
        transport: &mut dyn crate::sync::SyncTransport,
        enrollment: &crate::sync::SyncEnrollment,
    ) -> Result<crate::sync::SyncApproveResult, KernelError> {
        self.require_full_control()?;
        let mut state = crate::sync::load_state_required(&self.data_dir, vmk)?;
        if state.role != crate::sync::SyncRole::Primary {
            return Err(KernelError::coded(
                "sync.device",
                "只有主设备可以批准新设备",
            ));
        }
        crate::sync::verify_enrollment(enrollment)?;
        let now = now_ms();
        let mut auth = crate::sync::unsigned_authorization(&state, enrollment, now)?;
        let input = crate::sync::authorization_signing_input(&auth)?;
        let signer = identity_signer::require_signer(&self.identity_signer)?;
        let signed = signer.sign(&self.data_dir, vmk, input.as_bytes())?;
        if signed.person_id != auth.person_id || signed.person_public_key != auth.root_ed25519 {
            return Err(KernelError::coded(
                "sync.admission",
                "柜根签名身份与同步状态不一致",
            ));
        }
        auth.signature = signed.signature;
        crate::sync::verify_authorization(&auth)?;
        let (admission, peer) = crate::sync::finalize_approval(
            &self.data_dir,
            vmk,
            &mut state,
            &auth,
            enrollment,
            now,
        )?;
        let bytes = serde_json::to_vec(&admission)?;
        let admission_bytes = bytes.len();
        transport.put(&enrollment.device_id, bytes)?;
        self.log.attach_sync(&state.device_id);
        self.log.append(
            "sync.device.approved",
            "user",
            json!({
                "personId": auth.person_id,
                "deviceId": auth.device_id,
                "primaryDeviceId": auth.primary_device_id,
                "epoch": auth.epoch,
                "fingerprint": enrollment.fingerprint,
            }),
        )?;
        Ok(crate::sync::SyncApproveResult {
            person_id: auth.person_id,
            primary_device_id: auth.primary_device_id,
            device_id: auth.device_id,
            epoch: auth.epoch,
            fingerprint: enrollment.fingerprint.clone(),
            peer,
            admission_bytes,
        })
    }

    pub fn sync_accept_admission(
        &mut self,
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
    ) -> Result<crate::sync::SyncAcceptResult, KernelError> {
        self.require_full_control()?;
        let vmk_old = self.unlock_vmk_by_password(password)?;
        self.sync_accept_admission_with_vmk(&vmk_old, password, transport)
    }

    fn sync_accept_admission_with_vmk(
        &mut self,
        vmk_old: &[u8; 32],
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
    ) -> Result<crate::sync::SyncAcceptResult, KernelError> {
        self.require_full_control()?;
        let mut state = crate::sync::load_state_required(&self.data_dir, vmk_old)?;
        if state.role != crate::sync::SyncRole::ReplicaPending {
            return Err(KernelError::coded(
                "sync.device",
                "当前设备不是在等待准入的新设备",
            ));
        }
        let envelopes = transport.take(&state.device_id)?;
        let Some(first) = envelopes.first() else {
            return Err(KernelError::coded(
                "sync.admission",
                "邮箱里没有待处理的准入包",
            ));
        };
        let admission: crate::sync::SyncAdmission = serde_json::from_slice(first)
            .map_err(|_| KernelError::coded("sync.admission", "准入包不是合法 JSON"))?;
        let host_key = self.host.platform_hsm_key();
        let result = crate::sync::accept_admission(
            &self.data_dir,
            &mut state,
            &admission,
            password,
            host_key.as_ref(),
            now_ms(),
            &self.backup_domains,
        )?;
        self.log.attach_sync(&state.device_id);
        self.log.append(
            "sync.paired",
            "user",
            json!({
                "personId": result.person_id,
                "deviceId": result.device_id,
                "primaryDeviceId": result.primary_device_id,
                "epoch": result.epoch,
                "fingerprint": result.fingerprint,
            }),
        )?;
        Ok(result)
    }

    pub fn sync_send_batch(
        &mut self,
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
        peer_device_id: &str,
    ) -> Result<crate::sync::SyncSendReceipt, KernelError> {
        self.require_full_control()?;
        let vmk = self.unlock_vmk_by_password(password)?;
        self.sync_send_batch_with_vmk(&vmk, transport, peer_device_id)
    }

    fn sync_send_batch_with_vmk(
        &mut self,
        vmk: &[u8; 32],
        transport: &mut dyn crate::sync::SyncTransport,
        peer_device_id: &str,
    ) -> Result<crate::sync::SyncSendReceipt, KernelError> {
        self.require_full_control()?;
        let state = crate::sync::load_state_required(&self.data_dir, vmk)?;
        if state.role == crate::sync::SyncRole::Revoked {
            return Err(KernelError::coded("sync.revoked", "本设备已被撤销同步资格"));
        }
        if !state.is_paired() {
            return Err(KernelError::coded("sync.state", "同步设备尚未配对"));
        }
        crate::sync::peer_required(&state, peer_device_id)?;
        self.log.attach_sync(&state.device_id);
        let all_events =
            crate::sync::synthesize_events(self.log.facts(), state.authoring_device_id())?;
        let total = all_events.len();
        let acked = state.acks.get(peer_device_id);
        let events: Vec<_> = all_events
            .into_iter()
            .filter(|event| {
                let acked_seq = acked
                    .and_then(|map| map.get(&event.source_device_id))
                    .copied()
                    .unwrap_or(0);
                event.author_seq > acked_seq
            })
            .collect();
        let skipped_by_ack = total - events.len();
        let event_count = events.len();
        let (envelope, bytes) =
            crate::sync::sign_batch_envelope(&state, peer_device_id, &events, now_ms())?;
        let byte_len = bytes.len();
        transport.put(peer_device_id, bytes)?;
        Ok(crate::sync::SyncSendReceipt {
            envelope_id: envelope.envelope_id,
            to_device_id: peer_device_id.to_string(),
            event_count,
            skipped_by_ack,
            bytes: byte_len,
            epoch: envelope.epoch,
        })
    }

    pub fn sync_send_ack(
        &mut self,
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
        peer_device_id: &str,
    ) -> Result<crate::sync::SyncSendReceipt, KernelError> {
        self.require_full_control()?;
        let vmk = self.unlock_vmk_by_password(password)?;
        let state = crate::sync::load_state_required(&self.data_dir, &vmk)?;
        if state.role == crate::sync::SyncRole::Revoked {
            return Err(KernelError::coded("sync.revoked", "本设备已被撤销同步资格"));
        }
        if !state.is_paired() {
            return Err(KernelError::coded("sync.state", "同步设备尚未配对"));
        }
        crate::sync::peer_required(&state, peer_device_id)?;
        self.log.attach_sync(&state.device_id);
        let ack = crate::sync::received_watermark(self.log.facts(), state.authoring_device_id());
        let (envelope, bytes) =
            crate::sync::sign_ack_envelope(&state, peer_device_id, &ack, now_ms())?;
        let byte_len = bytes.len();
        transport.put(peer_device_id, bytes)?;
        Ok(crate::sync::SyncSendReceipt {
            envelope_id: envelope.envelope_id,
            to_device_id: peer_device_id.to_string(),
            event_count: 0,
            skipped_by_ack: 0,
            bytes: byte_len,
            epoch: envelope.epoch,
        })
    }

    /// 发送当前协议版本/能力声明（ADR 0090 `hello` 控制信封）。
    pub fn sync_send_hello(
        &mut self,
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
        peer_device_id: &str,
    ) -> Result<crate::sync::SyncSendReceipt, KernelError> {
        let capabilities: Vec<String> = crate::sync::SYNC_PROTOCOL_CAPABILITIES
            .iter()
            .map(|item| item.to_string())
            .collect();
        self.sync_send_hello_announcement(
            password,
            transport,
            peer_device_id,
            crate::sync::SYNC_PROTOCOL_HANDSHAKE_VERSION,
            &capabilities,
        )
    }

    /// 发送显式协议声明（协议协商与兼容性测试用；生产调用 `sync_send_hello`）。
    pub fn sync_send_hello_announcement(
        &mut self,
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
        peer_device_id: &str,
        protocol_version: u32,
        capabilities: &[String],
    ) -> Result<crate::sync::SyncSendReceipt, KernelError> {
        self.require_full_control()?;
        let vmk = self.unlock_vmk_by_password(password)?;
        let state = crate::sync::load_state_required(&self.data_dir, &vmk)?;
        if state.role == crate::sync::SyncRole::Revoked {
            return Err(KernelError::coded("sync.revoked", "本设备已被撤销同步资格"));
        }
        if !state.is_paired() {
            return Err(KernelError::coded("sync.state", "同步设备尚未配对"));
        }
        crate::sync::peer_required(&state, peer_device_id)?;
        let (envelope, bytes) = crate::sync::sign_hello_envelope(
            &state,
            peer_device_id,
            protocol_version,
            capabilities,
            now_ms(),
        )?;
        let byte_len = bytes.len();
        transport.put(peer_device_id, bytes)?;
        Ok(crate::sync::SyncSendReceipt {
            envelope_id: envelope.envelope_id,
            to_device_id: peer_device_id.to_string(),
            event_count: 0,
            skipped_by_ack: 0,
            bytes: byte_len,
            epoch: envelope.epoch,
        })
    }

    pub fn sync_reset_peer_ack(
        &mut self,
        password: &str,
        peer_device_id: &str,
    ) -> Result<bool, KernelError> {
        self.require_full_control()?;
        let vmk = self.unlock_vmk_by_password(password)?;
        let mut state = crate::sync::load_state_required(&self.data_dir, &vmk)?;
        if state.role == crate::sync::SyncRole::Revoked {
            return Err(KernelError::coded("sync.revoked", "本设备已被撤销同步资格"));
        }
        if !state.is_paired() {
            return Err(KernelError::coded("sync.state", "同步设备尚未配对"));
        }
        crate::sync::peer_required(&state, peer_device_id)?;
        let removed = state.acks.remove(peer_device_id).is_some();
        if removed {
            crate::sync::save_state(&self.data_dir, &vmk, &state)?;
        }
        Ok(removed)
    }

    pub fn sync_revoke_device(
        &mut self,
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
        device_id: &str,
        reason: Option<&str>,
    ) -> Result<crate::sync::SyncRevokeResult, KernelError> {
        self.require_full_control()?;
        let vmk = self.unlock_vmk_by_password(password)?;
        self.sync_revoke_device_with_vmk(&vmk, transport, device_id, reason)
    }

    fn sync_revoke_device_with_vmk(
        &mut self,
        vmk: &[u8; 32],
        transport: &mut dyn crate::sync::SyncTransport,
        device_id: &str,
        reason: Option<&str>,
    ) -> Result<crate::sync::SyncRevokeResult, KernelError> {
        self.require_full_control()?;
        let mut state = crate::sync::load_state_required(&self.data_dir, vmk)?;
        if state.role == crate::sync::SyncRole::Revoked {
            return Err(KernelError::coded("sync.revoked", "本设备已被撤销同步资格"));
        }
        if state.role != crate::sync::SyncRole::Primary {
            return Err(KernelError::coded("sync.device", "只有主设备可以撤销设备"));
        }
        if !crate::sync::valid_device_id(device_id) {
            return Err(KernelError::coded("sync.device", "待撤销设备 id 非法"));
        }
        if device_id == state.device_id {
            return Err(KernelError::coded("sync.device", "不能撤销当前主设备自己"));
        }
        let reason = crate::sync::normalize_revoke_reason(reason)?;
        if let Some(existing) = state
            .revoked
            .iter()
            .find(|record| record.device_id == device_id)
        {
            return Ok(crate::sync::SyncRevokeResult {
                revoked_device_id: existing.device_id.clone(),
                epoch: state.epoch,
                revoked_at_ms: Some(existing.revoked_at_ms),
                notified_peers: 0,
                notified_revoked_device: false,
                already_revoked: true,
                reason: existing.reason.clone(),
                queued_notifications: 0,
                delivered_notifications: 0,
            });
        }
        let target = crate::sync::peer_required(&state, device_id)?.clone();
        let old_epoch = state.epoch;
        let new_epoch = old_epoch
            .checked_add(1)
            .ok_or_else(|| KernelError::coded("sync.device", "同步 epoch 已达上限"))?;
        let now = now_ms();
        let notice =
            crate::sync::build_revocation_notice(&state, &target, new_epoch, reason.clone(), now)?;
        let mut pending: Vec<(String, Vec<u8>)> = Vec::new();
        for peer_id in state.peers.keys() {
            if peer_id == device_id {
                continue;
            }
            let (_, bytes) =
                crate::sync::sign_revocation_envelope(&state, peer_id, old_epoch, &notice, now)?;
            pending.push((peer_id.clone(), bytes));
        }
        let notified_peers = pending.len();
        let (_, revoked_bytes) =
            crate::sync::sign_revocation_envelope(&state, device_id, old_epoch, &notice, now)?;
        // 先原子落盘新 epoch/名册，再投递通知；投递结果不回滚已轮换的 epoch。
        state.peers.remove(device_id);
        state.acks.remove(device_id);
        state.protocols.remove(device_id);
        state.epoch = new_epoch;
        for peer in state.peers.values_mut() {
            peer.epoch = new_epoch;
        }
        state.revoked.push(crate::sync::RevokedDeviceRecord {
            device_id: target.device_id.clone(),
            ed25519: target.ed25519.clone(),
            epoch: new_epoch,
            revoked_at_ms: now.max(1),
            reason: reason.clone(),
        });
        crate::sync::save_state(&self.data_dir, vmk, &state)?;
        for (peer_id, bytes) in pending {
            transport.put(&peer_id, bytes)?;
        }
        transport.put(device_id, revoked_bytes)?;
        self.log.attach_sync(&state.device_id);
        self.log.append(
            "sync.device.revoked",
            "user",
            json!({
                "personId": state.person_id,
                "deviceId": target.device_id,
                "primaryDeviceId": state.device_id,
                "epoch": new_epoch,
                "reason": reason,
            }),
        )?;
        Ok(crate::sync::SyncRevokeResult {
            revoked_device_id: target.device_id,
            epoch: new_epoch,
            revoked_at_ms: Some(now.max(1)),
            notified_peers,
            notified_revoked_device: true,
            already_revoked: false,
            reason,
            queued_notifications: 0,
            delivered_notifications: 0,
        })
    }

    /// 产品壳/HTTP 面板状态（ADR 0091）：只使用已解锁的 VMK；锁定返回 `unlocked=false`。
    pub fn sync_panel_status(&self) -> Result<SyncPanelStatus, KernelError> {
        let capabilities: Vec<String> = crate::sync::SYNC_PROTOCOL_CAPABILITIES
            .iter()
            .map(|item| item.to_string())
            .collect();
        let Some(vmk) = self.unlocked_vmk else {
            return Ok(SyncPanelStatus {
                unlocked: false,
                initialized: false,
                view: None,
                conflicts: crate::sync::SyncConflictProjection::default(),
                protocol_version: crate::sync::SYNC_PROTOCOL_HANDSHAKE_VERSION,
                capabilities,
            });
        };
        let Some(state) = crate::sync::load_state(&self.data_dir, &vmk)? else {
            return Ok(SyncPanelStatus {
                unlocked: true,
                initialized: false,
                view: None,
                conflicts: crate::sync::SyncConflictProjection::default(),
                protocol_version: crate::sync::SYNC_PROTOCOL_HANDSHAKE_VERSION,
                capabilities,
            });
        };
        let view = crate::sync::state_view(&state);
        let events = crate::sync::synthesize_events(self.log.facts(), state.authoring_device_id())?;
        let conflicts = crate::sync::detect_conflicts(&events);
        Ok(SyncPanelStatus {
            unlocked: true,
            initialized: true,
            view: Some(view),
            conflicts,
            protocol_version: crate::sync::SYNC_PROTOCOL_HANDSHAKE_VERSION,
            capabilities,
        })
    }

    fn require_unlocked_vmk(&self) -> Result<[u8; 32], KernelError> {
        self.unlocked_vmk.ok_or_else(|| {
            KernelError::coded("vault.locked", "保险柜已锁定：请先用保险柜口令解锁保险柜")
        })
    }

    pub fn sync_panel_init_primary(&mut self) -> Result<crate::sync::SyncDeviceView, KernelError> {
        self.require_full_control()?;
        let vmk = self.require_unlocked_vmk()?;
        self.sync_primary_init_with_vmk(&vmk)
    }

    /// 生成一次性设备注册材料（配对向导/测试数据用，不落盘、不写事实）。
    pub fn sync_create_enrollment(&self) -> Result<crate::sync::SyncEnrollment, KernelError> {
        let _ = self.require_unlocked_vmk()?;
        crate::sync::create_ephemeral_enrollment(now_ms())
    }

    /// 解锁态批准新设备（使用本机内存发件箱，ADR 0091）。
    pub fn sync_panel_approve_device(
        &mut self,
        enrollment: &crate::sync::SyncEnrollment,
    ) -> Result<crate::sync::SyncApproveResult, KernelError> {
        let vmk = self.require_unlocked_vmk()?;
        let mut outbox = std::mem::take(&mut self.sync_outbox);
        let result = self.sync_approve_device_with_vmk(&vmk, &mut outbox, enrollment);
        self.sync_outbox = outbox;
        result
    }

    /// 解锁态撤销设备（ADR 0091/0097）：通知先写入 VMK 密封的持久发件箱再提交 epoch/名册轮换；
    /// 发件箱写失败则状态不变，中继未配置/损坏/失败不使撤销失败，提交后 best-effort 立即投递。
    pub fn sync_panel_revoke_device(
        &mut self,
        device_id: &str,
        reason: Option<&str>,
    ) -> Result<crate::sync::SyncRevokeResult, KernelError> {
        let vmk = self.require_unlocked_vmk()?;
        self.sync_panel_revoke_device_with_vmk(&vmk, device_id, reason)
    }

    fn sync_panel_revoke_device_with_vmk(
        &mut self,
        vmk: &[u8; 32],
        device_id: &str,
        reason: Option<&str>,
    ) -> Result<crate::sync::SyncRevokeResult, KernelError> {
        self.require_full_control()?;
        let mut state = crate::sync::load_state_required(&self.data_dir, vmk)?;
        if state.role == crate::sync::SyncRole::Revoked {
            return Err(KernelError::coded("sync.revoked", "本设备已被撤销同步资格"));
        }
        if state.role != crate::sync::SyncRole::Primary {
            return Err(KernelError::coded("sync.device", "只有主设备可以撤销设备"));
        }
        if !crate::sync::valid_device_id(device_id) {
            return Err(KernelError::coded("sync.device", "待撤销设备 id 非法"));
        }
        if device_id == state.device_id {
            return Err(KernelError::coded("sync.device", "不能撤销当前主设备自己"));
        }
        let reason = crate::sync::normalize_revoke_reason(reason)?;
        if let Some(existing) = state
            .revoked
            .iter()
            .find(|record| record.device_id == device_id)
        {
            return Ok(crate::sync::SyncRevokeResult {
                revoked_device_id: existing.device_id.clone(),
                epoch: state.epoch,
                revoked_at_ms: Some(existing.revoked_at_ms),
                notified_peers: 0,
                notified_revoked_device: false,
                already_revoked: true,
                reason: existing.reason.clone(),
                queued_notifications: 0,
                delivered_notifications: 0,
            });
        }
        let target = crate::sync::peer_required(&state, device_id)?.clone();
        let old_epoch = state.epoch;
        let new_epoch = old_epoch
            .checked_add(1)
            .ok_or_else(|| KernelError::coded("sync.device", "同步 epoch 已达上限"))?;
        let now = now_ms();
        let notice =
            crate::sync::build_revocation_notice(&state, &target, new_epoch, reason.clone(), now)?;
        let mut pending: Vec<(String, crate::sync::SyncEnvelope, Vec<u8>)> = Vec::new();
        for peer_id in state.peers.keys() {
            if peer_id == device_id {
                continue;
            }
            let (envelope, bytes) =
                crate::sync::sign_revocation_envelope(&state, peer_id, old_epoch, &notice, now)?;
            pending.push((peer_id.clone(), envelope, bytes));
        }
        let notified_peers = pending.len();
        let (revoked_envelope, revoked_bytes) =
            crate::sync::sign_revocation_envelope(&state, device_id, old_epoch, &notice, now)?;

        // 1) 先原子落盘发件箱：失败则同步状态（epoch/名册/撤销记录/事实）完全不变。
        let previous_entries = crate::sync_outbox::load_outbox(&self.data_dir, vmk)?;
        let mut entries = previous_entries.clone();
        for (peer_id, envelope, bytes) in &pending {
            entries.push(crate::sync_outbox::make_entry(
                crate::sync_outbox::OUTBOX_KIND_REVOCATION,
                peer_id,
                envelope,
                bytes,
                new_epoch,
                now,
            )?);
        }
        entries.push(crate::sync_outbox::make_entry(
            crate::sync_outbox::OUTBOX_KIND_REVOCATION,
            device_id,
            &revoked_envelope,
            &revoked_bytes,
            new_epoch,
            now,
        )?);
        let queued_notifications = notified_peers + 1;
        crate::sync_outbox::save_outbox(&self.data_dir, vmk, &entries)?;

        // 2) 再原子落盘新 epoch/名册/撤销记录（提交点）；失败尽力回滚发件箱并返回原错误。
        state.peers.remove(device_id);
        state.acks.remove(device_id);
        state.protocols.remove(device_id);
        state.epoch = new_epoch;
        for peer in state.peers.values_mut() {
            peer.epoch = new_epoch;
        }
        state.revoked.push(crate::sync::RevokedDeviceRecord {
            device_id: target.device_id.clone(),
            ed25519: target.ed25519.clone(),
            epoch: new_epoch,
            revoked_at_ms: now.max(1),
            reason: reason.clone(),
        });
        if let Err(err) = crate::sync::save_state(&self.data_dir, vmk, &state) {
            let _ = crate::sync_outbox::save_outbox(&self.data_dir, vmk, &previous_entries);
            return Err(err);
        }

        // 3) 提交后 best-effort 立即投递（中继不可用不影响撤销结果）。
        let delivered_notifications =
            self.deliver_outbox_immediately_best_effort(vmk, &state, entries);
        self.log.attach_sync(&state.device_id);
        self.log.append(
            "sync.device.revoked",
            "user",
            json!({
                "personId": state.person_id,
                "deviceId": target.device_id,
                "primaryDeviceId": state.device_id,
                "epoch": new_epoch,
                "reason": reason,
            }),
        )?;
        Ok(crate::sync::SyncRevokeResult {
            revoked_device_id: target.device_id,
            epoch: new_epoch,
            revoked_at_ms: Some(now.max(1)),
            notified_peers,
            notified_revoked_device: true,
            already_revoked: false,
            reason,
            queued_notifications,
            delivered_notifications,
        })
    }

    /// 从 VMK 密封的中继配置与给定同步状态构造客户端（ADR 0094/0097）。
    fn outbox_relay_client(
        &self,
        vmk: &[u8; 32],
        state: &crate::sync::SyncState,
    ) -> Result<crate::sync_relay::HttpSyncRelay, KernelError> {
        let (base_url, token) = crate::sync_relay::load_relay_client_secret(&self.data_dir, vmk)?;
        crate::sync_relay::HttpSyncRelay::new(
            &base_url,
            &token,
            &state.device_id,
            &state.device_ed25519_secret,
        )
    }

    /// 提交点之后的立即投递（best-effort，忽略退避）：中继未配置/损坏/解封失败/网络错误都不使
    /// 主操作失败；有尝试时把结果尽力写回发件箱，未配置时条目保持原样。
    fn deliver_outbox_immediately_best_effort(
        &self,
        vmk: &[u8; 32],
        state: &crate::sync::SyncState,
        mut entries: Vec<crate::sync_outbox::OutboxEntry>,
    ) -> usize {
        if entries.is_empty() {
            return 0;
        }
        let Ok(mut relay) = self.outbox_relay_client(vmk, state) else {
            return 0;
        };
        let now = now_ms();
        let delivery = crate::sync_outbox::deliver_entries(&mut entries, &mut relay, false, now);
        if delivery.attempted > 0 {
            let _ = crate::sync_outbox::save_outbox(&self.data_dir, vmk, &entries);
        }
        delivery.delivered
    }

    /// 发件箱状态视图（ADR 0097）：解锁即可；无同步状态/未配对/非主设备返回空视图；
    /// 只应用清理规则做内存过滤，不写盘、不写事实。
    pub fn sync_panel_outbox_status(
        &self,
    ) -> Result<crate::sync_outbox::SyncOutboxView, KernelError> {
        let vmk = self.require_unlocked_vmk()?;
        let Some(state) = crate::sync::load_state(&self.data_dir, &vmk)? else {
            return Ok(crate::sync_outbox::SyncOutboxView::empty());
        };
        if !state.is_paired() || state.role != crate::sync::SyncRole::Primary {
            return Ok(crate::sync_outbox::SyncOutboxView::empty());
        }
        let entries = crate::sync_outbox::load_outbox(&self.data_dir, &vmk)?;
        let (entries, _dropped) = crate::sync_outbox::cleanup_entries(&state, entries);
        Ok(crate::sync_outbox::SyncOutboxView {
            pending_count: entries.len(),
            entries: entries.iter().map(|entry| entry.view()).collect(),
        })
    }

    /// 手动/后台重试发件箱（ADR 0097）：每 peer FIFO；`due_only` 只处理到期队头；
    /// 无可尝试条目不读中继配置；本轮变更单次原子落盘；不写事实。
    pub fn sync_panel_outbox_retry(
        &mut self,
        due_only: bool,
    ) -> Result<crate::sync_outbox::SyncOutboxRetryResult, KernelError> {
        self.require_full_control()?;
        let vmk = self.require_unlocked_vmk()?;
        let state = crate::sync::load_state_required(&self.data_dir, &vmk)?;
        if state.role == crate::sync::SyncRole::Revoked {
            return Err(KernelError::coded("sync.revoked", "本设备已被撤销同步资格"));
        }
        if state.role != crate::sync::SyncRole::Primary {
            return Err(KernelError::coded(
                "sync.device",
                "只有主设备可以重试控制通知发件箱",
            ));
        }
        if !state.is_paired() {
            return Err(KernelError::coded("sync.state", "同步设备尚未配对"));
        }
        let loaded = crate::sync_outbox::load_outbox(&self.data_dir, &vmk)?;
        let (mut entries, dropped) = crate::sync_outbox::cleanup_entries(&state, loaded);
        if dropped > 0 {
            crate::sync_outbox::save_outbox(&self.data_dir, &vmk, &entries)?;
        }
        let now = now_ms();
        if !crate::sync_outbox::has_deliverable(&entries, due_only, now) {
            return Ok(crate::sync_outbox::SyncOutboxRetryResult::zero(
                entries.len(),
                dropped,
            ));
        }
        let mut relay = self.outbox_relay_client(&vmk, &state)?;
        let delivery = crate::sync_outbox::deliver_entries(&mut entries, &mut relay, due_only, now);
        if delivery.attempted > 0 {
            crate::sync_outbox::save_outbox(&self.data_dir, &vmk, &entries)?;
        }
        Ok(crate::sync_outbox::SyncOutboxRetryResult {
            attempted: delivery.attempted,
            delivered: delivery.delivered,
            pending: entries.len(),
            dropped,
            failures: delivery.failures,
        })
    }

    /// 用当前保险柜口令与密封同步状态构造 HTTP 同步中继客户端（ADR 0090）。
    pub fn sync_http_relay(
        &self,
        password: &str,
        base_url: &str,
        relay_token: &str,
    ) -> Result<crate::sync_relay::HttpSyncRelay, KernelError> {
        let vmk = self.unlock_vmk_by_password(password)?;
        let state = crate::sync::load_state_required(&self.data_dir, &vmk)?;
        crate::sync_relay::HttpSyncRelay::new(
            base_url,
            relay_token,
            &state.device_id,
            &state.device_ed25519_secret,
        )
    }

    /// 从 VMK 密封的桌面端中继配置构造客户端（ADR 0094）；未配置 `sync.relay-not-configured`。
    fn build_configured_http_relay(
        &self,
        vmk: &[u8; 32],
    ) -> Result<crate::sync_relay::HttpSyncRelay, KernelError> {
        let (base_url, token) = crate::sync_relay::load_relay_client_secret(&self.data_dir, vmk)?;
        let state = crate::sync::load_state_required(&self.data_dir, vmk)?;
        crate::sync_relay::HttpSyncRelay::new(
            &base_url,
            &token,
            &state.device_id,
            &state.device_ed25519_secret,
        )
    }

    // ───────────── 桌面端同步中继配置与配对 / 收发面板入口（ADR 0094）─────────────

    /// 读取中继配置视图（已解锁；不返回令牌/密文，锁定 `vault.locked`）。
    pub fn sync_panel_relay_status(
        &self,
    ) -> Result<crate::sync_relay::SyncRelayConfigView, KernelError> {
        let vmk = self.require_unlocked_vmk()?;
        crate::sync_relay::relay_config_status(&self.data_dir, &vmk)
    }

    /// 保存中继配置（完整控制 + 已解锁）：地址/令牌校验后以 VMK 密封原子写入 `sync/relay.json`。
    pub fn sync_panel_relay_configure(
        &mut self,
        base_url: &str,
        token: &str,
    ) -> Result<crate::sync_relay::SyncRelayConfigView, KernelError> {
        self.require_full_control()?;
        let vmk = self.require_unlocked_vmk()?;
        crate::sync_relay::save_relay_config(&self.data_dir, &vmk, base_url, token, now_ms())
    }

    /// 清除中继配置（完整控制 + 已解锁；不存在视为已清除，幂等）。
    pub fn sync_panel_relay_clear(
        &mut self,
    ) -> Result<crate::sync_relay::SyncRelayConfigView, KernelError> {
        self.require_full_control()?;
        let _vmk = self.require_unlocked_vmk()?;
        crate::sync_relay::clear_relay_config(&self.data_dir)
    }

    /// 真实从设备注册材料生成入口（ADR 0094）：持久化 `ReplicaPending` 状态并返回绑定本机设备密钥的注册材料；
    /// 与测试/临时 `sync_create_enrollment` 分离。
    pub fn sync_panel_replica_begin(&mut self) -> Result<crate::sync::SyncEnrollment, KernelError> {
        self.require_full_control()?;
        let vmk = self.require_unlocked_vmk()?;
        let (view, enrollment, created) =
            crate::sync::begin_replica(&self.data_dir, &vmk, now_ms())?;
        self.log.attach_sync(&view.device_id);
        if created {
            self.log.append(
                "sync.enrollment.started",
                "user",
                json!({
                    "deviceId": view.device_id,
                    "fingerprint": view.fingerprint,
                }),
            )?;
        }
        Ok(enrollment)
    }

    /// 主设备经已配置中继批准新设备（把准入包投递到目标从设备邮箱）。
    pub fn sync_panel_relay_approve(
        &mut self,
        enrollment: &crate::sync::SyncEnrollment,
    ) -> Result<crate::sync::SyncApproveResult, KernelError> {
        self.require_full_control()?;
        let vmk = self.require_unlocked_vmk()?;
        let mut relay = self.build_configured_http_relay(&vmk)?;
        self.sync_approve_device_with_vmk(&vmk, &mut relay, enrollment)
    }

    /// 从设备经已配置中继领取准入包并完成配对（`password` 同时用于接收后重封新柜与解锁会话）。
    pub fn sync_panel_relay_accept(
        &mut self,
        password: &str,
    ) -> Result<crate::sync::SyncAcceptResult, KernelError> {
        self.require_full_control()?;
        let vmk_old = self.unlock_vmk_by_password(password)?;
        let (base_url, token) =
            crate::sync_relay::load_relay_client_secret(&self.data_dir, &vmk_old)?;
        let state = crate::sync::load_state_required(&self.data_dir, &vmk_old)?;
        let mut relay = crate::sync_relay::HttpSyncRelay::new(
            &base_url,
            &token,
            &state.device_id,
            &state.device_ed25519_secret,
        )?;
        let result = self.sync_accept_admission_with_vmk(&vmk_old, password, &mut relay)?;
        // 准入后柜的 VMK 切换为与新主设备共享的 VMK：刷新解锁会话并用新 VMK 重封 relay.json
        // （令牌不变，仍不回显）。重封失败时清除旧密钥域密封的失效配置，由用户重新配置。
        let vault = self
            .read_vault()?
            .ok_or_else(|| KernelError::coded("vault.locked", "保险柜尚未初始化"))?;
        let vmk_new = crate::vault::unlock_by_password(&vault, password)?;
        self.unlocked_vmk = Some(vmk_new);
        if crate::sync_relay::save_relay_config(
            &self.data_dir,
            &vmk_new,
            &base_url,
            &token,
            now_ms(),
        )
        .is_err()
        {
            let _ = crate::sync_relay::clear_relay_config(&self.data_dir);
        }
        Ok(result)
    }

    /// 经已配置中继向指定已授权 peer 发送增量事件信封。
    pub fn sync_panel_relay_send(
        &mut self,
        peer_device_id: &str,
    ) -> Result<crate::sync::SyncSendReceipt, KernelError> {
        self.require_full_control()?;
        let vmk = self.require_unlocked_vmk()?;
        let mut relay = self.build_configured_http_relay(&vmk)?;
        self.sync_send_batch_with_vmk(&vmk, &mut relay, peer_device_id)
    }

    /// 经已配置中继领取本机邮箱并处理来自指定 peer 的信封（事件批/ack/撤销/提升/hello）。
    pub fn sync_panel_relay_receive(
        &mut self,
        from_peer_device_id: &str,
    ) -> Result<crate::sync::SyncReceiveResult, KernelError> {
        self.require_full_control()?;
        let vmk = self.require_unlocked_vmk()?;
        let mut relay = self.build_configured_http_relay(&vmk)?;
        self.sync_receive_batch_with_vmk(&vmk, &mut relay, from_peer_device_id)
    }

    pub fn sync_receive_batch(
        &mut self,
        password: &str,
        transport: &mut dyn crate::sync::SyncTransport,
        from_peer_device_id: &str,
    ) -> Result<crate::sync::SyncReceiveResult, KernelError> {
        self.require_full_control()?;
        let vmk = self.unlock_vmk_by_password(password)?;
        self.sync_receive_batch_with_vmk(&vmk, transport, from_peer_device_id)
    }

    fn sync_receive_batch_with_vmk(
        &mut self,
        vmk: &[u8; 32],
        transport: &mut dyn crate::sync::SyncTransport,
        from_peer_device_id: &str,
    ) -> Result<crate::sync::SyncReceiveResult, KernelError> {
        self.require_full_control()?;
        let mut state = crate::sync::load_state_required(&self.data_dir, vmk)?;
        if state.role == crate::sync::SyncRole::Revoked {
            return Err(KernelError::coded("sync.revoked", "本设备已被撤销同步资格"));
        }
        if !state.is_paired() {
            return Err(KernelError::coded("sync.state", "同步设备尚未配对"));
        }
        crate::sync::peer_required(&state, from_peer_device_id)?;
        self.log.attach_sync(&state.device_id);
        let local_device_id = state.authoring_device_id().to_string();
        let mailbox = transport.take(&state.device_id)?;
        // 邮箱按信封 `from` 归属筛选（多 peer 星型共用邮箱，ADR 0089）：
        // 其他仍授权 peer 的信封放回邮箱留给对应接收；未授权/已撤销设备或无法解析发送方的信封丢弃。
        let mut envelopes = Vec::new();
        let mut deferred = Vec::new();
        for bytes in mailbox {
            let from = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|value| {
                    value
                        .get("from")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                });
            match from.as_deref() {
                Some(sender) if sender == from_peer_device_id => envelopes.push(bytes),
                Some(sender) if state.peers.contains_key(sender) => deferred.push(bytes),
                Some(_) => {}
                None => envelopes.push(bytes),
            }
        }
        for bytes in deferred {
            transport.put(&state.device_id, bytes)?;
        }
        let mut seen = crate::sync::seen_event_ids(self.log.facts(), &local_device_id);
        let mut imported = 0usize;
        let mut skipped = 0usize;
        let mut controls_applied = 0usize;
        let mut revocations_applied = 0usize;
        let mut protocols_applied = 0usize;
        let mut promotions_applied = 0usize;
        let mut revoked_self = false;
        let mut ack_dirty = false;
        let mut protocol_dirty = false;
        let mut duplicates_skipped = 0usize;
        for bytes in &envelopes {
            let opened = match crate::sync::open_sync_envelope(&state, from_peer_device_id, bytes) {
                Ok(opened) => opened,
                Err(err) => {
                    // 规则 B（ADR 0097）：旧 epoch 已应用撤销通知的重复/迟到重放幂等跳过，保持原错误语义。
                    if err.code() == Some("sync.envelope.epoch")
                        && crate::sync::classify_replayed_revocation(
                            &state,
                            from_peer_device_id,
                            bytes,
                        )
                    {
                        duplicates_skipped += 1;
                        continue;
                    }
                    return Err(err);
                }
            };
            match opened {
                crate::sync::OpenedSyncEnvelope::Batch(events) => {
                    for event in &events {
                        if seen.contains(&event.event_id) {
                            skipped += 1;
                            continue;
                        }
                        let payload = crate::sync::remote_payload(event)?;
                        self.log.append_remote(
                            &event.kind,
                            event.time_ms,
                            &event.actor,
                            payload,
                        )?;
                        seen.insert(event.event_id.clone());
                        imported += 1;
                    }
                }
                crate::sync::OpenedSyncEnvelope::Ack(ack) => {
                    let changed = crate::sync::apply_ack_watermark(
                        &mut state,
                        from_peer_device_id,
                        &ack,
                        self.log.facts(),
                        &local_device_id,
                    );
                    ack_dirty = ack_dirty || changed;
                    controls_applied += 1;
                }
                crate::sync::OpenedSyncEnvelope::Revocation(notice) => {
                    let outcome = crate::sync::apply_revocation_notice(
                        &self.data_dir,
                        vmk,
                        &mut state,
                        from_peer_device_id,
                        &notice,
                        now_ms(),
                    )?;
                    if outcome.already_applied {
                        // 规则 A（ADR 0097）：已记录同一撤销通知 → 幂等跳过，不写状态/事实。
                        duplicates_skipped += 1;
                        continue;
                    }
                    revocations_applied += 1;
                    controls_applied += 1;
                    ack_dirty = false;
                    protocol_dirty = false;
                    if outcome.revoked_self {
                        revoked_self = true;
                        break;
                    }
                }
                crate::sync::OpenedSyncEnvelope::Hello {
                    protocol_version,
                    capabilities,
                } => {
                    let changed = crate::sync::apply_hello(
                        &mut state,
                        from_peer_device_id,
                        protocol_version,
                        capabilities,
                        now_ms(),
                    );
                    protocol_dirty = protocol_dirty || changed;
                    protocols_applied += 1;
                    controls_applied += 1;
                }
                crate::sync::OpenedSyncEnvelope::Promotion(notice) => {
                    crate::sync::apply_primary_promotion_notice(
                        &self.data_dir,
                        vmk,
                        &mut state,
                        from_peer_device_id,
                        &notice,
                        now_ms(),
                    )?;
                    promotions_applied += 1;
                    controls_applied += 1;
                    ack_dirty = false;
                    protocol_dirty = false;
                }
            }
        }
        if ack_dirty || protocol_dirty {
            crate::sync::save_state(&self.data_dir, vmk, &state)?;
        }
        Ok(crate::sync::SyncReceiveResult {
            from_device_id: from_peer_device_id.to_string(),
            imported,
            skipped,
            envelopes: envelopes.len(),
            controls_applied,
            revocations_applied,
            protocols_applied,
            promotions_applied,
            revoked_self,
            epoch: state.epoch,
            duplicates_skipped,
        })
    }

    pub fn sync_conflicts(
        &self,
        password: &str,
    ) -> Result<crate::sync::SyncConflictProjection, KernelError> {
        let vmk = self.unlock_vmk_by_password(password)?;
        let state = crate::sync::load_state_required(&self.data_dir, &vmk)?;
        let events = crate::sync::synthesize_events(self.log.facts(), state.authoring_device_id())?;
        Ok(crate::sync::detect_conflicts(&events))
    }

    // ───────────── 声明式后台任务（ADR 0045）─────────────

    pub fn list_background_jobs(&self) -> Result<Vec<BackgroundJobView>, KernelError> {
        let projected = self.project()?;
        let now = now_ms();
        let mut views = Vec::new();
        for plugin in projected.plugins.values() {
            for spec in &plugin.manifest.background_jobs {
                views.push(build_job_view(&projected, plugin, spec, now));
            }
        }
        Ok(views)
    }

    pub fn background_job_view(
        &self,
        plugin_id: &str,
        job_id: &str,
    ) -> Result<BackgroundJobView, KernelError> {
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let projected = self.project()?;
        let plugin = projected.plugins.get(&plugin_id).ok_or_else(|| {
            KernelError::coded("job.not-found", format!("插件未安装：{plugin_id}"))
        })?;
        let spec = find_job_spec(plugin, &job_id)?;
        Ok(build_job_view(&projected, plugin, spec, now_ms()))
    }

    pub fn background_job_authorization_view(
        &self,
        plugin_id: &str,
        job_id: &str,
    ) -> Result<BackgroundJobAuthorizationView, KernelError> {
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let projected = self.project()?;
        let Some(auth) = projected
            .job_authorizations
            .get(&(plugin_id.clone(), job_id.clone()))
        else {
            return Err(KernelError::coded(
                "job.authorization-required",
                format!("后台任务尚未获得授权：{plugin_id}/{job_id}"),
            ));
        };
        Ok(build_job_authorization_view(
            auth,
            &plugin_id,
            &job_id,
            now_ms(),
        ))
    }

    /// 逐任务授权（ADR 0047）：按任务授予有时限、有运行次数预算的权限范围；
    /// 后一次授权覆盖前一次并重置已用次数；不要求插件级永久档权限。
    pub fn grant_background_job(
        &mut self,
        plugin_id: &str,
        job_id: &str,
        granted_by: &str,
        ttl_ms: Option<u64>,
        max_runs: Option<u32>,
    ) -> Result<BackgroundJobAuthorizationView, KernelError> {
        self.require_full_control()?;
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let granted_by = action::clean_text(granted_by, "grantedBy", 64)?;
        let ttl_ms = jobs::resolve_job_authorization_ttl(ttl_ms)?;
        let max_runs = jobs::resolve_job_authorization_max_runs(max_runs)?;
        let projected = self.project()?;
        let plugin = projected.plugins.get(&plugin_id).ok_or_else(|| {
            KernelError::coded("job.not-found", format!("插件未安装：{plugin_id}"))
        })?;
        let spec = find_job_spec(plugin, &job_id)?;
        if plugin.manifest.runs != "local" {
            return Err(KernelError::coded(
                "job.not-allowed",
                format!("后台任务只允许本机插件（runs = local）：{plugin_id}"),
            ));
        }
        if !plugin.manifest.needs.contains_key("background-jobs")
            || !self.host.capabilities.contains("background-jobs")
        {
            return Err(KernelError::coded(
                "job.host-unavailable",
                format!(
                    "宿主未提供 background-jobs 能力，插件 {} 无法授权后台任务 {job_id}",
                    plugin_id
                ),
            ));
        }
        let expires_at_ms = now_ms().saturating_add(ttl_ms);
        self.log.append(
            "job.authorization.granted",
            &granted_by,
            json!({
                "pluginId": plugin_id,
                "jobId": job_id,
                "permission": spec.permission,
                "grantedBy": granted_by,
                "expiresAtMs": expires_at_ms,
                "maxRuns": max_runs,
            }),
        )?;
        self.background_job_authorization_view(&plugin_id, &job_id)
    }

    /// 撤销逐任务授权：写 `job.authorization.revoked`，并把该任务进行中 run 记为
    /// `job.run.failed(error=authorization-revoked)`；已撤销幂等不重复写事实。
    pub fn revoke_background_job(
        &mut self,
        plugin_id: &str,
        job_id: &str,
        by: &str,
        reason: Option<&str>,
    ) -> Result<BackgroundJobAuthorizationView, KernelError> {
        self.require_full_control()?;
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let by = action::clean_text(by, "by", 64)?;
        let reason = match reason {
            Some(raw) if !raw.trim().is_empty() => Some(action::clean_text(raw, "reason", 200)?),
            _ => None,
        };
        let projected = self.project()?;
        let Some(auth) = projected
            .job_authorizations
            .get(&(plugin_id.clone(), job_id.clone()))
        else {
            return Err(KernelError::coded(
                "job.authorization-required",
                format!("后台任务尚未获得授权：{plugin_id}/{job_id}"),
            ));
        };
        if auth.revoked_at_ms.is_none() {
            self.log.append(
                "job.authorization.revoked",
                &by,
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "by": by,
                    "reason": reason,
                }),
            )?;
            self.fail_active_job_runs_for_job(&plugin_id, &job_id, "authorization-revoked")?;
        }
        self.background_job_authorization_view(&plugin_id, &job_id)
    }

    /// 用户暂停后台任务：写 `job.paused`，拒绝后续启动，并将进行中的运行记为
    /// `job.run.failed(error=job.paused)`。内核不杀宿主进程，宿主须按状态停止执行。
    pub fn pause_background_job(
        &mut self,
        plugin_id: &str,
        job_id: &str,
        by: &str,
        reason: Option<&str>,
    ) -> Result<BackgroundJobView, KernelError> {
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let by = action::clean_text(by, "by", 64)?;
        let reason = match reason {
            Some(raw) if !raw.trim().is_empty() => Some(action::clean_text(raw, "reason", 200)?),
            _ => None,
        };
        let projected = self.project()?;
        let plugin = projected.plugins.get(&plugin_id).ok_or_else(|| {
            KernelError::coded("job.not-found", format!("插件未安装：{plugin_id}"))
        })?;
        let _spec = find_job_spec(plugin, &job_id)?;
        let key = (plugin_id.clone(), job_id.clone());
        if !projected.job_pauses.contains(&key) {
            self.log.append(
                "job.paused",
                &by,
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "by": by,
                    "reason": reason,
                }),
            )?;
            let active: Vec<String> = projected
                .job_runs
                .values()
                .filter(|run| {
                    run.plugin_id == plugin_id
                        && run.job_id == job_id
                        && run.status == BackgroundRunStatus::Running
                })
                .map(|run| run.run_id.clone())
                .collect();
            for run_id in active {
                self.log.append(
                    "job.run.failed",
                    &by,
                    json!({
                        "pluginId": plugin_id,
                        "jobId": job_id,
                        "runId": run_id,
                        "error": "job.paused",
                    }),
                )?;
            }
        }
        self.background_job_view(&plugin_id, &job_id)
    }

    pub fn resume_background_job(
        &mut self,
        plugin_id: &str,
        job_id: &str,
        by: &str,
    ) -> Result<BackgroundJobView, KernelError> {
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let by = action::clean_text(by, "by", 64)?;
        let projected = self.project()?;
        let plugin = projected.plugins.get(&plugin_id).ok_or_else(|| {
            KernelError::coded("job.not-found", format!("插件未安装：{plugin_id}"))
        })?;
        let _spec = find_job_spec(plugin, &job_id)?;
        let key = (plugin_id.clone(), job_id.clone());
        if projected.job_pauses.contains(&key) {
            self.log.append(
                "job.resumed",
                &by,
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "by": by,
                }),
            )?;
        }
        self.background_job_view(&plugin_id, &job_id)
    }

    /// 宿主调度器触发一次运行登记：前置检查宿主能力、插件、暂停、并发、永久档权限与限流。
    pub fn start_background_job_run(
        &mut self,
        plugin_id: &str,
        job_id: &str,
    ) -> Result<BackgroundRunView, KernelError> {
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let projected = self.project()?;
        let plugin = projected.plugins.get(&plugin_id).ok_or_else(|| {
            KernelError::coded("job.not-found", format!("插件未安装：{plugin_id}"))
        })?;
        let spec = find_job_spec(plugin, &job_id)?;
        if plugin.manifest.runs != "local" {
            return Err(KernelError::coded(
                "job.not-allowed",
                format!("后台任务只允许本机插件（runs = local）：{plugin_id}"),
            ));
        }
        if !plugin.manifest.needs.contains_key("background-jobs")
            || !self.host.capabilities.contains("background-jobs")
        {
            return Err(KernelError::coded(
                "job.host-unavailable",
                format!(
                    "宿主未提供 background-jobs 能力，插件 {} 无法运行后台任务 {job_id}",
                    plugin_id
                ),
            ));
        }
        if !plugin.enabled {
            return Err(KernelError::coded(
                "job.plugin-disabled",
                format!("插件未启用：{plugin_id}"),
            ));
        }
        if projected
            .job_pauses
            .contains(&(plugin_id.clone(), job_id.clone()))
        {
            return Err(KernelError::coded(
                "job.paused",
                format!("后台任务已被用户暂停：{plugin_id}/{job_id}"),
            ));
        }
        if projected.job_runs.values().any(|run| {
            run.plugin_id == plugin_id
                && run.job_id == job_id
                && run.status == BackgroundRunStatus::Running
        }) {
            return Err(KernelError::coded(
                "job.already-running",
                format!("后台任务已有运行中的 run：{plugin_id}/{job_id}"),
            ));
        }
        let now = now_ms();
        if !plugin.manifest.declares_permission(&spec.permission) {
            return Err(KernelError::coded(
                "job.permission",
                format!(
                    "后台任务 {} 的权限 {} 未在清单 permissions 中声明",
                    spec.id, spec.permission
                ),
            ));
        }
        let Some(auth) = projected
            .job_authorizations
            .get(&(plugin_id.clone(), job_id.clone()))
        else {
            return Err(KernelError::coded(
                "job.authorization-required",
                format!("后台任务尚未获得授权：{plugin_id}/{job_id}"),
            ));
        };
        if auth.revoked_at_ms.is_some() || auth.permission != spec.permission {
            return Err(KernelError::coded(
                "job.authorization-required",
                format!("后台任务授权已撤销或与任务权限不符：{plugin_id}/{job_id}"),
            ));
        }
        if now > auth.expires_at_ms {
            return Err(KernelError::coded(
                "job.authorization-expired",
                format!(
                    "后台任务授权已过期（到期时间 {}）：{plugin_id}/{job_id}",
                    auth.expires_at_ms
                ),
            ));
        }
        if auth.runs_used >= auth.max_runs {
            return Err(KernelError::coded(
                "job.authorization-exhausted",
                format!(
                    "后台任务授权运行次数已用完（{} 次）：{plugin_id}/{job_id}",
                    auth.max_runs
                ),
            ));
        }
        let window = jobs::BACKGROUND_JOB_RATE_WINDOW_MS;
        let recent = projected
            .job_runs
            .values()
            .filter(|run| {
                run.plugin_id == plugin_id
                    && run.job_id == job_id
                    && now.saturating_sub(run.started_at_ms) < window
            })
            .count();
        if recent >= spec.max_runs_per_hour as usize {
            return Err(KernelError::coded(
                "job.rate-limited",
                format!(
                    "后台任务 {} 近 1 小时启动次数已达上限 {}",
                    spec.id, spec.max_runs_per_hour
                ),
            ));
        }
        let run_id = jobs::run_id_for_seq(self.log.facts().len() as u64 + 1);
        let granted_by = auth.granted_by.clone();
        let auth_expires_at_ms = auth.expires_at_ms;
        self.log.append(
            "job.run.started",
            "host",
            json!({
                "pluginId": plugin_id,
                "jobId": job_id,
                "runId": run_id,
                "permission": spec.permission,
                "grantedBy": granted_by,
                "authorizationExpiresAtMs": auth_expires_at_ms,
            }),
        )?;
        self.run_view(&run_id)
    }

    /// 宿主完成一次运行并登记结果：核对时间/输出上限与插件/权限仍有效；
    /// 超限会写 `job.run.failed` 并返回对应稳定错误码。
    pub fn finish_background_job_run(
        &mut self,
        plugin_id: &str,
        job_id: &str,
        run_id: &str,
        output_bytes: u64,
    ) -> Result<BackgroundRunView, KernelError> {
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let run_id = action::clean_text(run_id, "runId", 64)?;
        let projected = self.project()?;
        let run = projected.job_runs.get(&run_id).cloned().ok_or_else(|| {
            KernelError::coded("job.run-state", format!("后台任务运行不存在：{run_id}"))
        })?;
        if run.plugin_id != plugin_id
            || run.job_id != job_id
            || run.status != BackgroundRunStatus::Running
        {
            return Err(KernelError::coded(
                "job.run-state",
                format!("后台任务运行不可结束（id 不匹配或已结束）：{run_id}"),
            ));
        }
        let Some(plugin) = projected.plugins.get(&plugin_id) else {
            self.log.append(
                "job.run.failed",
                "host",
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "runId": run_id,
                    "error": "plugin-removed",
                }),
            )?;
            return self.run_view(&run_id);
        };
        let Some(spec) = plugin
            .manifest
            .background_jobs
            .iter()
            .find(|job| job.id == job_id)
        else {
            self.log.append(
                "job.run.failed",
                "host",
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "runId": run_id,
                    "error": "plugin-removed",
                }),
            )?;
            return self.run_view(&run_id);
        };
        let now = now_ms();
        let elapsed = now.saturating_sub(run.started_at_ms);
        if elapsed > spec.max_runtime_ms {
            self.log.append(
                "job.run.failed",
                "host",
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "runId": run_id,
                    "error": "job.runtime-exceeded",
                }),
            )?;
            return Err(KernelError::coded(
                "job.runtime-exceeded",
                format!(
                    "后台任务 {} 运行耗时 {elapsed} ms 超过上限 {} ms",
                    spec.id, spec.max_runtime_ms
                ),
            ));
        }
        if output_bytes > spec.max_output_bytes {
            self.log.append(
                "job.run.failed",
                "host",
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "runId": run_id,
                    "error": "job.output-limit",
                }),
            )?;
            return Err(KernelError::coded(
                "job.output-limit",
                format!(
                    "后台任务 {} 输出 {output_bytes} 字节超过上限 {} 字节",
                    spec.id, spec.max_output_bytes
                ),
            ));
        }
        if !plugin.enabled {
            self.log.append(
                "job.run.failed",
                "host",
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "runId": run_id,
                    "error": "plugin-disabled",
                }),
            )?;
            return self.run_view(&run_id);
        }
        self.log.append(
            "job.run.finished",
            "host",
            json!({
                "pluginId": plugin_id,
                "jobId": job_id,
                "runId": run_id,
                "durationMs": elapsed,
                "outputBytes": output_bytes,
            }),
        )?;
        self.run_view(&run_id)
    }

    /// 宿主上报任务失败（error 为 1–200 字符纯文本错误码/说明，不记载荷正文）。
    pub fn fail_background_job_run(
        &mut self,
        plugin_id: &str,
        job_id: &str,
        run_id: &str,
        error: &str,
    ) -> Result<BackgroundRunView, KernelError> {
        let plugin_id = action::clean_text(plugin_id, "pluginId", 64)?;
        let job_id = action::clean_text(job_id, "jobId", 48)?;
        let run_id = action::clean_text(run_id, "runId", 64)?;
        let error = action::clean_text(error, "error", 200)?;
        let projected = self.project()?;
        let run = projected.job_runs.get(&run_id).ok_or_else(|| {
            KernelError::coded("job.run-state", format!("后台任务运行不存在：{run_id}"))
        })?;
        if run.plugin_id != plugin_id
            || run.job_id != job_id
            || run.status != BackgroundRunStatus::Running
        {
            return Err(KernelError::coded(
                "job.run-state",
                format!("后台任务运行不可结束（id 不匹配或已结束）：{run_id}"),
            ));
        }
        self.log.append(
            "job.run.failed",
            "host",
            json!({
                "pluginId": plugin_id,
                "jobId": job_id,
                "runId": run_id,
                "error": error,
            }),
        )?;
        self.run_view(&run_id)
    }

    fn run_view(&self, run_id: &str) -> Result<BackgroundRunView, KernelError> {
        let projected = self.project()?;
        projected.job_runs.get(run_id).cloned().ok_or_else(|| {
            KernelError::coded("job.run-state", format!("后台任务运行不存在：{run_id}"))
        })
    }

    /// 停用/撤销权限/卸载插件时，把该插件进行中的后台任务 run 逐条记为失败，
    /// 避免状态悬空并在重装/重新启用后阻塞新运行。
    fn fail_active_job_runs_for_plugin(
        &mut self,
        plugin_id: &str,
        error: &str,
    ) -> Result<(), KernelError> {
        let projected = self.project()?;
        let active: Vec<(String, String)> = projected
            .job_runs
            .values()
            .filter(|run| run.plugin_id == plugin_id && run.status == BackgroundRunStatus::Running)
            .map(|run| (run.job_id.clone(), run.run_id.clone()))
            .collect();
        for (job_id, run_id) in active {
            self.log.append(
                "job.run.failed",
                "host",
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "runId": run_id,
                    "error": error,
                }),
            )?;
        }
        Ok(())
    }

    fn fail_active_job_runs_for_job(
        &mut self,
        plugin_id: &str,
        job_id: &str,
        error: &str,
    ) -> Result<(), KernelError> {
        let projected = self.project()?;
        let active: Vec<String> = projected
            .job_runs
            .values()
            .filter(|run| {
                run.plugin_id == plugin_id
                    && run.job_id == job_id
                    && run.status == BackgroundRunStatus::Running
            })
            .map(|run| run.run_id.clone())
            .collect();
        for run_id in active {
            self.log.append(
                "job.run.failed",
                "host",
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "runId": run_id,
                    "error": error,
                }),
            )?;
        }
        Ok(())
    }

    fn revoke_job_authorizations_for_plugin(
        &mut self,
        plugin_id: &str,
        by: &str,
        reason: Option<&str>,
    ) -> Result<(), KernelError> {
        let projected = self.project()?;
        let jobs: Vec<String> = projected
            .job_authorizations
            .iter()
            .filter(|((pid, _), auth)| pid == plugin_id && auth.revoked_at_ms.is_none())
            .map(|((_, job_id), _)| job_id.clone())
            .collect();
        for job_id in jobs {
            self.log.append(
                "job.authorization.revoked",
                by,
                json!({
                    "pluginId": plugin_id,
                    "jobId": job_id,
                    "by": by,
                    "reason": reason,
                }),
            )?;
        }
        Ok(())
    }

    fn vault_path(&self) -> PathBuf {
        self.data_dir.join("vault.json")
    }

    fn escrow_path(&self) -> PathBuf {
        self.data_dir.join("escrow.json")
    }

    fn read_optional_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &Path,
    ) -> Result<Option<T>, KernelError> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)?;
        let value = serde_json::from_str(&raw).map_err(|e| {
            KernelError::Validation(format!("{} 不是合法 JSON：{e}", path.display()))
        })?;
        Ok(Some(value))
    }

    fn read_vault(&self) -> Result<Option<VaultFile>, KernelError> {
        self.read_optional_json(&self.vault_path())
    }

    fn read_escrow(&self) -> Result<Option<CloudEscrowBundle>, KernelError> {
        self.read_optional_json(&self.escrow_path())
    }

    /// 恢复健康度：由内核按宿主能力、托管份额与保管人确认时间计算，宿主只负责呈现。
    pub fn recovery_health(&self) -> Result<RecoveryHealth, KernelError> {
        let vault = self.read_vault()?;
        let escrow = self.read_escrow()?;
        let cloud = self.host.platform_hsm_key().is_some();
        Ok(vault::compute_recovery_health(
            vault.as_ref(),
            escrow.as_ref(),
            cloud,
            now_ms(),
        ))
    }

    pub fn vault_initialize(&mut self, password: &str) -> Result<VaultInitResult, KernelError> {
        if self.vault_path().exists() || self.escrow_path().exists() {
            return Err(KernelError::Conflict("保险柜已初始化".into()));
        }
        let host_key = self.host.platform_hsm_key();
        let creation = vault::create_vault(
            password,
            vault::Argon2idParams::default(),
            host_key.as_ref(),
        )?;
        vault::write_json_atomic(&self.vault_path(), &creation.vault)?;
        if let Err(e) = vault::write_json_atomic(&self.escrow_path(), &creation.escrow) {
            let _ = fs::remove_file(self.vault_path());
            return Err(e);
        }
        let shares: Vec<String> = creation
            .escrow
            .policy
            .shares
            .iter()
            .map(|s| s.factor.clone())
            .collect();
        let fact = self.log.append(
            "vault.initialized",
            "user",
            json!({
                "escrowVersion": creation.escrow.version,
                "threshold": creation.escrow.policy.threshold,
                "shares": shares,
                "cloudRecovery": host_key.is_some(),
            }),
        );
        if let Err(e) = fact {
            let _ = fs::remove_file(self.vault_path());
            let _ = fs::remove_file(self.escrow_path());
            return Err(e);
        }
        self.unlocked_vmk = Some(creation.vmk);
        self.data_only_recovered = false;
        self.restored_sync_guard = false;
        let health = self.recovery_health()?;
        Ok(VaultInitResult {
            recovery_code: creation.recovery_code,
            escrow_version: creation.escrow.version,
            threshold: creation.escrow.policy.threshold,
            shares,
            cloud_recovery: host_key.is_some(),
            health,
        })
    }

    pub fn vault_unlock(&mut self, password: &str) -> Result<UnlockedVault, KernelError> {
        let vault = self
            .read_vault()?
            .ok_or_else(|| KernelError::coded("escrow.not-found", "保险柜尚未初始化"))?;
        let vmk = vault::unlock_by_password(&vault, password)?;
        self.unlocked_vmk = Some(vmk);
        let guard = restore_sync_guard_from_facts(self.log.facts());
        self.restored_sync_guard = guard;
        self.data_only_recovered = guard;
        Ok(UnlockedVault {
            vmk,
            via: vec![vault::FACTOR_PASSWORD.to_string()],
        })
    }

    /// 锁定保险柜：清除进程内存中的 VMK；不删除已落事实与密文 blob。
    pub fn vault_lock(&mut self) -> VaultLockStatus {
        self.unlocked_vmk = None;
        self.data_only_recovered = false;
        self.restored_sync_guard = false;
        let initialized = self.read_vault().ok().flatten().is_some();
        VaultLockStatus {
            initialized,
            unlocked: false,
        }
    }

    pub fn vault_set_keeper(
        &mut self,
        password: &str,
        keeper_name: &str,
    ) -> Result<KeeperResult, KernelError> {
        self.require_full_control()?;
        let vault = self
            .read_vault()?
            .ok_or_else(|| KernelError::coded("escrow.not-found", "保险柜尚未初始化"))?;
        let escrow = self
            .read_escrow()?
            .ok_or_else(|| KernelError::coded("escrow.not-found", "没有云托管恢复包"))?;
        let current_version = escrow.version;
        let name = keeper_name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            let _ = self.log.append(
                "escrow.keeper-set",
                "user",
                json!({
                    "version": current_version,
                    "result": "failed",
                    "errorCode": "escrow.shape",
                }),
            );
            return Err(KernelError::coded(
                "escrow.shape",
                "保管人称呼不能为空（最多 80 字符）",
            ));
        }
        let setup = match vault::add_keeper(&vault, &escrow, password) {
            Ok(setup) => setup,
            Err(e) => {
                let _ = self.log.append(
                    "escrow.keeper-set",
                    "user",
                    json!({
                        "version": current_version,
                        "result": "failed",
                        "errorCode": e.code().unwrap_or("escrow.unseal"),
                    }),
                );
                return Err(e);
            }
        };
        let new_version = setup.escrow.version;
        let mut next_vault = vault;
        next_vault.keeper = Some(KeeperMeta {
            name: name.to_string(),
            set_at_ms: now_ms(),
            confirmed_at_ms: None,
            confirmations: 0,
        });
        vault::write_json_atomic(&self.escrow_path(), &setup.escrow)?;
        vault::write_json_atomic(&self.vault_path(), &next_vault)?;
        self.log.append(
            "escrow.keeper-set",
            "user",
            json!({ "version": new_version, "result": "ok" }),
        )?;
        Ok(KeeperResult {
            keeper_code: setup.keeper_code,
            escrow_version: new_version,
            health: self.recovery_health()?,
        })
    }

    pub fn vault_confirm_keeper(&mut self) -> Result<KeeperConfirmResult, KernelError> {
        self.require_full_control()?;
        let mut vault = self
            .read_vault()?
            .ok_or_else(|| KernelError::coded("escrow.not-found", "保险柜尚未初始化"))?;
        let Some(meta) = vault.keeper.as_mut() else {
            return Err(KernelError::Validation("还没有设置保管人".into()));
        };
        let now = now_ms();
        let previous = meta.confirmed_at_ms.unwrap_or(meta.set_at_ms);
        let months = vault::months_since(previous, now);
        meta.confirmed_at_ms = Some(now);
        meta.confirmations += 1;
        vault::write_json_atomic(&self.vault_path(), &vault)?;
        self.log.append(
            "escrow.keeper-confirmed",
            "user",
            json!({ "monthsSincePrevious": months }),
        )?;
        Ok(KeeperConfirmResult {
            months_since_previous: months,
            health: self.recovery_health()?,
        })
    }

    /// L1 口令重包裹（ADR 0096）：已解锁会话（持有 VMK）即可调用，不要求完整控制、不改变保护态；
    /// 只替换 `vault.json.password`（新盐 + 默认 Argon2id + 同 VMK 新包裹），`escrow.json`/
    /// `escrow_secret`/`keeper` meta/密文/同步状态均不变。`vault.json` 原子替换为提交点，其后事实
    /// `vault.password.rewrapped` 追加失败直接返回错误且不回滚口令。
    pub fn vault_rewrap_password(
        &mut self,
        new_password: &str,
    ) -> Result<VaultRewrapResult, KernelError> {
        let vmk = self.require_unlocked_vmk()?;
        if new_password.is_empty() {
            return Err(KernelError::coded("vault.rewrap", "新口令不能为空"));
        }
        let current = self
            .read_vault()
            .map_err(|e| KernelError::coded("vault.rewrap", format!("读取保险柜失败：{e}")))?
            .ok_or_else(|| KernelError::coded("vault.rewrap", "保险柜尚未初始化，无法重设口令"))?;
        let params = vault::Argon2idParams::default();
        let next = vault::rewrap_password(&current, &vmk, new_password, params)?;
        vault::write_json_atomic(&self.vault_path(), &next)
            .map_err(|e| KernelError::coded("vault.rewrap", format!("写入保险柜失败：{e}")))?;
        let protected_session = self.data_only_recovered || self.restored_sync_guard;
        self.log.append(
            "vault.password.rewrapped",
            "user",
            json!({
                "kdf": "argon2id",
                "m": params.m,
                "t": params.t,
                "p": params.p,
                "protectedSession": protected_session,
            }),
        )?;
        Ok(VaultRewrapResult {
            rewrapped: true,
            protected_session,
        })
    }

    pub fn vault_recover(&mut self, inputs: &RecoveryInputs) -> Result<UnlockedVault, KernelError> {
        let escrow = self
            .read_escrow()?
            .ok_or_else(|| KernelError::coded("escrow.not-found", "没有云托管恢复包"))?;
        let host_key = self.host.platform_hsm_key();
        let unlocked = vault::recover_vault(&escrow, host_key.as_ref(), inputs)?;
        self.unlocked_vmk = Some(unlocked.vmk);
        let guard = restore_sync_guard_from_facts(self.log.facts());
        self.restored_sync_guard = guard;
        self.data_only_recovered = guard;
        Ok(unlocked)
    }

    pub fn require_full_control(&self) -> Result<(), KernelError> {
        if self.data_only_recovered || self.restored_sync_guard {
            return Err(KernelError::coded(
                "recovery.data-only",
                "当前处于仅恢复数据（dataOnly）模式：只可读取、备份与导出；请先显式确认提升为主设备/完整控制",
            ));
        }
        Ok(())
    }

    /// 恢复面板状态（ADR 0092）：只返回阈值/份额因子与只读同步摘要，不含任何密钥、份额密文或口令。
    pub fn recovery_status(&self) -> Result<RecoveryStatusView, KernelError> {
        let vault = self.read_vault()?;
        let escrow = self.read_escrow()?;
        let host_cloud = self.host.platform_hsm_key().is_some();
        let health =
            vault::compute_recovery_health(vault.as_ref(), escrow.as_ref(), host_cloud, now_ms());
        let (escrow_present, escrow_version, threshold, shares) = match &escrow {
            Some(item) => (
                true,
                Some(item.version),
                Some(item.policy.threshold),
                item.policy
                    .shares
                    .iter()
                    .map(|s| s.factor.clone())
                    .collect::<Vec<_>>(),
            ),
            None => (false, None, None, Vec::new()),
        };
        let cloud_share_present = shares.iter().any(|factor| factor == vault::FACTOR_HSM);
        let cloud_share_available = host_cloud && cloud_share_present;
        let keeper_set = health.keeper_set;
        let keeper_confirmed = health.keeper_set && health.keeper_confirmed_at_ms.is_some();
        let keeper_stale = health.keeper_stale;
        let vault_present = vault.is_some();
        let unlocked = self.unlocked_vmk.is_some();
        let data_recovered = self.data_only_recovered;
        let mut sync_initialized = false;
        let mut sync_role = None;
        let mut sync_epoch = None;
        let mut sync_primary_device_id = None;
        let mut sync_device_id = None;
        let mut promotion = None;
        let mut root_available = false;
        if let Some(vmk) = self.unlocked_vmk {
            if let Some(state) = crate::sync::load_state(&self.data_dir, &vmk)? {
                let view = crate::sync::state_view(&state);
                sync_initialized = true;
                sync_role = Some(view.role);
                sync_epoch = Some(view.epoch);
                sync_primary_device_id = view.primary_device_id.clone();
                sync_device_id = Some(view.device_id.clone());
                promotion = view.promotion.clone();
            }
            if let Some(signer) = &self.identity_signer {
                root_available = signer.identity(&self.data_dir, &vmk)?.is_some();
            }
        }
        let can_promote = data_recovered && root_available;
        Ok(RecoveryStatusView {
            escrow_present,
            escrow_version,
            threshold,
            shares,
            cloud_share_present,
            cloud_share_available,
            keeper_set,
            keeper_confirmed,
            keeper_stale,
            vault_present,
            unlocked,
            data_recovered,
            sync_initialized,
            sync_role,
            sync_epoch,
            sync_primary_device_id,
            sync_device_id,
            promotion,
            root_available,
            can_promote,
        })
    }

    /// 默认云恢复：按 escrow.policy 阈值取回 VMK，仅进入 dataOnly 内存会话（不落盘明文密钥/口令，不写 vault/escrow）。
    pub fn recovery_data_only(
        &mut self,
        inputs: &RecoveryInputs,
    ) -> Result<RecoveryDataResult, KernelError> {
        let escrow = self
            .read_escrow()?
            .ok_or_else(|| KernelError::coded("escrow.not-found", "没有云托管恢复包"))?;
        let host_key = self.host.platform_hsm_key();
        let unlocked = vault::recover_vault(&escrow, host_key.as_ref(), inputs)?;
        self.unlocked_vmk = Some(unlocked.vmk);
        self.data_only_recovered = true;
        self.restored_sync_guard = restore_sync_guard_from_facts(self.log.facts());
        let cloud_share = host_key.is_some()
            && escrow
                .policy
                .shares
                .iter()
                .any(|share| share.factor == vault::FACTOR_HSM);
        self.log.append(
            "recovery.recovered",
            "user",
            json!({
                "mode": "dataOnly",
                "via": unlocked.via,
                "escrowVersion": escrow.version,
                "threshold": escrow.policy.threshold,
                "cloudShare": cloud_share,
            }),
        )?;
        Ok(RecoveryDataResult {
            unlocked: true,
            mode: "dataOnly".to_string(),
            via: unlocked.via,
            escrow_version: escrow.version,
            threshold: escrow.policy.threshold,
            data_recovered: true,
            sync_eligible: false,
        })
    }

    /// 已解锁会话下的只读备份导出（ADR 0092）：dataOnly 恢复会话也可用。
    pub fn export_backup_unlocked(&self) -> Result<BackupExport, KernelError> {
        let vmk = self.require_unlocked_vmk()?;
        crate::backup::export_backup_with_domains(
            &self.data_dir,
            self.log.facts(),
            &vmk,
            now_ms(),
            &self.backup_domains,
        )
    }

    // ───────────── 产品壳整柜备份导出与新机恢复（ADR 0095）─────────────

    /// 无 VMK 结构预检（不验 MAC、不解密、不泄露路径/明文）。
    pub fn backup_inspect_file(path: &Path) -> Result<BackupFileSummary, KernelError> {
        crate::backup::inspect_backup_file(path)
    }

    /// 导出整柜备份到指定路径：每次重新校验口令（不改当前会话）、只读无副作用、
    /// 原子写盘（Unix 0600），返回不含秘密的摘要；备份字节不经过调用方内存。
    pub fn backup_export_to_file(
        &self,
        password: &str,
        dest: &Path,
    ) -> Result<BackupFileExport, KernelError> {
        let vault = self
            .read_vault()?
            .ok_or_else(|| KernelError::NotAllowed("先初始化保险柜，再导出备份".into()))?;
        let vmk = vault::unlock_by_password(&vault, password)?;
        let export = crate::backup::export_backup_with_domains(
            &self.data_dir,
            self.log.facts(),
            &vmk,
            now_ms(),
            &self.backup_domains,
        )?;
        let sha256 = crate::backup::sha256_hex_bytes(&export.bytes);
        crate::backup::write_backup_file_atomic(dest, &export.bytes)?;
        Ok(BackupFileExport {
            format: export.format,
            format_version: export.format_version,
            closure: crate::backup::closure_id_for(&self.backup_domains),
            created_at_ms: export.created_at_ms,
            vault_seq: export.vault_seq,
            fact_count: self.log.facts().len(),
            entry_count: export.entries.len(),
            bytes: export.bytes.len(),
            sha256,
        })
    }

    fn backup_restore_target_has_user_data(&self) -> bool {
        if self.data_dir.join("vault.json").exists() || self.unlocked_vmk.is_some() {
            return true;
        }
        ["sync", "vault"]
            .iter()
            .any(|sub| dir_has_entries(&self.data_dir.join(sub)))
            || self
                .backup_domains
                .iter()
                .any(|domain| domain.has_data_dir(&self.data_dir))
    }

    /// 把整柜备份恢复到当前未初始化数据目录：staging 全量校验 → 原子切换 → 重开日志 →
    /// 置备插件 → 宿主声明/align/bootstrap → 写 `backup.restored` → 内存解锁（ADR 0095）。
    /// 失败回滚，不产生半截文件；含旧同步身份时进入只读保护态（ADR 0092 提升/显式放弃后解除）。
    pub fn backup_restore_from_file(
        &mut self,
        package_path: &Path,
        inputs: &BackupUnlockInputs<'_>,
    ) -> Result<BackupRestoreOutcome, KernelError> {
        if self.backup_restore_target_has_user_data() {
            return Err(KernelError::coded(
                "backup.target-not-empty",
                "恢复目标不是未初始化的空环境：本机已有保险柜或柜内数据；请先导出备份，并在全新或已清空的数据目录中恢复",
            ));
        }
        let package = crate::backup::read_backup_file_checked(package_path)?;
        let parent = self
            .data_dir
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let name = self
            .data_dir
            .file_name()
            .and_then(|value| value.to_str())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| KernelError::coded("backup.io", "恢复目标目录名非法"))?
            .to_string();
        let token = crate::backup::random_token();
        let staging = parent.join(format!(".{name}.restore-stage-{token}"));
        let backup_dir = parent.join(format!(".{name}.pre-restore-{token}"));
        if staging.exists() || backup_dir.exists() {
            return Err(KernelError::coded("backup.io", "恢复暂存路径冲突，请重试"));
        }
        let (restore, vmk, closure, entry_count, unlock_method) =
            match crate::backup::restore_backup_with_vmk(
                &package,
                &staging,
                inputs,
                &self.backup_domains,
            ) {
                Ok(value) => value,
                Err(err) => {
                    let _ = fs::remove_dir_all(&staging);
                    return Err(map_backup_io_error(err));
                }
            };
        let sync_state = match crate::sync::load_state(&staging, &vmk) {
            Ok(state) => state,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                return Err(map_backup_io_error(err));
            }
        };
        let root_available = match &self.identity_signer {
            Some(signer) => match signer.identity(&staging, &vmk) {
                Ok(identity) => identity.is_some(),
                Err(err) => {
                    let _ = fs::remove_dir_all(&staging);
                    return Err(map_backup_io_error(err));
                }
            },
            None => false,
        };
        let sync_guard = sync_state.is_some();
        let sync_view = sync_state.as_ref().map(|state| {
            let view = crate::sync::state_view(state);
            BackupRestoredSyncView {
                role: view.role,
                device_id: view.device_id.clone(),
                epoch: view.epoch,
                primary_device_id: view.primary_device_id.clone(),
                fingerprint: view.fingerprint.clone(),
                guard: true,
                can_promote: view.role == crate::sync::SyncRole::Primary && root_available,
            }
        });
        let old_unlocked = self.unlocked_vmk;
        let old_data_only = self.data_only_recovered;
        let old_guard = self.restored_sync_guard;
        let had_data_dir = self.data_dir.exists();
        if had_data_dir {
            if let Err(e) = fs::rename(&self.data_dir, &backup_dir) {
                let _ = fs::remove_dir_all(&staging);
                return Err(KernelError::coded(
                    "backup.io",
                    format!("切换恢复目录失败（旧数据目录无法移开）：{e}"),
                ));
            }
        }
        if let Err(e) = fs::rename(&staging, &self.data_dir) {
            let _ = fs::remove_dir_all(&staging);
            if had_data_dir {
                let _ = fs::rename(&backup_dir, &self.data_dir);
            }
            return Err(KernelError::coded(
                "backup.io",
                format!("应用恢复数据失败（无法切换到目标目录）：{e}"),
            ));
        }
        let finish = self.backup_restore_finish(
            &backup_dir,
            had_data_dir,
            &restore,
            closure,
            entry_count,
            vmk,
            sync_guard,
            sync_view,
            unlock_method,
        );
        match finish {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                let _ = fs::remove_dir_all(&self.data_dir);
                if had_data_dir {
                    let _ = fs::rename(&backup_dir, &self.data_dir);
                }
                if let Ok(old_log) = EventLog::open(&self.data_dir) {
                    self.log = old_log;
                }
                self.projection_cache.replace(None);
                self.unlocked_vmk = old_unlocked;
                self.data_only_recovered = old_data_only;
                self.restored_sync_guard = old_guard;
                Err(err)
            }
        }
    }

    fn backup_restore_finish(
        &mut self,
        backup_dir: &Path,
        had_data_dir: bool,
        restore: &crate::backup::BackupRestore,
        closure: Option<String>,
        entry_count: usize,
        vmk: [u8; 32],
        sync_guard: bool,
        sync_view: Option<BackupRestoredSyncView>,
        unlock_method: &'static str,
    ) -> Result<BackupRestoreOutcome, KernelError> {
        let new_log = EventLog::open(&self.data_dir).map_err(map_backup_io_error)?;
        self.log = new_log;
        self.projection_cache.replace(None);
        self.provision_restored_plugins(backup_dir);
        self.ensure_host_advertisement()?;
        self.align_state()?;
        self.bootstrap_default_plugins()?;
        let mut restored_payload = json!({
            "format": crate::backup::BACKUP_FORMAT,
            "formatVersion": crate::backup::BACKUP_FORMAT_VERSION,
            "vaultSeq": restore.vault_seq,
            "factCount": restore.fact_count,
            "bytes": restore.bytes,
            "syncGuard": sync_guard,
        });
        if let Value::Object(map) = &mut restored_payload {
            for domain in &self.backup_domains {
                domain
                    .extend_restore_payload(self.log.facts(), map)
                    .map_err(map_backup_io_error)?;
            }
        }
        let record_count = restored_payload
            .get("recordCount")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let asset_count = restored_payload
            .get("assetCount")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        self.log
            .append("backup.restored", "user", restored_payload)
            .map_err(map_backup_io_error)?;
        self.unlocked_vmk = Some(vmk);
        self.restored_sync_guard = sync_guard;
        self.data_only_recovered = sync_guard;
        self.sync_outbox = crate::sync::LocalOutboxTransport::new();
        if had_data_dir {
            let _ = fs::remove_dir_all(backup_dir);
        }
        Ok(BackupRestoreOutcome {
            format: restore.format.clone(),
            format_version: crate::backup::BACKUP_FORMAT_VERSION,
            closure,
            vault_seq: restore.vault_seq,
            fact_count: restore.fact_count,
            restored_files: restore.restored_files.clone(),
            bytes: restore.bytes,
            entry_count,
            record_count,
            asset_count,
            read_only: sync_guard,
            sync: sync_view,
            unlock_method: unlock_method.to_string(),
        })
    }

    /// 恢复后置备官方插件代码（best-effort）：优先保留旧目录插件副本，否则从发行版 sources_dir
    /// 匹配同 id + 同版本复制；不写安装事实，自定义/不匹配插件留待用户重新安装。
    fn provision_restored_plugins(&mut self, backup_dir: &Path) {
        let Ok(projection) = self.project() else {
            return;
        };
        let targets: Vec<(String, String)> = projection
            .plugins
            .values()
            .map(|plugin| (plugin.manifest.id.clone(), plugin.manifest.version.clone()))
            .collect();
        let dest_root = self.data_dir.join("plugins");
        for (plugin_id, version) in targets {
            let dest = dest_root.join(&plugin_id);
            if dest.exists() {
                continue;
            }
            let old = backup_dir.join("plugins").join(&plugin_id);
            if old.is_dir() && copy_dir_recursive(&old, &dest).is_ok() {
                continue;
            }
            let _ = fs::remove_dir_all(&dest);
            let Ok(entries) = fs::read_dir(&self.sources_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let src = entry.path();
                if !src.is_dir() {
                    continue;
                }
                let Ok(manifest) = Manifest::from_file(&src.join("plugin.json")) else {
                    continue;
                };
                if manifest.id == plugin_id && manifest.version == version {
                    if copy_dir_recursive(&src, &dest).is_ok() {
                        break;
                    }
                    let _ = fs::remove_dir_all(&dest);
                }
            }
        }
    }

    /// 恢复保护态下显式放弃旧同步身份（ADR 0095）：删除旧同步状态、追加 `sync.identity.abandoned`
    /// 事实并清除只读保护态；`confirm` 必须显式为 true。
    pub fn sync_panel_abandon_restored_identity(
        &mut self,
        confirm: bool,
    ) -> Result<AbandonRestoredSyncResult, KernelError> {
        if !self.restored_sync_guard {
            return Err(KernelError::coded(
                "sync.restore-guard",
                "当前不处于恢复后的旧同步身份保护态，无需放弃旧身份",
            ));
        }
        if !confirm {
            return Err(KernelError::coded(
                "recovery.confirm-required",
                "放弃旧同步身份需要显式确认（confirm=true）",
            ));
        }
        let vmk = self.require_unlocked_vmk()?;
        let state = crate::sync::load_state(&self.data_dir, &vmk)?;
        let previous_role = state.as_ref().map(|item| item.role);
        let previous_device_id = state.as_ref().map(|item| item.device_id.clone());
        let previous_epoch = state.as_ref().map(|item| item.epoch);
        let path = self.data_dir.join("sync/state.sealed.json");
        if path.exists() {
            fs::remove_file(&path).map_err(|e| {
                KernelError::coded("sync.state", format!("移除旧同步状态文件失败：{e}"))
            })?;
        }
        self.restored_sync_guard = false;
        self.data_only_recovered = false;
        self.log.append(
            "sync.identity.abandoned",
            "user",
            json!({
                "previousRole": previous_role,
                "previousDeviceId": previous_device_id,
                "previousEpoch": previous_epoch,
                "reason": "restore-guard",
            }),
        )?;
        Ok(AbandonRestoredSyncResult {
            abandoned: true,
            previous_role,
            previous_device_id,
            previous_epoch,
        })
    }

    /// 显式升级为完整控制：将本机提升为新主设备（新设备身份、旧主设备撤销、epoch +1、通知剩余 peer）。
    /// ADR 0097：提升通知先写入持久发件箱再提交状态；中继不可用不使提升失败，提交后 best-effort 立即投递。
    pub fn recovery_promote_primary(
        &mut self,
        confirm: bool,
        reason: Option<&str>,
    ) -> Result<PrimaryPromotionResult, KernelError> {
        if !self.data_only_recovered {
            return Err(KernelError::coded(
                "recovery.not-recovered",
                "请先完成仅恢复数据（dataOnly）步骤，再显式提升为主设备",
            ));
        }
        if !confirm {
            return Err(KernelError::coded(
                "recovery.confirm-required",
                "提升为主设备/完整控制需要显式确认（confirm=true）",
            ));
        }
        let vmk = self.require_unlocked_vmk()?;
        let reason_norm = crate::sync::normalize_promotion_reason(reason)?;
        let data_dir = self.data_dir.clone();
        let now = now_ms();
        let maybe_state = crate::sync::load_state(&data_dir, &vmk)?;
        if let Some(state) = &maybe_state {
            if state.role != crate::sync::SyncRole::Primary {
                return Err(KernelError::coded(
                    "sync.promotion-state",
                    "只有从主设备备份恢复的同步状态可以提升；replica 状态缺少完整 peer 名册",
                ));
            }
        }
        let signer = identity_signer::require_signer(&self.identity_signer)?;
        let identity = signer.identity(&data_dir, &vmk)?.ok_or_else(|| {
            KernelError::coded(
                "sync.promotion-root",
                "缺少柜根身份：需先恢复包含柜根身份状态文件的 HPEXP001 备份",
            )
        })?;

        match maybe_state {
            Some(state) => {
                if state.person_id.as_deref() != Some(identity.person_id.as_str())
                    || state.root_ed25519.as_deref() != Some(identity.person_public_key.as_str())
                {
                    return Err(KernelError::coded(
                        "sync.promotion-root",
                        "柜根身份与同步状态不一致，拒绝提升",
                    ));
                }
                // 恢复保护态（ADR 0095）跳过「已提升幂等短路」：备份若来自已提升的主设备，
                // 也必须轮换出全新设备身份，避免同一 dv_ 被两台机器同时使用。
                if !self.restored_sync_guard {
                    if let Some(record) = state
                        .promotion
                        .as_ref()
                        .filter(|record| record.epoch == state.epoch)
                    {
                        let result = PrimaryPromotionResult {
                            promoted: false,
                            already_promoted: true,
                            previous_primary_device_id: record.previous_primary_device_id.clone(),
                            new_primary_device_id: state.device_id.clone(),
                            new_primary_ed25519: state.device_ed25519.clone(),
                            previous_epoch: record.previous_epoch,
                            epoch: state.epoch,
                            notified_peers: 0,
                            root_signed: record.previous_primary_device_id.is_some(),
                            reason: record.reason.clone(),
                            queued_notifications: 0,
                            delivered_notifications: 0,
                        };
                        self.data_only_recovered = false;
                        self.restored_sync_guard = false;
                        return Ok(result);
                    }
                }
                let (next_state, outcome) = crate::sync::build_primary_promotion_candidate(
                    &state,
                    now,
                    reason_norm,
                    |message| {
                        let signed = signer.sign(&data_dir, &vmk, message.as_bytes())?;
                        Ok((signed.person_id, signed.person_public_key, signed.signature))
                    },
                )?;
                // 1) 先原子落盘发件箱（有新通知信封时）；失败则状态不变。
                let outbox_before_after = if outcome.envelopes.is_empty() {
                    None
                } else {
                    let previous = crate::sync_outbox::load_outbox(&data_dir, &vmk)?;
                    let mut entries = previous.clone();
                    for (peer_id, envelope, bytes) in &outcome.envelopes {
                        entries.push(crate::sync_outbox::make_entry(
                            crate::sync_outbox::OUTBOX_KIND_PROMOTION,
                            peer_id,
                            envelope,
                            bytes,
                            outcome.epoch,
                            now,
                        )?);
                    }
                    crate::sync_outbox::save_outbox(&data_dir, &vmk, &entries)?;
                    Some((previous, entries))
                };
                let queued_notifications = outcome.envelopes.len();
                // 2) 再原子落盘状态（提交点）；失败尽力回滚发件箱并返回原错误。
                if let Err(err) = crate::sync::save_state(&data_dir, &vmk, &next_state) {
                    if let Some((previous, _)) = &outbox_before_after {
                        let _ = crate::sync_outbox::save_outbox(&data_dir, &vmk, previous);
                    }
                    return Err(err);
                }
                // 3) 提交后 best-effort 立即投递（中继不可用不影响提升结果）。
                let delivered_notifications = match outbox_before_after {
                    Some((_, entries)) => {
                        self.deliver_outbox_immediately_best_effort(&vmk, &next_state, entries)
                    }
                    None => 0,
                };
                self.log.attach_sync(&next_state.device_id);
                self.log.append(
                    "sync.primary.promoted",
                    "user",
                    json!({
                        "personId": next_state.person_id,
                        "previousPrimaryDeviceId": outcome.previous_primary_device_id,
                        "newPrimaryDeviceId": outcome.new_primary_device_id,
                        "previousEpoch": outcome.previous_epoch,
                        "epoch": outcome.epoch,
                        "notifiedPeers": outcome.notified_peers,
                        "reason": outcome.reason,
                    }),
                )?;
                self.data_only_recovered = false;
                self.restored_sync_guard = false;
                Ok(PrimaryPromotionResult {
                    promoted: true,
                    already_promoted: false,
                    previous_primary_device_id: outcome.previous_primary_device_id,
                    new_primary_device_id: outcome.new_primary_device_id,
                    new_primary_ed25519: outcome.new_primary_ed25519,
                    previous_epoch: outcome.previous_epoch,
                    epoch: outcome.epoch,
                    notified_peers: outcome.notified_peers,
                    root_signed: true,
                    reason: outcome.reason,
                    queued_notifications,
                    delivered_notifications,
                })
            }
            None => {
                let outcome = crate::sync::promote_fresh_primary(
                    &data_dir,
                    &vmk,
                    &identity,
                    now,
                    reason_norm,
                )?;
                self.log.attach_sync(&outcome.new_primary_device_id);
                self.log.append(
                    "sync.primary.promoted",
                    "user",
                    json!({
                        "personId": identity.person_id,
                        "previousPrimaryDeviceId": serde_json::Value::Null,
                        "newPrimaryDeviceId": outcome.new_primary_device_id,
                        "previousEpoch": outcome.previous_epoch,
                        "epoch": outcome.epoch,
                        "notifiedPeers": outcome.notified_peers,
                        "reason": outcome.reason,
                    }),
                )?;
                self.data_only_recovered = false;
                self.restored_sync_guard = false;
                Ok(PrimaryPromotionResult {
                    promoted: true,
                    already_promoted: false,
                    previous_primary_device_id: None,
                    new_primary_device_id: outcome.new_primary_device_id,
                    new_primary_ed25519: outcome.new_primary_ed25519,
                    previous_epoch: outcome.previous_epoch,
                    epoch: outcome.epoch,
                    notified_peers: outcome.notified_peers,
                    root_signed: false,
                    reason: outcome.reason,
                    queued_notifications: 0,
                    delivered_notifications: 0,
                })
            }
        }
    }

    pub fn recovery_promote_primary_with_transport(
        &mut self,
        transport: &mut dyn crate::sync::SyncTransport,
        confirm: bool,
        reason: Option<&str>,
    ) -> Result<PrimaryPromotionResult, KernelError> {
        if !self.data_only_recovered {
            return Err(KernelError::coded(
                "recovery.not-recovered",
                "请先完成仅恢复数据（dataOnly）步骤，再显式提升为主设备",
            ));
        }
        if !confirm {
            return Err(KernelError::coded(
                "recovery.confirm-required",
                "提升为主设备/完整控制需要显式确认（confirm=true）",
            ));
        }
        let vmk = self.require_unlocked_vmk()?;
        let reason_norm = crate::sync::normalize_promotion_reason(reason)?;
        let data_dir = self.data_dir.clone();
        let now = now_ms();
        let maybe_state = crate::sync::load_state(&data_dir, &vmk)?;
        if let Some(state) = &maybe_state {
            if state.role != crate::sync::SyncRole::Primary {
                return Err(KernelError::coded(
                    "sync.promotion-state",
                    "只有从主设备备份恢复的同步状态可以提升；replica 状态缺少完整 peer 名册",
                ));
            }
        }
        let signer = identity_signer::require_signer(&self.identity_signer)?;
        let identity = signer.identity(&data_dir, &vmk)?.ok_or_else(|| {
            KernelError::coded(
                "sync.promotion-root",
                "缺少柜根身份：需先恢复包含柜根身份状态文件的 HPEXP001 备份",
            )
        })?;

        let outcome = match maybe_state {
            Some(mut state) => {
                if state.person_id.as_deref() != Some(identity.person_id.as_str())
                    || state.root_ed25519.as_deref() != Some(identity.person_public_key.as_str())
                {
                    return Err(KernelError::coded(
                        "sync.promotion-root",
                        "柜根身份与同步状态不一致，拒绝提升",
                    ));
                }
                // 恢复保护态（ADR 0095）跳过「已提升幂等短路」：备份若来自已提升的主设备，
                // 也必须轮换出全新设备身份，避免同一 dv_ 被两台机器同时使用。
                if !self.restored_sync_guard {
                    if let Some(record) = state
                        .promotion
                        .as_ref()
                        .filter(|record| record.epoch == state.epoch)
                    {
                        let result = PrimaryPromotionResult {
                            promoted: false,
                            already_promoted: true,
                            previous_primary_device_id: record.previous_primary_device_id.clone(),
                            new_primary_device_id: state.device_id.clone(),
                            new_primary_ed25519: state.device_ed25519.clone(),
                            previous_epoch: record.previous_epoch,
                            epoch: state.epoch,
                            notified_peers: 0,
                            root_signed: record.previous_primary_device_id.is_some(),
                            reason: record.reason.clone(),
                            queued_notifications: 0,
                            delivered_notifications: 0,
                        };
                        self.data_only_recovered = false;
                        self.restored_sync_guard = false;
                        return Ok(result);
                    }
                }
                let outcome = crate::sync::promote_primary_via_signer(
                    &data_dir,
                    &vmk,
                    &mut state,
                    now,
                    reason_norm,
                    |message| {
                        let signed = signer.sign(&data_dir, &vmk, message.as_bytes())?;
                        Ok((signed.person_id, signed.person_public_key, signed.signature))
                    },
                )?;
                for (peer_id, _, bytes) in &outcome.envelopes {
                    transport.put(peer_id, bytes.clone())?;
                }
                self.log.attach_sync(&state.device_id);
                self.log.append(
                    "sync.primary.promoted",
                    "user",
                    json!({
                        "personId": state.person_id,
                        "previousPrimaryDeviceId": outcome.previous_primary_device_id,
                        "newPrimaryDeviceId": outcome.new_primary_device_id,
                        "previousEpoch": outcome.previous_epoch,
                        "epoch": outcome.epoch,
                        "notifiedPeers": outcome.notified_peers,
                        "reason": outcome.reason,
                    }),
                )?;
                outcome
            }
            None => {
                let outcome = crate::sync::promote_fresh_primary(
                    &data_dir,
                    &vmk,
                    &identity,
                    now,
                    reason_norm,
                )?;
                self.log.attach_sync(&outcome.new_primary_device_id);
                self.log.append(
                    "sync.primary.promoted",
                    "user",
                    json!({
                        "personId": identity.person_id,
                        "previousPrimaryDeviceId": serde_json::Value::Null,
                        "newPrimaryDeviceId": outcome.new_primary_device_id,
                        "previousEpoch": outcome.previous_epoch,
                        "epoch": outcome.epoch,
                        "notifiedPeers": outcome.notified_peers,
                        "reason": outcome.reason,
                    }),
                )?;
                outcome
            }
        };
        self.data_only_recovered = false;
        self.restored_sync_guard = false;
        Ok(PrimaryPromotionResult {
            promoted: true,
            already_promoted: false,
            previous_primary_device_id: outcome.previous_primary_device_id.clone(),
            new_primary_device_id: outcome.new_primary_device_id,
            new_primary_ed25519: outcome.new_primary_ed25519,
            previous_epoch: outcome.previous_epoch,
            epoch: outcome.epoch,
            notified_peers: outcome.notified_peers,
            root_signed: outcome.previous_primary_device_id.is_some(),
            reason: outcome.reason,
            queued_notifications: 0,
            delivered_notifications: 0,
        })
    }

    // ───────────── 宿主/产品扩展访问面（ADR 0116/0117）─────────────

    /// 数据目录只读访问（产品扩展 trait 使用）。
    pub fn extension_data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// 保险柜信封只读访问（产品扩展 trait 使用）。
    pub fn extension_read_vault(&self) -> Result<Option<VaultFile>, KernelError> {
        self.read_vault()
    }

    /// 当前已解锁 VMK 只读访问（产品扩展 trait 使用；不返回给未授权方）。
    pub fn extension_unlocked_vmk(&self) -> Option<[u8; 32]> {
        self.unlocked_vmk
    }

    /// 已提交事实只读访问（产品扩展 trait 使用）。
    pub fn extension_facts(&self) -> &[Fact] {
        self.log.facts()
    }

    /// 追加领域事实（产品扩展 trait 使用；与内核事实同一日志/哈希链）。
    pub fn extension_append_fact(
        &mut self,
        kind: &str,
        actor: &str,
        payload: Value,
    ) -> Result<Fact, KernelError> {
        self.log.append(kind, actor, payload)
    }

    /// 扩展访问面：当前已安装且已启用插件的清单快照（用于宿主侧声明式扩展，如插件自定义块）。
    pub fn extension_enabled_plugin_manifests(&self) -> Result<Vec<Manifest>, KernelError> {
        Ok(self
            .project()?
            .plugins
            .values()
            .filter(|plugin| plugin.is_enabled())
            .map(|plugin| plugin.manifest().clone())
            .collect())
    }

    /// 已安装插件的只读快照（产品扩展 trait 使用）；不存在返回 `None`。
    pub fn extension_plugin(
        &self,
        plugin_id: &str,
    ) -> Result<Option<InstalledPlugin>, KernelError> {
        Ok(self.project()?.plugins.get(plugin_id).cloned())
    }

    /// 按 Profile 解析插件生效配置（产品扩展 trait 使用）。
    pub fn extension_app_config_for_profile(
        &self,
        profile_id: &str,
        plugin_id: &str,
    ) -> Result<Value, KernelError> {
        self.app_config_for_profile(profile_id, plugin_id)
    }

    /// 以注入的应用运行扩展执行一次带桥运行（产品扩展 trait 使用）。
    #[allow(clippy::too_many_arguments)]
    pub fn extension_run_app_with_bridge(
        &mut self,
        plugin_id: &str,
        input: &str,
        config: &Value,
        profile_id: Option<&str>,
        user_id: &str,
        bridge_password: &str,
    ) -> Result<AppRunResult, KernelError> {
        self.run_app_with(
            plugin_id,
            input,
            config,
            profile_id,
            user_id,
            Some(bridge_password),
            false,
            false,
            true,
        )
    }
}

fn find_job_spec<'a>(
    plugin: &'a InstalledPlugin,
    job_id: &str,
) -> Result<&'a BackgroundJobSpec, KernelError> {
    plugin
        .manifest
        .background_jobs
        .iter()
        .find(|job| job.id == job_id)
        .ok_or_else(|| {
            KernelError::coded(
                "job.not-found",
                format!("插件 {} 未声明后台任务：{job_id}", plugin.manifest.id),
            )
        })
}

fn build_job_view(
    projected: &Projection,
    plugin: &InstalledPlugin,
    spec: &BackgroundJobSpec,
    now: u64,
) -> BackgroundJobView {
    let mut active_run_id: Option<String> = None;
    let mut active_key: Option<(u64, String)> = None;
    let mut last_run: Option<BackgroundRunView> = None;
    let mut runs_last_hour = 0u32;
    for run in projected.job_runs.values() {
        if run.plugin_id != plugin.manifest.id || run.job_id != spec.id {
            continue;
        }
        if now.saturating_sub(run.started_at_ms) < jobs::BACKGROUND_JOB_RATE_WINDOW_MS {
            runs_last_hour += 1;
        }
        let key = (run.started_at_ms, run.run_id.clone());
        let is_latest = last_run
            .as_ref()
            .map(|last| (last.started_at_ms, last.run_id.clone()) < key.clone())
            .unwrap_or(true);
        if is_latest {
            last_run = Some(run.clone());
        }
        if run.status == BackgroundRunStatus::Running {
            let is_latest_active = active_key
                .as_ref()
                .map(|current| *current < key.clone())
                .unwrap_or(true);
            if is_latest_active {
                active_key = Some(key);
                active_run_id = Some(run.run_id.clone());
            }
        }
    }
    BackgroundJobView {
        plugin_id: plugin.manifest.id.clone(),
        job_id: spec.id.clone(),
        title: spec.title.clone(),
        purpose: spec.purpose.clone(),
        permission: spec.permission.clone(),
        max_runtime_ms: spec.max_runtime_ms,
        max_runs_per_hour: spec.max_runs_per_hour,
        max_output_bytes: spec.max_output_bytes,
        paused: projected
            .job_pauses
            .contains(&(plugin.manifest.id.clone(), spec.id.clone())),
        active_run_id,
        last_run,
        runs_last_hour,
        authorization: projected
            .job_authorizations
            .get(&(plugin.manifest.id.clone(), spec.id.clone()))
            .map(|auth| build_job_authorization_view(auth, &plugin.manifest.id, &spec.id, now)),
    }
}

fn build_job_authorization_view(
    auth: &JobAuthorizationState,
    plugin_id: &str,
    job_id: &str,
    now: u64,
) -> BackgroundJobAuthorizationView {
    BackgroundJobAuthorizationView {
        plugin_id: plugin_id.to_string(),
        job_id: job_id.to_string(),
        permission: auth.permission.clone(),
        granted_by: auth.granted_by.clone(),
        granted_at_ms: auth.granted_at_ms,
        expires_at_ms: auth.expires_at_ms,
        max_runs: auth.max_runs,
        runs_used: auth.runs_used,
        active: auth.revoked_at_ms.is_none()
            && now <= auth.expires_at_ms
            && auth.runs_used < auth.max_runs,
        revoked_by: auth.revoked_by.clone(),
        revoked_at_ms: auth.revoked_at_ms,
        revoked_reason: auth.revoked_reason.clone(),
    }
}

fn safe_relative_target(raw: &str) -> Result<PathBuf, KernelError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 200 || trimmed.contains('\\') || trimmed.contains('\0')
    {
        return Err(KernelError::Validation(
            "文件路径必须是非空相对路径（正斜杠，最多 200 字符）".into(),
        ));
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return Err(KernelError::Validation("文件路径不能是绝对路径".into()));
    }
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(part) => {
                if part.is_empty() {
                    return Err(KernelError::Validation("文件路径不合法".into()));
                }
            }
            _ => {
                return Err(KernelError::Validation(
                    "文件路径不能包含 . / .. 或根路径".into(),
                ))
            }
        }
    }
    Ok(path.to_path_buf())
}

fn validate_network_target(raw: &str) -> Result<String, KernelError> {
    let target = raw.trim();
    if target.is_empty() || target.len() > 500 || target.chars().any(|c| c.is_whitespace()) {
        return Err(KernelError::Validation("联网目标地址不合法".into()));
    }
    if !(target.starts_with("http://") || target.starts_with("https://")) {
        return Err(KernelError::Validation(
            "联网目标必须是 http:// 或 https:// 地址".into(),
        ));
    }
    Ok(target.to_string())
}

const PANEL_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

fn inject_panel_csp(html: &str) -> String {
    let meta = format!(r#"<meta http-equiv="Content-Security-Policy" content="{PANEL_CSP}">"#);
    let lower = html.to_ascii_lowercase();
    if let Some(pos) = lower.find("<head>") {
        let insert_at = pos + "<head>".len();
        let mut out = String::with_capacity(html.len() + meta.len());
        out.push_str(&html[..insert_at]);
        out.push_str(&meta);
        out.push_str(&html[insert_at..]);
        out
    } else {
        format!("{meta}{html}")
    }
}

fn payload_str<'a>(payload: &'a Value, key: &str) -> Result<&'a str, KernelError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| KernelError::Validation(format!("事实 payload 缺少字符串字段 {key}")))
}

fn string_list(payload: &Value, key: &str) -> Result<Vec<String>, KernelError> {
    match payload.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_string).ok_or_else(|| {
                    KernelError::Validation(format!("事实字段 {key} 必须是字符串数组"))
                })
            })
            .collect(),
        Some(_) => Err(KernelError::Validation(format!(
            "事实字段 {key} 必须是字符串数组"
        ))),
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), KernelError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(KernelError::Validation("插件包不允许符号链接".into()));
        }
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if file_type.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}
