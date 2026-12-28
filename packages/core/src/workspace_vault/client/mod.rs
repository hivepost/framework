//! 工作区 E2EE 最小客户端流程（S1 切片 3，ADR 0102 §8 / ADR 0101 §5）。
//!
//! 模块划分：
//! - 本文件：公共常量、`CliError`、本地设备身份与落盘文件类型；
//! - `state`：非敏感本地状态 `workspace-client-state.json`、keystore/0600 文件读写；
//! - `http`：平台 HTTP 会话、设备请求签名（ADR 0102 §8 / 2B 契约）；
//! - `flow`：目录链校验、信封解封、对象加解密、邀请/轮换/移除/恢复流程；
//! - `cli`：`hivepost-workspace` 参数解析与 `run_cli` 薄入口。
//!
//! 不变量：
//! - 口令/恢复码/保管人码只从文件或 stdin 读取，不进 argv/日志/错误消息；
//! - 本地状态不落盘 WK、设备私钥、账号根私钥、口令、恢复码/保管人码；
//! - 每次命令按需登录（Cookie/CSRF 仅在内存）；WK 仅在命令内存中短暂存在；
//! - 服务端永不接收明文正文、WK、私钥、恢复码/保管人码；
//! - 目录每次取用必须验链（回滚/分叉/越权签名拒绝）；信封先验后解并校验 commitment；
//!   对象校验 header/epoch/摘要后解密，绝不回退 S0 种子路径；stdout 不打印明文。
//!
//! 已知边界（`server-security-deployment.md` §15）：
//! - 2B 服务端在邀请 pending 期间不向被邀请账号返回目录/信封/对象，因此
//!   `invite-accept` 先提交接受（服务端同事务校验目录/信封/签名条件）再做本地
//!   验链/信封 commitment/样本对象验证；本地验证失败不标记 ready 并返回错误。
//! - 账号根丢失/全部设备丢失恢复引导不在本切片（需另立 ADR）。

mod cli;
mod desktop;
mod export;
mod flow;
mod http;
mod state;

pub use cli::{run_cli, CliOutput, ParsedArgs};
pub use desktop::RecoveryInput;
pub use flow::{verify_directory_chain_to_head, verify_recovery_chain_to_head, KnownHead};
pub use state::{
    load_client_state_file, save_client_state_file, write_private_file, ClientState,
    LocalDeviceMeta, WorkspaceLocalState, CLIENT_STATE_FILE_NAME, CLIENT_STATE_FORMAT,
};

use crate::workspace_vault::canonical::now_ms;
use crate::workspace_vault::device::{DeviceCredential, DeviceKeys};
use crate::workspace_vault::keystore::KeystorePayload;
pub use crate::workspace_vault::RecoveryCodes;
pub(crate) use crate::workspace_vault::{build_workspace_init_material, WorkspaceInitInput};
use crate::KernelError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub const CLIENT_SCHEMA: u32 = 1;
pub const DEVICE_CREDENTIAL_REQUEST_FORMAT: &str = "hivepost-device-credential-request";
pub const DEVICE_CREDENTIAL_APPROVAL_FORMAT: &str = "hivepost-device-credential-approval";
pub const DEVICE_BUNDLE_FORMAT: &str = "hivepost-workspace-device-bundle";
pub const RECOVERY_CODES_FILE_FORMAT: &str = "hivepost-workspace-recovery-codes";

pub(crate) const CODE_CLI: &str = "workspace.cli";
pub(crate) const CODE_STATE: &str = "workspace.state";
pub(crate) const CODE_STATE_EXISTS: &str = "workspace.state-exists";
pub(crate) const CODE_HTTP: &str = "workspace.http";
pub(crate) const CODE_IO: &str = "workspace.io";
pub(crate) const CODE_ACCOUNT_ROOT_RECOVERY: &str = "account.root-recovery";
pub(crate) const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_BINARY_RESPONSE_BYTES: usize = 18 * 1024 * 1024;
pub(crate) const MAX_SECRET_FILE_BYTES: usize = 4096;
pub(crate) const MAX_LOCAL_STATE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_DIRECTORY_CHAIN_VERSIONS: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub code: &'static str,
    pub message: String,
    pub usage: bool,
}

impl CliError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            usage: false,
        }
    }

    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self {
            code: CODE_CLI,
            message: message.into(),
            usage: true,
        }
    }

    pub(crate) fn from_kernel(error: KernelError) -> Self {
        match error {
            KernelError::Coded { code, message } => Self {
                code,
                message,
                usage: false,
            },
            other => Self {
                code: CODE_CLI,
                message: other.to_string(),
                usage: false,
            },
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CliError {}

pub(crate) fn cli_err(code: &'static str, message: impl Into<String>) -> CliError {
    CliError::new(code, message)
}

pub(crate) fn static_server_code(code: &str) -> &'static str {
    match code {
        "auth.required" => "auth.required",
        "auth.csrf" => "auth.csrf",
        "auth.forbidden" => "auth.forbidden",
        "auth.host" => "auth.host",
        "auth.origin" => "auth.origin",
        "auth.content-type" => "auth.content-type",
        "auth.invalid-credentials" => "auth.invalid-credentials",
        "auth.rate-limited" => "auth.rate-limited",
        "auth.setup-forbidden" => "auth.setup-forbidden",
        "auth.already-initialized" => "auth.already-initialized",
        "auth.validation" => "auth.validation",
        "auth.self-action" => "auth.self-action",
        "auth.password-policy" => "auth.password-policy",
        "auth.password-change-required" => "auth.password-change-required",
        "auth.totp-setup-required" => "auth.totp-setup-required",
        "auth.totp-invalid" => "auth.totp-invalid",
        "auth.totp-challenge" => "auth.totp-challenge",
        "auth.totp-state" => "auth.totp-state",
        "workspace.export" => "workspace.export",
        "workspace.export-incomplete" => "workspace.export-incomplete",
        "workspace.mode" => "workspace.mode",
        "auth.last-admin" => "auth.last-admin",
        "auth.username-taken" => "auth.username-taken",
        "platform.unavailable" => "platform.unavailable",
        "workspace.forbidden" => "workspace.forbidden",
        "workspace.deleted" => "workspace.deleted",
        "workspace.directory" => "workspace.directory",
        "workspace.key-epoch" => "workspace.key-epoch",
        "workspace.key-envelope" => "workspace.key-envelope",
        "workspace.key-unavailable" => "workspace.key-unavailable",
        "workspace.history-denied" => "workspace.history-denied",
        "workspace.rotation-pending" => "workspace.rotation-pending",
        "workspace.rotation-incomplete" => "workspace.rotation-incomplete",
        "workspace.invite-pending" => "workspace.invite-pending",
        "workspace.last-owner" => "workspace.last-owner",
        "workspace.quota" => "workspace.quota",
        "workspace.object" => "workspace.object",
        "workspace.object-too-large" => "workspace.object-too-large",
        "workspace.object-conflict" => "workspace.object-conflict",
        "workspace.device-revoked" => "workspace.device-revoked",
        "workspace.recovery" => "workspace.recovery",
        "workspace.recovery-shares" => "workspace.recovery-shares",
        "workspace.recovery-unseal" => "workspace.recovery-unseal",
        "workspace.recovery-claim" => "workspace.recovery-claim",
        "workspace.recovery-denied" => "workspace.recovery-denied",
        "workspace.recovery-conflict" => "workspace.recovery-conflict",
        "workspace.recovery-rate-limited" => "workspace.recovery-rate-limited",
        "account.root-recovery" => "account.root-recovery",
        "workspace.request" => "workspace.request",
        "workspace.request-replay" => "workspace.request-replay",
        "workspace.shape" => "workspace.shape",
        "workspace.unsupported" => "workspace.unsupported",
        "workspace.device-credential" => "workspace.device-credential",
        "workspace.keystore" => "workspace.keystore",
        "workspace.keystore-unseal" => "workspace.keystore-unseal",
        "internal.error" => "internal.error",
        _ => CODE_HTTP,
    }
}

/// 本地选中的设备身份（仅命令内存；不可 Debug）。
pub(crate) struct LocalIdentity {
    pub account_id: String,
    pub device_id: String,
    pub label: String,
    pub keys: DeviceKeys,
}

impl LocalIdentity {
    pub fn sig_public_key(&self) -> String {
        self.keys.sig_public_key_hex()
    }

    pub fn kex_public_key(&self) -> String {
        self.keys.kex_public_key_hex()
    }

    pub fn sig_secret_hex(&self) -> String {
        self.keys.sig_secret_hex()
    }

    pub fn kex_secret_hex(&self) -> String {
        self.keys.kex_secret_hex()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceCredentialRequest {
    pub format: String,
    pub schema: u32,
    pub account_id: String,
    pub device_id: String,
    pub sig_public_key: String,
    pub kex_public_key: String,
    pub label: String,
    pub issued_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceApproval {
    pub format: String,
    pub schema: u32,
    pub account_id: String,
    pub account_root_public_key: String,
    pub credential: DeviceCredential,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceBundle {
    pub format: String,
    pub schema: u32,
    pub account_id: String,
    pub device_id: String,
    pub sig_public_key: String,
    pub kex_public_key: String,
    pub credential_sha256: String,
    pub label: String,
    pub fingerprint: String,
    pub safety_code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryCodesFile {
    pub format: String,
    pub schema: u32,
    pub workspace_id: String,
    pub recovery_version: u64,
    pub recovery_code: String,
    pub keeper_code: String,
}

impl RecoveryCodesFile {
    pub(crate) fn validate(&self, workspace_id: &str) -> Result<RecoveryCodes, CliError> {
        if self.format != RECOVERY_CODES_FILE_FORMAT || self.schema != CLIENT_SCHEMA {
            return Err(cli_err(CODE_STATE, "恢复码文件 format/schema 不受支持"));
        }
        if self.workspace_id != workspace_id {
            return Err(cli_err(
                CODE_STATE,
                "恢复码文件 workspaceId 与目标工作区不一致",
            ));
        }
        if self.recovery_version == 0 {
            return Err(cli_err(CODE_STATE, "恢复码文件 recoveryVersion 非法"));
        }
        if self.recovery_code.trim().is_empty() || self.keeper_code.trim().is_empty() {
            return Err(cli_err(CODE_STATE, "恢复码文件缺少恢复码或保管人码"));
        }
        Ok(RecoveryCodes {
            recovery_code: self.recovery_code.clone(),
            keeper_code: self.keeper_code.clone(),
        })
    }
}

/// 工作区 E2EE 会话式客户端门面（ADR 0107/0108 共享前置切片）。
///
/// 同一实现供 CLI（薄适配器）与后续桌面 NAPI 复用：会话 Cookie/CSRF、解密后的
/// 设备密钥与本地状态只保存在内核内存；本地持久化只写
/// `workspace-client-state.json` / `workspace-device-keys.sealed.json`（0600）。
/// 所有口令仅作内存字段，不写入状态文件、日志或错误消息。
pub struct WorkspaceClient {
    pub(crate) server: Option<String>,
    pub(crate) state_dir: PathBuf,
    pub(crate) username: Option<String>,
    pub(crate) login_password: Option<String>,
    pub(crate) keystore_password: Option<String>,
    pub(crate) kit_password: Option<String>,
    /// 导出包口令（`--export-password-file` / `--export-password-stdin`；仅内存，不落盘/不输出）。
    pub(crate) export_password: Option<String>,
    pub(crate) selected_device: Option<String>,
    pub(crate) state: Option<ClientState>,
    pub(crate) keystore: Option<KeystorePayload>,
    pub(crate) http: Option<http::WorkspaceHttpClient>,
    pub(crate) login_account_id: Option<String>,
    /// 桌面门面单次调用的一次性输入（不落盘、调用后即取走清空；CLI 始终为 None）。
    pub(crate) inline_recovery: Option<RecoveryCodes>,
    pub(crate) inline_unlock: Option<(Option<String>, Option<String>)>,
    pub(crate) inline_bundle: Option<DeviceBundle>,
    /// 桌面门面模式：`invite-approve` full 分支可不提供恢复码（CLI 保持原有必填语义）。
    pub(crate) desktop_mode: bool,
}

impl WorkspaceClient {
    pub fn new(
        server: Option<String>,
        state_dir: PathBuf,
        selected_device: Option<String>,
    ) -> Self {
        Self {
            server,
            state_dir,
            username: None,
            login_password: None,
            keystore_password: None,
            kit_password: None,
            export_password: None,
            selected_device,
            state: None,
            keystore: None,
            http: None,
            login_account_id: None,
            inline_recovery: None,
            inline_unlock: None,
            inline_bundle: None,
            desktop_mode: false,
        }
    }

    /// 桌面 NAPI 门面构造：标记桌面模式，便于共享流程在保持 CLI 语义不变的前提下
    /// 支持可选恢复码与一次性内联输入。
    pub fn new_desktop(state_dir: PathBuf) -> Self {
        let mut client = Self::new(None, state_dir, None);
        client.desktop_mode = true;
        client
    }

    pub(crate) fn take_inline_recovery(&mut self) -> Option<RecoveryCodes> {
        self.inline_recovery.take()
    }

    pub(crate) fn take_inline_unlock(&mut self) -> Option<(Option<String>, Option<String>)> {
        self.inline_unlock.take()
    }

    pub(crate) fn take_inline_bundle(&mut self) -> Option<DeviceBundle> {
        self.inline_bundle.take()
    }

    /// 是否持有平台登录会话（Cookie/CSRF 仅内存）。
    pub fn has_session(&self) -> bool {
        self.http.as_ref().is_some_and(|http| http.has_session())
    }

    /// 本地 keystore 是否已在内存解锁。
    pub fn is_unlocked(&self) -> bool {
        self.keystore.is_some()
    }

    /// 设置/清除服务器地址（切换服务器时必须同时清理会话与内存秘密）。
    pub fn set_server(&mut self, server: Option<String>) {
        self.server = server;
        self.http = None;
        self.login_account_id = None;
    }

    /// 设置登录凭据（仅内存；后续请求按需登录）。
    pub fn set_login_credentials(&mut self, username: Option<String>, password: Option<String>) {
        self.username = username;
        self.login_password = password;
        self.http = None;
        self.login_account_id = None;
    }

    pub fn set_keystore_password(&mut self, password: Option<String>) {
        self.keystore_password = password;
    }

    pub fn set_kit_password(&mut self, password: Option<String>) {
        self.kit_password = password;
    }

    pub fn select_device(&mut self, device_id: Option<String>) {
        self.selected_device = device_id;
    }

    /// 已加载的公开本地状态（不含 WK/私钥/口令）。
    pub fn state(&self) -> Option<&ClientState> {
        self.state.as_ref()
    }

    /// 清理内存中的会话与已解封密钥（不修改磁盘上的密封 keystore/公开 state）。
    pub fn lock(&mut self) {
        self.http = None;
        self.login_account_id = None;
        self.keystore = None;
        self.login_password = None;
        self.keystore_password = None;
        self.kit_password = None;
        self.inline_recovery = None;
        self.inline_unlock = None;
        self.inline_bundle = None;
    }

    /// 桌面锁定：丢弃已解封密钥与全部瞬时口令，但保留平台登录会话直到显式断开/登出。
    pub fn lock_keep_session(&mut self) {
        self.keystore = None;
        self.login_password = None;
        self.keystore_password = None;
        self.kit_password = None;
        self.inline_recovery = None;
        self.inline_unlock = None;
        self.inline_bundle = None;
    }
}
