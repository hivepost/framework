//! 客户端核心流程：目录链校验、信封解封、对象加解密、邀请/轮换/移除/恢复/CLI 命令实现。

use super::cli::ParsedArgs;
use super::http::WorkspaceHttpClient;
use super::state::{
    keystore_path, load_client_state_file, load_keystore_payload, read_json_file,
    read_text_secret_file, remove_keystore_file, save_client_state_file, save_keystore_payload,
    state_file_path, write_private_file, ClientState,
};
use super::*;
use crate::workspace_vault::canonical::{
    is_lower_hex_exact, now_ms, random_bytes, sha256_hex, validate_account_id, validate_device_id,
    validate_ed25519_public_hex, validate_x25519_public_hex, ACCOUNT_ROOT_RECOVERY_PAYLOAD_FORMAT,
    DEVICE_KEYS_PAYLOAD_FORMAT, SCHEMA_V1, WORKSPACE_RECOVERY_CLAIM_FORMAT, WORKSPACE_ROLES,
};
use crate::workspace_vault::device::{
    new_device_id, safety_code_from_fingerprint, AccountRoot, DeviceCredential,
    DeviceCredentialParams, DeviceKeys,
};
use crate::workspace_vault::directory::{
    parse_workspace_directory, verify_directory_chain, DirectoryDevice, DirectoryMember,
    RotationInfo, WorkspaceDirectory, MAX_DIRECTORY_BYTES,
};
use crate::workspace_vault::envelope::{
    open_workspace_key_envelope, workspace_key_commitment, EnvelopeExpectations,
    WorkspaceKeyEnvelope,
};
use crate::workspace_vault::keystore::{KeystoreDeviceKey, KeystorePayload};
use crate::workspace_vault::object::{
    open_workspace_object, parse_workspace_object, seal_workspace_object, validate_object_key,
};
use crate::workspace_vault::recovery::{
    open_workspace_recovery_package, parse_workspace_recovery_package, RecoveryUnlockInputs,
    WorkspaceRecoveryPackage,
};
use crate::workspace_vault::recovery_claim::{new_recovery_claim_id, WorkspaceRecoveryClaim};
use crate::workspace_vault::recovery_kit::{
    read_account_root_recovery_kit_file, save_account_root_recovery_kit_file,
    seal_account_root_recovery_kit, unseal_account_root_recovery_kit, AccountRootRecoveryPayload,
};
use base64::Engine as _;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHead {
    pub version: u64,
    pub sha256: String,
}

fn kernel_coded(code: &'static str, message: impl Into<String>) -> KernelError {
    KernelError::coded(code, message)
}

/// 客户端验链：把本地已知 head（或首版）到远端 head 的每一版目录逐一校验
/// （版本连续 +1、previousSha256、签名者在前序目录 active Owner/Admin、摘要一致）；
/// 回滚/同版本哈希不一致/分叉/越权签名一律拒绝。
pub fn verify_directory_chain_to_head<F>(
    workspace_id: &str,
    known: Option<&KnownHead>,
    head: &WorkspaceDirectory,
    head_sha256: &str,
    mut fetch_version: F,
) -> Result<(), KernelError>
where
    F: FnMut(u64) -> Result<(WorkspaceDirectory, String), KernelError>,
{
    let code = "workspace.directory";
    if head.workspace_id != workspace_id {
        return Err(KernelError::coded(
            code,
            "目录 workspaceId 与目标工作区不一致",
        ));
    }
    let computed_head_sha = head
        .directory_sha256()
        .map_err(|error| kernel_coded(code, error.to_string()))?;
    if computed_head_sha != head_sha256 {
        return Err(KernelError::coded(code, "目录摘要与响应不一致"));
    }
    if head.version == 0 || head.version > MAX_DIRECTORY_CHAIN_VERSIONS {
        return Err(KernelError::coded(code, "目录版本超出上限"));
    }
    let mut previous: Option<WorkspaceDirectory>;
    let start_version: u64;
    match known {
        Some(known) => {
            if known.version == 0 || !is_lower_hex_exact(&known.sha256, 32) {
                return Err(KernelError::coded(code, "本地已知目录 head 非法"));
            }
            if head.version < known.version {
                return Err(KernelError::coded(
                    code,
                    "目录版本回滚（拒绝旧版本/回滚攻击）",
                ));
            }
            if head.version == known.version {
                if head_sha256 != known.sha256 {
                    return Err(KernelError::coded(
                        code,
                        "同版本目录哈希不一致（分叉/篡改）",
                    ));
                }
                head.verify_signature()
                    .map_err(|error| kernel_coded(code, error.to_string()))?;
                return Ok(());
            }
            let (prev, prev_sha) = fetch_version(known.version)?;
            if prev.version != known.version || prev_sha != known.sha256 {
                return Err(KernelError::coded(
                    code,
                    "本地已知目录版本/哈希与重新读取不一致",
                ));
            }
            if prev.directory_sha256().ok().as_deref() != Some(known.sha256.as_str()) {
                return Err(KernelError::coded(code, "本地已知目录摘要不一致"));
            }
            previous = Some(prev);
            start_version = known.version + 1;
        }
        None => {
            let (first, first_sha) = if head.version == 1 {
                (head.clone(), head_sha256.to_string())
            } else {
                fetch_version(1)?
            };
            if first.version != 1 {
                return Err(KernelError::coded(code, "目录首版必须 version=1"));
            }
            verify_directory_chain(None, &first)
                .map_err(|error| kernel_coded(code, error.to_string()))?;
            let expected_sha = first
                .directory_sha256()
                .map_err(|error| kernel_coded(code, error.to_string()))?;
            if expected_sha != first_sha {
                return Err(KernelError::coded(code, "首版目录摘要与文档不一致"));
            }
            if head.version == 1 {
                return Ok(());
            }
            previous = Some(first);
            start_version = 2;
        }
    }
    for version in start_version..=head.version {
        let (candidate, sha) = if version == head.version {
            (head.clone(), head_sha256.to_string())
        } else {
            fetch_version(version)?
        };
        if candidate.version != version {
            return Err(KernelError::coded(code, "目录链版本不连续"));
        }
        let prev = previous.as_ref().expect("previous");
        verify_directory_chain(Some(prev), &candidate)
            .map_err(|error| kernel_coded(code, error.to_string()))?;
        let expected_sha = candidate
            .directory_sha256()
            .map_err(|error| kernel_coded(code, error.to_string()))?;
        if expected_sha != sha {
            return Err(KernelError::coded(code, "目录版本摘要与文档不一致"));
        }
        previous = Some(candidate);
    }
    Ok(())
}

/// 恢复场景目录链校验：逐版校验完整链；除标准 `verify_directory_chain` 外，
/// 额外允许由恢复新设备签名的 `steady -> pending (reason=recovery)` 跃迁
/// （签名者须为新目录 active Owner/Admin 设备，版本/前序哈希/epoch 严格连续）。
pub fn verify_recovery_chain_to_head<F>(
    workspace_id: &str,
    known: Option<&KnownHead>,
    head: &WorkspaceDirectory,
    head_sha256: &str,
    mut fetch_version: F,
) -> Result<(), KernelError>
where
    F: FnMut(u64) -> Result<(WorkspaceDirectory, String), KernelError>,
{
    let code = "workspace.directory";
    let map_err = |error: KernelError| kernel_coded(code, error.to_string());
    if head.workspace_id != workspace_id {
        return Err(kernel_coded(code, "目录 workspaceId 与目标工作区不一致"));
    }
    if head.version == 0 || head.version > MAX_DIRECTORY_CHAIN_VERSIONS {
        return Err(kernel_coded(code, "目录版本超出上限"));
    }
    if head.directory_sha256().map_err(map_err)? != head_sha256 {
        return Err(kernel_coded(code, "目录摘要与响应不一致"));
    }
    let mut chain: Vec<(WorkspaceDirectory, String)> = Vec::with_capacity(head.version as usize);
    for version in 1..=head.version {
        let (candidate, sha) = if version == head.version {
            (head.clone(), head_sha256.to_string())
        } else {
            fetch_version(version)?
        };
        if candidate.version != version {
            return Err(kernel_coded(code, "目录链版本不连续"));
        }
        if candidate.directory_sha256().map_err(map_err)? != sha {
            return Err(kernel_coded(code, "目录版本摘要与文档不一致"));
        }
        chain.push((candidate, sha));
    }
    if let Some(known) = known {
        if known.version == 0 || !is_lower_hex_exact(&known.sha256, 32) {
            return Err(kernel_coded(code, "本地已知目录 head 非法"));
        }
        if head.version < known.version {
            return Err(kernel_coded(code, "目录版本回滚（拒绝旧版本/回滚攻击）"));
        }
        let Some((_, known_sha)) = chain.get((known.version - 1) as usize) else {
            return Err(kernel_coded(code, "本地已知目录版本超出链范围"));
        };
        if known_sha != &known.sha256 {
            return Err(kernel_coded(code, "本地已知目录哈希不一致（分叉/回滚）"));
        }
    }
    let Some((first, _)) = chain.first() else {
        return Err(kernel_coded(code, "目录链为空"));
    };
    verify_directory_chain(None, first).map_err(map_err)?;
    for index in 1..chain.len() {
        let (previous, _) = &chain[index - 1];
        let (candidate, _) = &chain[index];
        let recovery_transition = previous.rotation_state == "steady"
            && candidate.rotation_state == "pending"
            && candidate
                .rotation
                .as_ref()
                .is_some_and(|rotation| rotation.reason == "recovery");
        if recovery_transition {
            candidate.verify_signature().map_err(map_err)?;
            let previous_sha = previous.directory_sha256().map_err(map_err)?;
            let rotation = candidate
                .rotation
                .as_ref()
                .ok_or_else(|| kernel_coded(code, "恢复 pending 目录缺少 rotation"))?;
            if candidate.workspace_id != workspace_id
                || candidate.version != previous.version + 1
                || candidate.previous_sha256.as_deref() != Some(previous_sha.as_str())
                || candidate.key_epoch != previous.key_epoch
                || candidate.signer_device_id != rotation.initiated_by_device_id
                || rotation.target_epoch != candidate.key_epoch.saturating_add(1)
            {
                return Err(kernel_coded(code, "恢复 pending 目录链校验失败"));
            }
        } else {
            verify_directory_chain(Some(previous), candidate).map_err(map_err)?;
        }
    }
    Ok(())
}

fn local_known_head(rt: &WorkspaceClient, workspace_id: &str) -> Option<KnownHead> {
    rt.state
        .as_ref()
        .and_then(|state| state.workspaces.get(workspace_id))
        .and_then(|entry| match (&entry.head_version, &entry.head_sha256) {
            (Some(version), Some(sha)) => Some(KnownHead {
                version: *version,
                sha256: sha.clone(),
            }),
            _ => None,
        })
}

fn parse_recovery_package_for_directory(
    view: &Value,
    workspace_id: &str,
    directory: &WorkspaceDirectory,
) -> Result<(WorkspaceRecoveryPackage, String, String), CliError> {
    let package: WorkspaceRecoveryPackage = serde_json::from_value(view["package"].clone())
        .map_err(|_| cli_err("workspace.recovery", "恢复包字段非法或含未知字段"))?;
    package.validate_shape().map_err(CliError::from_kernel)?;
    if package.workspace_id != workspace_id {
        return Err(cli_err(
            "workspace.recovery",
            "恢复包 workspaceId 与目标工作区不一致",
        ));
    }
    let canonical = package.canonical_json().map_err(CliError::from_kernel)?;
    let sha = sha256_hex(&canonical);
    if view["packageSha256"].as_str() != Some(sha.as_str()) {
        return Err(cli_err("workspace.recovery", "恢复包摘要与响应不一致"));
    }
    if view["recoveryVersion"].as_u64() != Some(package.recovery_version) {
        return Err(cli_err(
            "workspace.recovery",
            "恢复包版本与响应 recoveryVersion 不一致",
        ));
    }
    if view["updatedByDeviceId"].as_str() != Some(package.updated_by_device_id.as_str()) {
        return Err(cli_err(
            "workspace.recovery",
            "恢复包 updatedByDeviceId 与响应不一致",
        ));
    }
    let Some((signer_member, signer_device)) =
        directory.device_entry(&package.updated_by_device_id)
    else {
        return Err(cli_err(
            "workspace.recovery",
            "恢复包签名设备不在已验证目录中",
        ));
    };
    require_owner_admin_role(&signer_member.role)?;
    package
        .verify_signature(&signer_device.sig_public_key)
        .map_err(CliError::from_kernel)?;
    Ok((package, sha, signer_device.sig_public_key.clone()))
}

fn unseal_retained_epochs(
    package: &WorkspaceRecoveryPackage,
    signer_public_key_hex: &str,
    inputs: &OwnedUnlockInputs,
    expected_epochs: &[u64],
) -> Result<BTreeMap<u64, [u8; 32]>, CliError> {
    let unlock = RecoveryUnlockInputs {
        recovery_code: inputs.recovery_code.as_deref(),
        keeper_code: inputs.keeper_code.as_deref(),
        hsm_secret_key_hex: None,
    };
    let keyring = open_workspace_recovery_package(package, signer_public_key_hex, &unlock)
        .map_err(CliError::from_kernel)?;
    let mut keyring_epochs: Vec<u64> = keyring.keys.iter().map(|entry| entry.key_epoch).collect();
    keyring_epochs.sort_unstable();
    if keyring_epochs != expected_epochs || package.key_epochs != expected_epochs {
        return Err(cli_err(
            "workspace.recovery",
            "恢复密钥环/keyEpochs 必须等于全部保留 epoch 集合",
        ));
    }
    let mut wks = BTreeMap::new();
    for entry in &keyring.keys {
        wks.insert(
            entry.key_epoch,
            entry.wk_bytes().map_err(CliError::from_kernel)?,
        );
    }
    Ok(wks)
}

pub(crate) fn parse_directory_view(
    view: &Value,
    workspace_id: &str,
    expected_version: Option<u64>,
) -> Result<(WorkspaceDirectory, String), CliError> {
    let response_ws = view["workspaceId"].as_str().unwrap_or_default();
    if response_ws != workspace_id {
        return Err(cli_err(
            "workspace.directory",
            "目录响应 workspaceId 不一致",
        ));
    }
    let version = view["version"]
        .as_u64()
        .ok_or_else(|| cli_err("workspace.directory", "目录响应缺少 version"))?;
    if let Some(expected) = expected_version {
        if version != expected {
            return Err(cli_err("workspace.directory", "目录响应版本与请求不一致"));
        }
    }
    let directory_sha = view["directorySha256"]
        .as_str()
        .filter(|value| value.len() == 64)
        .ok_or_else(|| cli_err("workspace.directory", "目录响应缺少 digest"))?
        .to_string();
    let directory: WorkspaceDirectory = serde_json::from_value(view["directory"].clone())
        .map_err(|_| cli_err("workspace.directory", "目录字段非法或含未知字段"))?;
    directory.validate_shape().map_err(CliError::from_kernel)?;
    if directory.workspace_id != workspace_id || directory.version != version {
        return Err(cli_err("workspace.directory", "目录文档与响应元数据不一致"));
    }
    let computed = directory
        .directory_sha256()
        .map_err(CliError::from_kernel)?;
    if computed != directory_sha {
        return Err(cli_err("workspace.directory", "目录摘要不一致"));
    }
    Ok((directory, directory_sha))
}

impl WorkspaceClient {
    pub(crate) fn server_url(&self) -> Result<String, CliError> {
        self.server
            .clone()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| CliError::usage("需要 --server http(s)://host[:port]"))
    }

    /// 按需建立 HTTP 客户端并登录（会话仅内存）。
    pub(crate) fn http(&mut self) -> Result<&mut WorkspaceHttpClient, CliError> {
        if self.http.is_none() {
            let server = self.server_url()?;
            self.http = Some(WorkspaceHttpClient::new(&server)?);
        }
        if !self.http.as_ref().expect("http").has_session() {
            let username = self
                .username
                .clone()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| CliError::usage("需要 --username 登录平台账号"))?;
            let password = self
                .login_password
                .clone()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    CliError::usage("需要 --password-file 或 --password-stdin 提供登录口令")
                })?;
            let info = self
                .http
                .as_mut()
                .expect("http")
                .login(&username, &password)?;
            self.login_account_id = Some(info.account_id);
        }
        Ok(self.http.as_mut().expect("http"))
    }
}

impl WorkspaceClient {
    pub fn login_account_id(&mut self) -> Result<String, CliError> {
        self.http()?;
        self.login_account_id
            .clone()
            .ok_or_else(|| cli_err(CODE_HTTP, "缺少登录账号信息"))
    }

    pub(crate) fn session_json(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, CliError> {
        self.http()?.request_json(method, path, body, None, "", &[])
    }

    pub(crate) fn signed_json(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        workspace_for_sig: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value, CliError> {
        self.http()?;
        let identity = self.identity()?;
        let http = self.http.as_ref().expect("http");
        http.request_json(
            method,
            path,
            body,
            Some(&identity),
            workspace_for_sig,
            extra_headers,
        )
    }

    pub(crate) fn signed_request_bytes(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        workspace_for_sig: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<Vec<u8>, CliError> {
        self.http()?;
        let identity = self.identity()?;
        let http = self.http.as_ref().expect("http");
        http.request_bytes(
            method,
            path,
            body,
            Some(&identity),
            workspace_for_sig,
            extra_headers,
        )
    }
}

impl WorkspaceClient {
    pub(crate) fn state_exists(&self) -> bool {
        state_file_path(&self.state_dir).exists()
    }

    pub fn load_state_if_exists(&mut self) -> Result<(), CliError> {
        if self.state.is_none() {
            let path = state_file_path(&self.state_dir);
            self.state = load_client_state_file(&path).map_err(CliError::from_kernel)?;
        }
        Ok(())
    }

    pub(crate) fn require_state(&mut self) -> Result<&mut ClientState, CliError> {
        self.load_state_if_exists()?;
        self.state
            .as_mut()
            .ok_or_else(|| cli_err(CODE_STATE, "本地客户端状态不存在"))
    }

    pub(crate) fn save_state(&self) -> Result<(), CliError> {
        let state = self
            .state
            .as_ref()
            .ok_or_else(|| cli_err(CODE_STATE, "本地客户端状态尚未加载"))?;
        save_client_state_file(&state_file_path(&self.state_dir), state)
            .map_err(CliError::from_kernel)
    }
}

impl WorkspaceClient {
    pub(crate) fn require_keystore_password(&self) -> Result<String, CliError> {
        self.keystore_password
            .clone()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                CliError::usage("需要 --keystore-password-file 或 --keystore-password-stdin")
            })
    }

    pub(crate) fn require_kit_password(&self) -> Result<String, CliError> {
        self.kit_password
            .clone()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| CliError::usage("需要 --kit-password-file 或 --kit-password-stdin"))
    }

    pub(crate) fn keystore_payload(&mut self) -> Result<&KeystorePayload, CliError> {
        self.load_state_if_exists()?;
        if self.keystore.is_none() {
            let passphrase = self.require_keystore_password()?;
            let payload = load_keystore_payload(&self.state_dir, &passphrase)?;
            if let Some(state) = &self.state {
                if state.account_id != payload.account_id {
                    return Err(cli_err(
                        "workspace.forbidden",
                        "keystore accountId 与本地客户端状态不一致",
                    ));
                }
            }
            self.keystore = Some(payload);
        }
        Ok(self.keystore.as_ref().expect("keystore"))
    }

    pub(crate) fn set_keystore_cached(&mut self, payload: KeystorePayload) {
        self.keystore = Some(payload);
    }
}

impl WorkspaceClient {
    /// 从 keystore（内存解封）选出当前设备身份；校验与本地状态元数据公钥一致。
    pub(crate) fn identity(&mut self) -> Result<LocalIdentity, CliError> {
        self.load_state_if_exists()?;
        let selected = self.selected_device.clone();
        let state_selected = self
            .state
            .as_ref()
            .and_then(|state| state.device_id.clone());
        let state_meta = self
            .state
            .as_ref()
            .map(|state| state.devices.clone())
            .unwrap_or_default();
        let payload = self.keystore_payload()?;
        let device_id = match selected {
            Some(id) => id,
            None => match state_selected {
                Some(id) => id,
                None if payload.devices.len() == 1 => payload.devices[0].device_id.clone(),
                None => {
                    return Err(cli_err(
                        CODE_STATE,
                        "本地存在多个设备，请使用 --device 指定当前设备",
                    ))
                }
            },
        };
        let stored = payload
            .devices
            .iter()
            .find(|device| device.device_id == device_id)
            .ok_or_else(|| cli_err(CODE_STATE, "选中设备不在本地 keystore 中"))?;
        let keys = DeviceKeys::from_secret_hex(&stored.sig_private_key, &stored.kex_private_key)
            .map_err(CliError::from_kernel)?;
        if let Some(meta) = state_meta.iter().find(|meta| meta.device_id == device_id) {
            if meta.sig_public_key != keys.sig_public_key_hex()
                || meta.kex_public_key != keys.kex_public_key_hex()
            {
                return Err(cli_err(
                    CODE_STATE,
                    "keystore 公钥与本地状态设备元数据不一致",
                ));
            }
        }
        Ok(LocalIdentity {
            account_id: payload.account_id.clone(),
            device_id,
            label: stored.label.clone(),
            keys,
        })
    }
}

pub(crate) fn fetch_directory_version(
    rt: &mut WorkspaceClient,
    workspace_id: &str,
    version: Option<u64>,
) -> Result<(WorkspaceDirectory, String), CliError> {
    let path = match version {
        Some(version) => format!("/api/workspaces/{workspace_id}/directory?version={version}"),
        None => format!("/api/workspaces/{workspace_id}/directory"),
    };
    let view = rt.http()?.request_json("GET", &path, None, None, "", &[])?;
    parse_directory_view(&view, workspace_id, version)
}

/// 取远端 head 并按已知 head（或首版）验完整目录链；不写本地状态。
pub(crate) fn fetch_verified_chain(
    rt: &mut WorkspaceClient,
    workspace_id: &str,
    known: Option<&KnownHead>,
) -> Result<(WorkspaceDirectory, String), CliError> {
    let (head, head_sha) = fetch_directory_version(rt, workspace_id, None)?;
    let mut fetch = |version: u64| -> Result<(WorkspaceDirectory, String), KernelError> {
        fetch_directory_version(rt, workspace_id, Some(version))
            .map_err(|error| KernelError::coded(error.code, error.message))
    };
    verify_directory_chain_to_head(workspace_id, known, &head, &head_sha, &mut fetch)
        .map_err(CliError::from_kernel)?;
    Ok((head, head_sha))
}

/// 同步并验链：使用本地已知 head 防回滚，更新本地 head/角色后落盘。
pub(crate) fn sync_directory(
    rt: &mut WorkspaceClient,
    workspace_id: &str,
) -> Result<(WorkspaceDirectory, String), CliError> {
    rt.require_state()?;
    let known = rt
        .state
        .as_ref()
        .and_then(|state| state.workspaces.get(workspace_id))
        .and_then(|entry| match (&entry.head_version, &entry.head_sha256) {
            (Some(version), Some(sha)) => Some(KnownHead {
                version: *version,
                sha256: sha.clone(),
            }),
            _ => None,
        });
    let (head, head_sha) = fetch_verified_chain(rt, workspace_id, known.as_ref())?;
    if let Some(state) = rt.state.as_mut() {
        state.set_head(workspace_id, head.version, &head_sha);
        if let Some(member) = head
            .members
            .iter()
            .find(|member| member.account_id == state.account_id)
        {
            state.workspace(workspace_id).role = Some(member.role.clone());
        }
    }
    rt.save_state()?;
    Ok((head, head_sha))
}

/// 当前身份必须是目录 active 设备且公钥/凭证摘要一致；返回 (角色, credentialSha256)。
pub(crate) fn require_actor_device(
    directory: &WorkspaceDirectory,
    identity: &LocalIdentity,
    state: Option<&ClientState>,
) -> Result<(String, String), CliError> {
    let Some(member) = directory
        .members
        .iter()
        .find(|member| member.account_id == identity.account_id)
    else {
        return Err(cli_err(
            "workspace.forbidden",
            "当前账号不是工作区 active 成员",
        ));
    };
    let Some((_, entry)) = directory.device_entry(&identity.device_id) else {
        return Err(cli_err(
            "workspace.device-revoked",
            "当前设备不在目录 active 设备中",
        ));
    };
    if entry.sig_public_key != identity.sig_public_key()
        || entry.kex_public_key != identity.kex_public_key()
    {
        return Err(cli_err(
            "workspace.device-revoked",
            "当前设备公钥与目录不一致",
        ));
    }
    if let Some(state) = state {
        if let Some(meta) = state.device_meta(&identity.device_id) {
            if let Some(sha) = &meta.credential_sha256 {
                if sha != &entry.credential_sha256 {
                    return Err(cli_err(
                        "workspace.device-revoked",
                        "当前设备凭证摘要与目录不一致",
                    ));
                }
            }
        }
    }
    Ok((member.role.clone(), entry.credential_sha256.clone()))
}

pub(crate) fn require_owner_admin_role(role: &str) -> Result<(), CliError> {
    if matches!(role, "workspace_owner" | "workspace_admin") {
        Ok(())
    } else {
        Err(cli_err(
            "workspace.forbidden",
            "该操作需要 Owner/Admin 设备与角色",
        ))
    }
}

pub(crate) fn validate_code_confirmation(
    expected_code: &str,
    provided: &str,
    what: &str,
) -> Result<(), CliError> {
    hivepost_workspace_core::validate_confirmation_code(expected_code, provided, what)
        .map_err(CliError::from_kernel)
}

pub(crate) fn fetch_my_envelopes(
    rt: &mut WorkspaceClient,
    workspace_id: &str,
    identity: &LocalIdentity,
) -> Result<Vec<WorkspaceKeyEnvelope>, CliError> {
    let path = format!("/api/workspaces/{workspace_id}/envelopes/mine");
    let value = rt.signed_json("GET", &path, None, workspace_id, &[])?;
    if value["workspaceId"].as_str() != Some(workspace_id)
        || value["deviceId"].as_str() != Some(identity.device_id.as_str())
    {
        return Err(cli_err("workspace.key-envelope", "个人信封响应身份不匹配"));
    }
    let items = value["envelopes"]
        .as_array()
        .ok_or_else(|| cli_err("workspace.key-envelope", "个人信封响应缺少 envelopes"))?;
    let mut envelopes = Vec::with_capacity(items.len());
    for item in items {
        let envelope: WorkspaceKeyEnvelope = serde_json::from_value(item["envelope"].clone())
            .map_err(|_| cli_err("workspace.key-envelope", "信封字段非法或含未知字段"))?;
        envelope.validate_shape().map_err(CliError::from_kernel)?;
        let computed = sha256_hex(&envelope.canonical_json().map_err(CliError::from_kernel)?);
        if let Some(listed) = item["envelopeSha256"].as_str() {
            if listed != computed {
                return Err(cli_err("workspace.key-envelope", "信封摘要与响应不一致"));
            }
        }
        if envelope.workspace_id != workspace_id
            || envelope.device_id != identity.device_id
            || envelope.member_id != identity.account_id
        {
            return Err(cli_err("workspace.key-envelope", "信封身份/归属不匹配"));
        }
        envelopes.push(envelope);
    }
    Ok(envelopes)
}

/// 先验信封身份/收件人/发送者为目录 active Owner/Admin 设备并验签，再解封并校验 keyCommitment。
pub(crate) fn open_envelope_for_device(
    envelope: &WorkspaceKeyEnvelope,
    directory: &WorkspaceDirectory,
    identity: &LocalIdentity,
    expected_epoch: u64,
) -> Result<[u8; 32], CliError> {
    envelope.validate_shape().map_err(CliError::from_kernel)?;
    if envelope.workspace_id != directory.workspace_id
        || envelope.device_id != identity.device_id
        || envelope.member_id != identity.account_id
        || envelope.key_epoch != expected_epoch
        || envelope.recipient_key_agreement_public_key != identity.kex_public_key()
    {
        return Err(cli_err(
            "workspace.key-envelope",
            "信封身份/epoch/收件公钥不匹配",
        ));
    }
    let Some((sender_member, sender_device)) = directory.device_entry(&envelope.sender_device_id)
    else {
        return Err(cli_err(
            "workspace.key-envelope",
            "信封发送者不在当前目录中",
        ));
    };
    if !matches!(
        sender_member.role.as_str(),
        "workspace_owner" | "workspace_admin"
    ) {
        return Err(cli_err(
            "workspace.key-envelope",
            "信封发送者不是 Owner/Admin 设备",
        ));
    }
    let expectations = EnvelopeExpectations {
        workspace_id: directory.workspace_id.as_str(),
        member_id: envelope.member_id.as_str(),
        device_id: envelope.device_id.as_str(),
        key_epoch: envelope.key_epoch,
        sender_device_id: envelope.sender_device_id.as_str(),
        recipient_kex_public_key_hex: envelope.recipient_key_agreement_public_key.as_str(),
    };
    let wk = open_workspace_key_envelope(
        envelope,
        &identity.kex_secret_hex(),
        &expectations,
        &sender_device.sig_public_key,
    )
    .map_err(CliError::from_kernel)?;
    let expected_commitment =
        workspace_key_commitment(&wk, &directory.workspace_id, expected_epoch);
    if envelope.key_commitment != expected_commitment {
        return Err(cli_err("workspace.key-envelope", "keyCommitment 校验失败"));
    }
    Ok(wk)
}

pub(crate) fn load_wk_for_epoch(
    directory: &WorkspaceDirectory,
    identity: &LocalIdentity,
    envelopes: &[WorkspaceKeyEnvelope],
    epoch: u64,
) -> Result<[u8; 32], CliError> {
    let envelope = envelopes
        .iter()
        .find(|envelope| envelope.device_id == identity.device_id && envelope.key_epoch == epoch);
    let Some(envelope) = envelope else {
        if epoch < directory.key_epoch {
            return Err(cli_err(
                "workspace.history-denied",
                "本设备没有该历史 epoch 的信封",
            ));
        }
        return Err(cli_err(
            "workspace.key-unavailable",
            "本设备没有当前 epoch 的信封",
        ));
    };
    open_envelope_for_device(envelope, directory, identity, epoch)
}

pub(crate) fn unseal_epochs(
    directory: &WorkspaceDirectory,
    identity: &LocalIdentity,
    envelopes: &[WorkspaceKeyEnvelope],
    epochs: &[u64],
) -> Result<BTreeMap<u64, [u8; 32]>, CliError> {
    let mut keys = BTreeMap::new();
    for epoch in epochs {
        let wk = load_wk_for_epoch(directory, identity, envelopes, *epoch)?;
        keys.insert(*epoch, wk);
    }
    Ok(keys)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_signed_directory(
    workspace_id: &str,
    version: u64,
    previous_sha256: Option<String>,
    key_epoch: u64,
    rotation_state: &str,
    rotation: Option<RotationInfo>,
    members: Vec<DirectoryMember>,
    identity: &LocalIdentity,
) -> Result<WorkspaceDirectory, CliError> {
    hivepost_workspace_core::build_signed_directory(hivepost_workspace_core::DirectoryBuildInput {
        workspace_id,
        version,
        previous_sha256,
        key_epoch,
        rotation_state,
        rotation,
        members,
        signer_device_id: &identity.device_id,
        signer_sig_secret_hex: &identity.sig_secret_hex(),
    })
    .map_err(CliError::from_kernel)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_envelope_to(
    workspace_id: &str,
    member_account_id: &str,
    device_id: &str,
    recipient_kex_public_key_hex: &str,
    key_epoch: u64,
    wk: &[u8; 32],
    sender: &LocalIdentity,
) -> Result<WorkspaceKeyEnvelope, CliError> {
    hivepost_workspace_core::seal_envelope_to(hivepost_workspace_core::EnvelopeSealTarget {
        workspace_id,
        member_account_id,
        device_id,
        recipient_kex_public_key_hex,
        key_epoch,
        wk,
        sender_device_id: &sender.device_id,
        sender_sig_secret_hex: &sender.sig_secret_hex(),
    })
    .map_err(CliError::from_kernel)
}

pub(crate) fn build_recovery_package(
    workspace_id: &str,
    recovery_version: u64,
    identity: &LocalIdentity,
    epochs: &BTreeMap<u64, [u8; 32]>,
    codes: &RecoveryCodes,
) -> Result<WorkspaceRecoveryPackage, CliError> {
    hivepost_workspace_core::build_recovery_package_for_epochs(
        workspace_id,
        recovery_version,
        &identity.device_id,
        &identity.sig_secret_hex(),
        epochs,
        codes,
    )
    .map_err(CliError::from_kernel)
}

pub(crate) fn fetch_latest_recovery_version(
    rt: &mut WorkspaceClient,
    workspace_id: &str,
) -> Result<u64, CliError> {
    if let Some(version) = rt
        .state
        .as_ref()
        .and_then(|state| state.workspaces.get(workspace_id))
        .and_then(|entry| entry.latest_recovery_version)
    {
        return Ok(version);
    }
    let path = format!("/api/workspaces/{workspace_id}/recovery-package");
    match rt.signed_json("GET", &path, None, workspace_id, &[]) {
        Ok(view) => view["recoveryVersion"]
            .as_u64()
            .ok_or_else(|| cli_err("workspace.recovery", "恢复包响应缺少版本")),
        Err(error) if error.code == "workspace.recovery" => Ok(0),
        Err(error) => Err(error),
    }
}

pub(crate) struct RotationOutcome {
    pub pending_version: u64,
    pub final_version: u64,
    pub final_sha256: String,
    pub new_epoch: u64,
    pub recovery_version: u64,
    pub added_members: Vec<String>,
    pub removed_members: Vec<String>,
}

/// 显式轮换（也用于邀请 from_now 与成员移除）：pending 目录 → 新 WK + 向全部
/// active 设备上传信封 → 完成目录切 epoch → 更新恢复包版本 → 本地状态。
#[allow(clippy::too_many_arguments)]
pub(crate) fn rotate_workspace(
    rt: &mut WorkspaceClient,
    workspace_id: &str,
    head: &WorkspaceDirectory,
    head_sha256: &str,
    new_members: Vec<DirectoryMember>,
    reason: &str,
    remove_target_account: Option<&str>,
    codes: &RecoveryCodes,
) -> Result<RotationOutcome, CliError> {
    if head.rotation_state != "steady" {
        return Err(cli_err(
            "workspace.rotation-pending",
            "工作区已处于轮换 pending 状态，禁止再次进入轮换",
        ));
    }
    let identity = rt.identity()?;
    let state_snapshot = rt.state.clone();
    let (role, _credential_sha) = require_actor_device(head, &identity, state_snapshot.as_ref())?;
    require_owner_admin_role(&role)?;
    let new_epoch = head
        .key_epoch
        .checked_add(1)
        .ok_or_else(|| cli_err("workspace.key-epoch", "keyEpoch 溢出"))?;
    let pending = build_signed_directory(
        workspace_id,
        head.version + 1,
        Some(head_sha256.to_string()),
        head.key_epoch,
        "pending",
        Some(RotationInfo {
            target_epoch: new_epoch,
            initiated_by_device_id: identity.device_id.clone(),
            reason: reason.to_string(),
        }),
        new_members,
        &identity,
    )?;
    let (method, path) = match remove_target_account {
        Some(target) => (
            "POST",
            format!("/api/workspaces/{workspace_id}/members/{target}/remove"),
        ),
        None => ("PUT", format!("/api/workspaces/{workspace_id}/directory")),
    };
    let report = rt.signed_json(
        method,
        &path,
        Some(&json!({ "directory": pending })),
        workspace_id,
        &[],
    )?;
    if report["rotationState"].as_str() != Some("pending") {
        return Err(cli_err("workspace.directory", "服务端未接受 pending 目录"));
    }
    let pending_version = report["version"].as_u64().unwrap_or(pending.version);
    let added_members = string_array(&report["addedMembers"]);
    let removed_members = string_array(&report["removedMembers"]);
    let new_wk = random_bytes::<32>();
    for member in &pending.members {
        for device in &member.devices {
            let envelope = seal_envelope_to(
                workspace_id,
                &member.account_id,
                &device.device_id,
                &device.kex_public_key,
                new_epoch,
                &new_wk,
                &identity,
            )?;
            let path = format!("/api/workspaces/{workspace_id}/envelopes");
            let _ = rt.signed_json(
                "POST",
                &path,
                Some(&json!({ "envelope": envelope })),
                workspace_id,
                &[],
            )?;
        }
    }
    let pending_sha = pending.directory_sha256().map_err(CliError::from_kernel)?;
    let completion = build_signed_directory(
        workspace_id,
        pending.version + 1,
        Some(pending_sha),
        new_epoch,
        "steady",
        None,
        pending.members.clone(),
        &identity,
    )?;
    let completion_report = rt.signed_json(
        "PUT",
        &format!("/api/workspaces/{workspace_id}/directory"),
        Some(&json!({ "directory": completion })),
        workspace_id,
        &[],
    )?;
    if completion_report["rotationState"].as_str() != Some("steady")
        || completion_report["rotationCompleted"].as_bool() != Some(true)
    {
        return Err(cli_err("workspace.key-epoch", "服务端未完成轮换"));
    }
    let final_sha = completion
        .directory_sha256()
        .map_err(CliError::from_kernel)?;
    let envelopes = fetch_my_envelopes(rt, workspace_id, &identity)?;
    let epochs: Vec<u64> = (1..=new_epoch).collect();
    let wks = unseal_epochs(&completion, &identity, &envelopes, &epochs)?;
    let latest_recovery = fetch_latest_recovery_version(rt, workspace_id)?;
    let recovery_version = latest_recovery.saturating_add(1);
    let package = build_recovery_package(workspace_id, recovery_version, &identity, &wks, codes)?;
    let recovery_view = rt.signed_json(
        "PUT",
        &format!("/api/workspaces/{workspace_id}/recovery-package"),
        Some(&json!({ "package": package })),
        workspace_id,
        &[],
    )?;
    let recovery_version = recovery_view["recoveryVersion"]
        .as_u64()
        .unwrap_or(recovery_version);
    let state = rt.require_state()?;
    state.set_head(workspace_id, completion.version, &final_sha);
    let entry = state.workspace(workspace_id);
    entry.role = Some(role);
    entry.verified_commitments.insert(
        new_epoch.to_string(),
        workspace_key_commitment(&new_wk, workspace_id, new_epoch),
    );
    if !entry.ready_epochs.contains(&new_epoch) {
        entry.ready_epochs.push(new_epoch);
        entry.ready_epochs.sort_unstable();
    }
    entry.latest_recovery_version = Some(recovery_version);
    rt.save_state()?;
    Ok(RotationOutcome {
        pending_version,
        final_version: completion.version,
        final_sha256: final_sha,
        new_epoch,
        recovery_version,
        added_members,
        removed_members,
    })
}

pub(crate) fn string_array(value: &Value) -> Vec<String> {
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

pub(crate) fn write_json_private<T: Serialize>(path: &Path, value: &T) -> Result<(), CliError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|_| cli_err(CODE_IO, "JSON 编码失败"))?;
    write_private_file(path, &bytes, false).map_err(CliError::from_kernel)
}

pub(crate) fn ensure_login_account(
    rt: &mut WorkspaceClient,
    expected: &str,
) -> Result<(), CliError> {
    let login = rt.login_account_id()?;
    if login != expected {
        return Err(cli_err(
            "workspace.forbidden",
            "登录账号与本地状态账号不一致",
        ));
    }
    Ok(())
}

pub(crate) fn cmd_init(rt: &mut WorkspaceClient, args: &ParsedArgs) -> Result<Value, CliError> {
    if rt.state_exists() || keystore_path(&rt.state_dir).exists() {
        return Err(cli_err(
            CODE_STATE_EXISTS,
            "本地状态/keystore 已存在，拒绝覆盖（新设备请用 device-add-request）",
        ));
    }
    let account_id = rt.login_account_id()?;
    let passphrase = rt.require_keystore_password()?;
    let label = args.value("label").unwrap_or("default").to_string();
    let root = AccountRoot::generate();
    let device_id = new_device_id();
    let keys = DeviceKeys::generate();
    let payload = KeystorePayload {
        format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: account_id.clone(),
        account_root_private_key: Some(root.secret_hex()),
        devices: vec![KeystoreDeviceKey {
            device_id: device_id.clone(),
            sig_private_key: keys.sig_secret_hex(),
            kex_private_key: keys.kex_secret_hex(),
            label: label.clone(),
        }],
    };
    save_keystore_payload(&rt.state_dir, &passphrase, &payload)?;
    let registered: Result<DeviceCredential, CliError> = (|| {
        rt.session_json(
            "POST",
            "/api/account/root",
            Some(&json!({ "rootPublicKey": root.public_key_hex() })),
        )?;
        let credential = root
            .issue_credential(&DeviceCredentialParams {
                account_id: account_id.clone(),
                device_id: device_id.clone(),
                sig_public_key: keys.sig_public_key_hex(),
                kex_public_key: keys.kex_public_key_hex(),
                label: label.clone(),
                issued_at_ms: now_ms(),
                expires_at_ms: None,
            })
            .map_err(CliError::from_kernel)?;
        rt.session_json(
            "POST",
            "/api/account/devices",
            Some(&json!({ "credential": credential })),
        )?;
        Ok(credential)
    })();
    let credential = match registered {
        Ok(value) => value,
        Err(error) => {
            let _ = remove_keystore_file(&rt.state_dir);
            return Err(error);
        }
    };
    let credential_sha256 = credential
        .credential_sha256()
        .map_err(CliError::from_kernel)?;
    let mut state = ClientState::new(account_id.clone());
    state.device_id = Some(device_id.clone());
    state.devices.push(LocalDeviceMeta {
        device_id: device_id.clone(),
        label: label.clone(),
        sig_public_key: keys.sig_public_key_hex(),
        kex_public_key: keys.kex_public_key_hex(),
        credential_sha256: Some(credential_sha256),
        credential: Some(credential.clone()),
    });
    rt.state = Some(state);
    if let Err(error) = rt.save_state() {
        let _ = remove_keystore_file(&rt.state_dir);
        return Err(error);
    }
    let safety_code = credential.safety_code().map_err(CliError::from_kernel)?;
    let fingerprint = credential
        .fingerprint_hex()
        .map_err(CliError::from_kernel)?;
    let qr_payload = credential.qr_payload().map_err(CliError::from_kernel)?;
    Ok(json!({
        "accountId": account_id,
        "deviceId": device_id,
        "label": label,
        "safetyCode": safety_code,
        "fingerprint": fingerprint,
        "qrPayload": qr_payload,
        "keystoreFile": keystore_path(&rt.state_dir).to_string_lossy(),
        "accountRecoveryRequired": true,
        "accountRecoveryHint": "请立即执行 account-recovery-export 导出并离线保存账号根恢复套件；丢失全部设备且无恢复套件时不可恢复",
    }))
}

pub(crate) fn cmd_device_add_request(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    if rt.state_exists() || keystore_path(&rt.state_dir).exists() {
        return Err(cli_err(
            CODE_STATE_EXISTS,
            "本地状态/keystore 已存在，拒绝覆盖",
        ));
    }
    let out = args.require("out")?.to_string();
    let account_id = rt.login_account_id()?;
    let passphrase = rt.require_keystore_password()?;
    let label = args.value("label").unwrap_or("default").to_string();
    let device_id = new_device_id();
    let keys = DeviceKeys::generate();
    let payload = KeystorePayload {
        format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: account_id.clone(),
        account_root_private_key: None,
        devices: vec![KeystoreDeviceKey {
            device_id: device_id.clone(),
            sig_private_key: keys.sig_secret_hex(),
            kex_private_key: keys.kex_secret_hex(),
            label: label.clone(),
        }],
    };
    save_keystore_payload(&rt.state_dir, &passphrase, &payload)?;
    let request = DeviceCredentialRequest {
        format: DEVICE_CREDENTIAL_REQUEST_FORMAT.to_string(),
        schema: CLIENT_SCHEMA,
        account_id: account_id.clone(),
        device_id: device_id.clone(),
        sig_public_key: keys.sig_public_key_hex(),
        kex_public_key: keys.kex_public_key_hex(),
        label: label.clone(),
        issued_at_ms: now_ms(),
    };
    let mut state = ClientState::new(account_id.clone());
    state.device_id = Some(device_id.clone());
    state.devices.push(LocalDeviceMeta {
        device_id: device_id.clone(),
        label: label.clone(),
        sig_public_key: keys.sig_public_key_hex(),
        kex_public_key: keys.kex_public_key_hex(),
        credential_sha256: None,
        credential: None,
    });
    rt.state = Some(state);
    if let Err(error) = write_json_private(Path::new(&out), &request) {
        let _ = remove_keystore_file(&rt.state_dir);
        return Err(error);
    }
    if let Err(error) = rt.save_state() {
        let _ = fs::remove_file(&out);
        let _ = remove_keystore_file(&rt.state_dir);
        return Err(error);
    }
    Ok(json!({
        "accountId": account_id,
        "deviceId": device_id,
        "label": label,
        "requestFile": out,
        "status": "awaiting_approval",
    }))
}

pub(crate) fn cmd_device_approve(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let input = args.require("in")?.to_string();
    let out = args.require("out")?.to_string();
    let request: DeviceCredentialRequest = read_json_file(
        Path::new(&input),
        "workspace.device-credential",
        "设备凭证请求",
        MAX_SECRET_FILE_BYTES * 4,
    )?;
    if request.format != DEVICE_CREDENTIAL_REQUEST_FORMAT || request.schema != CLIENT_SCHEMA {
        return Err(cli_err(
            "workspace.device-credential",
            "设备凭证请求 format/schema 不受支持",
        ));
    }
    if request.issued_at_ms == 0 {
        return Err(cli_err(
            "workspace.device-credential",
            "设备凭证请求 issuedAtMs 非法",
        ));
    }
    rt.load_state_if_exists()?;
    let account_id = match &rt.state {
        Some(state) => state.account_id.clone(),
        None => {
            return Err(cli_err(
                CODE_STATE,
                "本地客户端状态不存在，需由持有账号根的设备执行",
            ))
        }
    };
    if request.account_id != account_id {
        return Err(cli_err(
            "workspace.forbidden",
            "设备凭证请求 accountId 与本账号不一致",
        ));
    }
    let root_secret = {
        let payload = rt.keystore_payload()?;
        payload.account_root_private_key.clone().ok_or_else(|| {
            cli_err(
                "workspace.keystore",
                "本地 keystore 不含账号根私钥，无法签发设备凭证",
            )
        })?
    };
    let root = AccountRoot::from_secret_hex(&root_secret).map_err(CliError::from_kernel)?;
    let credential = root
        .issue_credential(&DeviceCredentialParams {
            account_id: request.account_id.clone(),
            device_id: request.device_id.clone(),
            sig_public_key: request.sig_public_key.clone(),
            kex_public_key: request.kex_public_key.clone(),
            label: request.label.clone(),
            issued_at_ms: now_ms(),
            expires_at_ms: None,
        })
        .map_err(CliError::from_kernel)?;
    let approval = DeviceApproval {
        format: DEVICE_CREDENTIAL_APPROVAL_FORMAT.to_string(),
        schema: CLIENT_SCHEMA,
        account_id: request.account_id.clone(),
        account_root_public_key: root.public_key_hex(),
        credential: credential.clone(),
    };
    write_json_private(Path::new(&out), &approval)?;
    Ok(json!({
        "accountId": request.account_id,
        "deviceId": request.device_id,
        "safetyCode": credential.safety_code().map_err(CliError::from_kernel)?,
        "fingerprint": credential.fingerprint_hex().map_err(CliError::from_kernel)?,
        "approvalFile": out,
    }))
}

pub(crate) fn cmd_device_import(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let input = args.require("in")?.to_string();
    let approval: DeviceApproval = read_json_file(
        Path::new(&input),
        "workspace.device-credential",
        "设备凭证批准文件",
        MAX_SECRET_FILE_BYTES * 8,
    )?;
    if approval.format != DEVICE_CREDENTIAL_APPROVAL_FORMAT || approval.schema != CLIENT_SCHEMA {
        return Err(cli_err(
            "workspace.device-credential",
            "设备凭证批准文件 format/schema 不受支持",
        ));
    }
    rt.load_state_if_exists()?;
    let (state_account, selected_device, already_imported) = {
        let state = rt
            .state
            .as_ref()
            .ok_or_else(|| cli_err(CODE_STATE, "本地客户端状态不存在，请先 device-add-request"))?;
        let imported = state
            .devices
            .iter()
            .find(|meta| Some(meta.device_id.as_str()) == state.device_id.as_deref())
            .is_some_and(|meta| meta.credential.is_some());
        (state.account_id.clone(), state.device_id.clone(), imported)
    };
    if already_imported {
        return Err(cli_err(CODE_STATE, "本地设备凭证已导入，无需重复导入"));
    }
    if approval.account_id != state_account {
        return Err(cli_err(
            "workspace.forbidden",
            "批准文件 accountId 与本账号不一致",
        ));
    }
    let credential = approval.credential.clone();
    credential
        .verify_signature(&approval.account_root_public_key)
        .map_err(CliError::from_kernel)?;
    if credential.account_id != state_account {
        return Err(cli_err(
            "workspace.device-credential",
            "设备凭证 accountId 不匹配",
        ));
    }
    if selected_device.as_deref() != Some(credential.device_id.as_str()) {
        return Err(cli_err(
            CODE_STATE,
            "批准文件 deviceId 与本地待登记设备不一致",
        ));
    }
    let identity = rt.identity()?;
    if identity.sig_public_key() != credential.sig_public_key
        || identity.kex_public_key() != credential.kex_public_key
        || identity.label != credential.label
    {
        return Err(cli_err(
            "workspace.device-credential",
            "设备凭证公钥/标签与本地设备密钥不一致",
        ));
    }
    let view = rt.session_json(
        "POST",
        "/api/account/devices",
        Some(&json!({ "credential": credential })),
    )?;
    let credential_sha256 = credential
        .credential_sha256()
        .map_err(CliError::from_kernel)?;
    let state = rt.require_state()?;
    if let Some(meta) = state
        .devices
        .iter_mut()
        .find(|meta| meta.device_id == credential.device_id)
    {
        meta.credential_sha256 = Some(credential_sha256);
        meta.credential = Some(credential.clone());
    }
    rt.save_state()?;
    Ok(json!({
        "accountId": state_account,
        "deviceId": credential.device_id,
        "status": view["status"],
        "safetyCode": credential.safety_code().map_err(CliError::from_kernel)?,
        "fingerprint": credential.fingerprint_hex().map_err(CliError::from_kernel)?,
    }))
}

pub(crate) fn cmd_device_bundle(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let out = args.require("out")?.to_string();
    let identity = rt.identity()?;
    let meta = {
        let state = rt.require_state()?;
        state.device_meta(&identity.device_id).cloned()
    };
    let meta = meta.ok_or_else(|| cli_err(CODE_STATE, "本地设备元数据缺失"))?;
    let credential = meta
        .credential
        .clone()
        .ok_or_else(|| cli_err(CODE_STATE, "本地设备凭证缺失，请先完成设备导入/登记"))?;
    credential.validate_shape().map_err(CliError::from_kernel)?;
    let fingerprint = credential
        .fingerprint_hex()
        .map_err(CliError::from_kernel)?;
    let safety_code = credential.safety_code().map_err(CliError::from_kernel)?;
    let bundle = DeviceBundle {
        format: DEVICE_BUNDLE_FORMAT.to_string(),
        schema: CLIENT_SCHEMA,
        account_id: identity.account_id.clone(),
        device_id: identity.device_id.clone(),
        sig_public_key: identity.sig_public_key(),
        kex_public_key: identity.kex_public_key(),
        credential_sha256: credential
            .credential_sha256()
            .map_err(CliError::from_kernel)?,
        label: identity.label.clone(),
        fingerprint: fingerprint.clone(),
        safety_code: safety_code.clone(),
    };
    write_json_private(Path::new(&out), &bundle)?;
    Ok(json!({
        "accountId": bundle.account_id,
        "deviceId": bundle.device_id,
        "safetyCode": safety_code,
        "fingerprint": fingerprint,
        "qrPayload": credential.qr_payload().map_err(CliError::from_kernel)?,
        "bundleFile": out,
    }))
}

pub(crate) fn cmd_device_list(
    rt: &mut WorkspaceClient,
    _args: &ParsedArgs,
) -> Result<Value, CliError> {
    rt.session_json("GET", "/api/account/devices", None)
}

pub(crate) fn cmd_device_revoke(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let device_id = args.require("device")?.to_string();
    rt.load_state_if_exists()?;
    let local_present = rt
        .state
        .as_ref()
        .is_some_and(|state| state.device_meta(&device_id).is_some());
    let passphrase = if local_present {
        Some(rt.require_keystore_password()?)
    } else {
        None
    };
    let resp = rt.session_json(
        "POST",
        &format!("/api/account/devices/{device_id}/revoke"),
        Some(&json!({})),
    )?;
    let mut local_removed = false;
    if let Some(passphrase) = passphrase {
        let mut payload = load_keystore_payload(&rt.state_dir, &passphrase)?;
        let before = payload.devices.len();
        payload
            .devices
            .retain(|device| device.device_id != device_id);
        if payload.devices.len() != before {
            if payload.devices.is_empty() {
                remove_keystore_file(&rt.state_dir)?;
            } else {
                save_keystore_payload(&rt.state_dir, &passphrase, &payload)?;
            }
            rt.set_keystore_cached(payload);
            if let Some(state) = rt.state.as_mut() {
                state.devices.retain(|meta| meta.device_id != device_id);
                if state.device_id.as_deref() == Some(device_id.as_str()) {
                    state.device_id = state.devices.first().map(|meta| meta.device_id.clone());
                }
            }
            rt.save_state()?;
            local_removed = true;
        }
    }
    Ok(json!({
        "deviceId": resp["deviceId"],
        "status": resp["status"],
        "alreadyRevoked": resp["alreadyRevoked"],
        "affectedWorkspaces": resp["affectedWorkspaces"].clone(),
        "localRemoved": local_removed,
        "note": "已撤销设备后续请求将返回 403 workspace.device-revoked；已导出/离线持有的旧明文不可收回",
    }))
}

pub(crate) fn cmd_account_recovery_export(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let out = args.require("out")?.to_string();
    let kit_password = rt.require_kit_password()?;
    let (account_id, root_secret) = {
        let payload = rt.keystore_payload()?;
        let root_secret = payload.account_root_private_key.clone().ok_or_else(|| {
            cli_err(
                "workspace.keystore",
                "本地 keystore 不含账号根私钥，无法导出账号根恢复套件",
            )
        })?;
        (payload.account_id.clone(), root_secret)
    };
    let root = AccountRoot::from_secret_hex(&root_secret).map_err(CliError::from_kernel)?;
    let recovery_payload = AccountRootRecoveryPayload {
        format: ACCOUNT_ROOT_RECOVERY_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: account_id.clone(),
        root_public_key: root.public_key_hex(),
        root_private_key: root.secret_hex(),
        created_at_ms: now_ms().max(1),
    };
    let kit = seal_account_root_recovery_kit(&kit_password, &recovery_payload)
        .map_err(CliError::from_kernel)?;
    save_account_root_recovery_kit_file(Path::new(&out), &kit).map_err(CliError::from_kernel)?;
    Ok(json!({
        "format": kit.format,
        "schema": kit.schema,
        "accountId": kit.account_id,
        "rootPublicKey": kit.root_public_key,
        "kitFile": out,
    }))
}

pub(crate) fn cmd_account_recover(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    if rt.state_exists() || keystore_path(&rt.state_dir).exists() {
        return Err(cli_err(
            CODE_STATE_EXISTS,
            "本地状态/keystore 已存在，拒绝覆盖（新设备请用 device-add-request）",
        ));
    }
    let kit_path = args.require("kit")?.to_string();
    let kit_password = rt.require_kit_password()?;
    let passphrase = rt.require_keystore_password()?;
    let label = args.value("label").unwrap_or("default").to_string();
    let login_account_id = rt.login_account_id()?;
    let kit =
        read_account_root_recovery_kit_file(Path::new(&kit_path)).map_err(CliError::from_kernel)?;
    let recovered =
        unseal_account_root_recovery_kit(&kit, &kit_password).map_err(CliError::from_kernel)?;
    if recovered.account_id != login_account_id {
        return Err(cli_err(
            CODE_ACCOUNT_ROOT_RECOVERY,
            "账号根恢复套件 accountId 与当前登录账号不一致",
        ));
    }
    let view = rt.session_json("GET", "/api/account/root", None)?;
    if view["accountId"].as_str() != Some(recovered.account_id.as_str())
        || view["rootPublicKey"].as_str() != Some(recovered.root_public_key.as_str())
    {
        return Err(cli_err(
            CODE_ACCOUNT_ROOT_RECOVERY,
            "账号根恢复套件与服务端已登记账号根不一致（禁止静默覆盖）",
        ));
    }
    let root = AccountRoot::from_secret_hex(&recovered.root_private_key).map_err(|_| {
        cli_err(
            CODE_ACCOUNT_ROOT_RECOVERY,
            "账号根恢复套件 rootPrivateKey 非法",
        )
    })?;
    if root.public_key_hex() != recovered.root_public_key {
        return Err(cli_err(
            CODE_ACCOUNT_ROOT_RECOVERY,
            "账号根恢复套件公钥派生不符",
        ));
    }
    let device_id = new_device_id();
    let keys = DeviceKeys::generate();
    let credential = root
        .issue_credential(&DeviceCredentialParams {
            account_id: recovered.account_id.clone(),
            device_id: device_id.clone(),
            sig_public_key: keys.sig_public_key_hex(),
            kex_public_key: keys.kex_public_key_hex(),
            label: label.clone(),
            issued_at_ms: now_ms().max(1),
            expires_at_ms: None,
        })
        .map_err(CliError::from_kernel)?;
    rt.session_json(
        "POST",
        "/api/account/devices",
        Some(&json!({ "credential": credential })),
    )?;
    let credential_sha256 = credential
        .credential_sha256()
        .map_err(CliError::from_kernel)?;
    let payload = KeystorePayload {
        format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: recovered.account_id.clone(),
        account_root_private_key: Some(recovered.root_private_key.clone()),
        devices: vec![KeystoreDeviceKey {
            device_id: device_id.clone(),
            sig_private_key: keys.sig_secret_hex(),
            kex_private_key: keys.kex_secret_hex(),
            label: label.clone(),
        }],
    };
    let mut state = ClientState::new(recovered.account_id.clone());
    state.device_id = Some(device_id.clone());
    state.devices.push(LocalDeviceMeta {
        device_id: device_id.clone(),
        label: label.clone(),
        sig_public_key: keys.sig_public_key_hex(),
        kex_public_key: keys.kex_public_key_hex(),
        credential_sha256: Some(credential_sha256),
        credential: Some(credential),
    });
    if let Err(error) = save_keystore_payload(&rt.state_dir, &passphrase, &payload) {
        let _ = remove_keystore_file(&rt.state_dir);
        let _ = fs::remove_file(state_file_path(&rt.state_dir));
        return Err(error);
    }
    rt.state = Some(state);
    if let Err(error) = rt.save_state() {
        let _ = remove_keystore_file(&rt.state_dir);
        let _ = fs::remove_file(state_file_path(&rt.state_dir));
        return Err(error);
    }
    Ok(json!({
        "accountId": recovered.account_id,
        "deviceId": device_id,
        "rootPublicKey": recovered.root_public_key,
        "label": label,
    }))
}

pub(crate) fn cmd_workspace_create(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let slug = args.require("slug")?.to_string();
    let name = args.require("name")?.to_string();
    let workspace_id_arg = args.value("workspace-id").map(str::to_string);
    let recovery_out = args.require("recovery-out")?.to_string();
    let identity = rt.identity()?;
    let (account_id, credential_sha) = {
        let state = rt.require_state()?;
        let meta = state
            .device_meta(&identity.device_id)
            .cloned()
            .ok_or_else(|| cli_err(CODE_STATE, "本地设备元数据缺失"))?;
        let sha = meta
            .credential_sha256
            .ok_or_else(|| cli_err(CODE_STATE, "本地设备尚未完成凭证导入/登记"))?;
        (state.account_id.clone(), sha)
    };
    ensure_login_account(rt, &account_id)?;
    let mut body = json!({ "slug": slug, "name": name });
    let ws_for_sig = match &workspace_id_arg {
        Some(id) => {
            body["workspaceId"] = json!(id);
            id.clone()
        }
        None => String::new(),
    };
    let record = rt.signed_json("POST", "/api/workspaces", Some(&body), &ws_for_sig, &[])?;
    let workspace_id = record["id"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| cli_err("workspace.directory", "创建响应缺少工作区 id"))?
        .to_string();
    let material = build_workspace_init_material(&WorkspaceInitInput {
        workspace_id: &workspace_id,
        account_id: &account_id,
        device_id: &identity.device_id,
        sig_secret_hex: &identity.sig_secret_hex(),
        kex_public_key_hex: &identity.kex_public_key(),
        credential_sha256: &credential_sha,
    })
    .map_err(CliError::from_kernel)?;
    let codes_file = RecoveryCodesFile {
        format: RECOVERY_CODES_FILE_FORMAT.to_string(),
        schema: CLIENT_SCHEMA,
        workspace_id: workspace_id.clone(),
        recovery_version: 1,
        recovery_code: material.recovery_codes.recovery_code.clone(),
        keeper_code: material.recovery_codes.keeper_code.clone(),
    };
    write_json_private(Path::new(&recovery_out), &codes_file)?;
    let init = rt.signed_json(
        "POST",
        &format!("/api/workspaces/{workspace_id}/initialize"),
        Some(&json!({
            "directory": material.directory,
            "envelope": material.envelope,
            "recoveryPackage": material.recovery_package,
        })),
        &workspace_id,
        &[],
    );
    let init = match init {
        Ok(value) => value,
        Err(error) => {
            let _ = fs::remove_file(&recovery_out);
            return Err(error);
        }
    };
    let directory_sha = material.directory_sha256;
    let commitment = material.key_commitment;
    let state = rt.require_state()?;
    state.set_head(&workspace_id, 1, &directory_sha);
    let entry = state.workspace(&workspace_id);
    entry.role = Some("workspace_owner".to_string());
    entry
        .verified_commitments
        .insert("1".to_string(), commitment.clone());
    entry.ready_epochs = vec![1];
    entry.latest_recovery_version = Some(1);
    rt.save_state()?;
    Ok(json!({
        "workspaceId": workspace_id,
        "slug": record["slug"],
        "name": record["name"],
        "vaultMode": record["vaultMode"],
        "directoryVersion": init["directoryVersion"],
        "keyEpoch": init["keyEpoch"],
        "keyCommitment": commitment,
        "recoveryVersion": init["recoveryVersion"],
        "recoveryCodesFile": recovery_out,
        "note": "恢复码/保管人码仅写入该 0600 文件（stdout 不回显），请离线保管",
    }))
}

/// 初始化既有 `workspace_e2ee` 空壳（如安装向导创建的默认工作区；ADR 0110 §4.3）。
/// 与 `workspace-create` 共用初始化材料/状态更新逻辑，但不创建新工作区；恢复码仅写入 0600 文件。
pub(crate) fn cmd_workspace_init(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let recovery_out = args.require("recovery-out")?.to_string();
    let identity = rt.identity()?;
    let (account_id, credential_sha) = {
        let state = rt.require_state()?;
        let meta = state
            .device_meta(&identity.device_id)
            .cloned()
            .ok_or_else(|| cli_err(CODE_STATE, "本地设备元数据缺失"))?;
        let sha = meta
            .credential_sha256
            .ok_or_else(|| cli_err(CODE_STATE, "本地设备尚未完成凭证导入/登记"))?;
        (state.account_id.clone(), sha)
    };
    ensure_login_account(rt, &account_id)?;
    let detail = rt.session_json("GET", &format!("/api/workspaces/{workspace_id}"), None)?;
    let info = detail.get("workspace").cloned().unwrap_or(Value::Null);
    if info["directoryVersion"].as_u64().unwrap_or(1) != 0 {
        return Err(cli_err(
            "workspace.directory",
            "工作区已初始化，拒绝重复初始化",
        ));
    }
    if detail["role"].as_str() != Some("workspace_owner") {
        return Err(cli_err(
            "workspace.forbidden",
            "仅工作区 Owner 可执行初始化",
        ));
    }
    let material = build_workspace_init_material(&WorkspaceInitInput {
        workspace_id: &workspace_id,
        account_id: &account_id,
        device_id: &identity.device_id,
        sig_secret_hex: &identity.sig_secret_hex(),
        kex_public_key_hex: &identity.kex_public_key(),
        credential_sha256: &credential_sha,
    })
    .map_err(CliError::from_kernel)?;
    let codes_file = RecoveryCodesFile {
        format: RECOVERY_CODES_FILE_FORMAT.to_string(),
        schema: CLIENT_SCHEMA,
        workspace_id: workspace_id.clone(),
        recovery_version: 1,
        recovery_code: material.recovery_codes.recovery_code.clone(),
        keeper_code: material.recovery_codes.keeper_code.clone(),
    };
    write_json_private(Path::new(&recovery_out), &codes_file)?;
    let init = rt.signed_json(
        "POST",
        &format!("/api/workspaces/{workspace_id}/initialize"),
        Some(&json!({
            "directory": material.directory,
            "envelope": material.envelope,
            "recoveryPackage": material.recovery_package,
        })),
        &workspace_id,
        &[],
    );
    let init = match init {
        Ok(value) => value,
        Err(error) => {
            let _ = fs::remove_file(&recovery_out);
            return Err(error);
        }
    };
    let directory_sha = material.directory_sha256;
    let commitment = material.key_commitment;
    let state = rt.require_state()?;
    state.set_head(&workspace_id, 1, &directory_sha);
    let entry = state.workspace(&workspace_id);
    entry.role = Some("workspace_owner".to_string());
    entry
        .verified_commitments
        .insert("1".to_string(), commitment.clone());
    entry.ready_epochs = vec![1];
    entry.latest_recovery_version = Some(1);
    rt.save_state()?;
    Ok(json!({
        "workspaceId": workspace_id,
        "slug": info["slug"],
        "name": info["name"],
        "vaultMode": info["vaultMode"],
        "directoryVersion": init["directoryVersion"],
        "keyEpoch": init["keyEpoch"],
        "keyCommitment": commitment,
        "recoveryVersion": init["recoveryVersion"],
        "recoveryCodesFile": recovery_out,
        "note": "默认空壳已初始化；恢复码/保管人码仅写入该 0600 文件（stdout 不回显），请离线保管",
    }))
}

pub(crate) fn cmd_workspace_list(
    rt: &mut WorkspaceClient,
    _args: &ParsedArgs,
) -> Result<Value, CliError> {
    rt.session_json("GET", "/api/workspaces", None)
}

pub(crate) fn cmd_workspace_show(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let (head, head_sha) = sync_directory(rt, &workspace_id)?;
    let detail = rt.session_json("GET", &format!("/api/workspaces/{workspace_id}"), None)?;
    let state_entry = rt
        .state
        .as_ref()
        .and_then(|state| state.workspaces.get(&workspace_id))
        .cloned();
    Ok(json!({
        "workspaceId": workspace_id,
        "detail": detail,
        "verifiedDirectory": {
            "version": head.version,
            "sha256": head_sha,
            "keyEpoch": head.key_epoch,
            "rotationState": head.rotation_state,
            "memberCount": head.members.len(),
            "activeDevices": head.active_device_ids().len(),
        },
        "local": state_entry,
    }))
}

pub(crate) fn load_recovery_codes_file(
    workspace_id: &str,
    path: &str,
) -> Result<RecoveryCodes, CliError> {
    let file: RecoveryCodesFile = read_json_file(
        Path::new(path),
        CODE_STATE,
        "恢复码文件",
        MAX_SECRET_FILE_BYTES * 4,
    )?;
    file.validate(workspace_id)
}

fn rotation_summary(workspace_id: &str, outcome: &RotationOutcome) -> Value {
    json!({
        "workspaceId": workspace_id,
        "pendingDirectoryVersion": outcome.pending_version,
        "directoryVersion": outcome.final_version,
        "directorySha256": outcome.final_sha256,
        "newKeyEpoch": outcome.new_epoch,
        "recoveryVersion": outcome.recovery_version,
        "addedMembers": outcome.added_members,
        "removedMembers": outcome.removed_members,
    })
}

fn validate_device_bundle_for_workspace_add(bundle: &DeviceBundle) -> Result<String, CliError> {
    hivepost_workspace_core::validate_device_bundle_fields(
        &hivepost_workspace_core::DeviceBundleFields {
            format: &bundle.format,
            schema: bundle.schema,
            account_id: &bundle.account_id,
            device_id: &bundle.device_id,
            sig_public_key: &bundle.sig_public_key,
            kex_public_key: &bundle.kex_public_key,
            credential_sha256: &bundle.credential_sha256,
            fingerprint: &bundle.fingerprint,
            safety_code: &bundle.safety_code,
        },
    )
    .map_err(CliError::from_kernel)
}

fn load_device_bundle_file(path: &str) -> Result<DeviceBundle, CliError> {
    read_json_file(
        Path::new(path),
        "workspace.device-credential",
        "设备目录包",
        MAX_SECRET_FILE_BYTES * 8,
    )
}

impl WorkspaceClient {
    /// 将已有成员的已批准新设备加入工作区目录（复用既有 `PUT /directory` /
    /// `POST /envelopes` / `PUT /recovery-package`，不新增后端路由）。
    ///
    /// - 默认 steady 路径：仅向新设备发放**当前 epoch** 信封、不要求恢复码、
    ///   不自动授予历史 epoch（旧 epoch 对象对新设备保持 `workspace.history-denied`）；
    /// - `rotate_from_now=true`：必须提供恢复码，走 pending→steady 轮换并更新恢复包
    ///   版本（与 `workspace-rotate` / `invite-approve` 的 `from_now` 一致），新设备只
    ///   获得新 epoch 信封。
    pub fn add_device_to_workspace(
        &mut self,
        workspace_id: &str,
        bundle: &DeviceBundle,
        approve_safety_code: &str,
        rotate_from_now: bool,
        recovery_codes: Option<&RecoveryCodes>,
    ) -> Result<Value, CliError> {
        let safety_code = validate_device_bundle_for_workspace_add(bundle)?;
        validate_code_confirmation(&safety_code, approve_safety_code, "新增设备")?;
        let identity = self.identity()?;
        let (head, head_sha) = sync_directory(self, workspace_id)?;
        if head.rotation_state != "steady" {
            return Err(cli_err(
                "workspace.rotation-pending",
                "工作区已处于轮换 pending 状态，禁止新增设备",
            ));
        }
        let state_snapshot = self.state.clone();
        let (role, _) = require_actor_device(&head, &identity, state_snapshot.as_ref())?;
        require_owner_admin_role(&role)?;
        let Some(member) = head
            .members
            .iter()
            .find(|member| member.account_id == bundle.account_id)
        else {
            return Err(cli_err(
                "workspace.forbidden",
                "目标账号不是工作区 active 成员",
            ));
        };
        if head.device_entry(&bundle.device_id).is_some() {
            return Err(cli_err(
                "workspace.device-credential",
                "该设备已存在于工作区目录",
            ));
        }
        if member.devices.len() >= crate::workspace_vault::directory::MAX_DEVICES_PER_MEMBER {
            return Err(cli_err("workspace.directory", "单账号设备数超过 16 上限"));
        }
        let new_members: Vec<DirectoryMember> = head
            .members
            .iter()
            .map(|member| {
                let mut cloned = member.clone();
                if member.account_id == bundle.account_id {
                    cloned.devices.push(DirectoryDevice {
                        device_id: bundle.device_id.clone(),
                        sig_public_key: bundle.sig_public_key.clone(),
                        kex_public_key: bundle.kex_public_key.clone(),
                        credential_sha256: bundle.credential_sha256.clone(),
                    });
                }
                cloned
            })
            .collect();
        if rotate_from_now {
            let Some(codes) = recovery_codes else {
                return Err(cli_err(
                    "workspace.recovery",
                    "rotate_from_now=true 需要恢复码输入",
                ));
            };
            let outcome = rotate_workspace(
                self,
                workspace_id,
                &head,
                &head_sha,
                new_members,
                "explicit_rotate",
                None,
                codes,
            )?;
            let mut summary = rotation_summary(workspace_id, &outcome);
            summary["accountId"] = json!(bundle.account_id);
            summary["deviceId"] = json!(bundle.device_id);
            summary["safetyCodeVerified"] = json!(true);
            summary["mode"] = json!("rotate_from_now");
            summary["historyScope"] = json!("from_now");
            summary["envelopeEpochs"] = json!([outcome.new_epoch]);
            summary["rotationState"] = json!("steady");
            return Ok(summary);
        }
        // 默认 steady 路径：先确认当前设备可解当前 epoch WK，再提交目录与信封。
        let envelopes = fetch_my_envelopes(self, workspace_id, &identity)?;
        let wk = load_wk_for_epoch(&head, &identity, &envelopes, head.key_epoch)?;
        let new_directory = build_signed_directory(
            workspace_id,
            head.version + 1,
            Some(head_sha),
            head.key_epoch,
            "steady",
            None,
            new_members,
            &identity,
        )?;
        let report = self.signed_json(
            "PUT",
            &format!("/api/workspaces/{workspace_id}/directory"),
            Some(&json!({ "directory": new_directory })),
            workspace_id,
            &[],
        )?;
        if report["rotationState"].as_str() != Some("steady") {
            return Err(cli_err("workspace.directory", "服务端未接受 steady 目录"));
        }
        let final_sha = new_directory
            .directory_sha256()
            .map_err(CliError::from_kernel)?;
        let envelope = seal_envelope_to(
            workspace_id,
            &bundle.account_id,
            &bundle.device_id,
            &bundle.kex_public_key,
            head.key_epoch,
            &wk,
            &identity,
        )?;
        let _ = self.signed_json(
            "POST",
            &format!("/api/workspaces/{workspace_id}/envelopes"),
            Some(&json!({ "envelope": envelope })),
            workspace_id,
            &[],
        )?;
        let state = self.require_state()?;
        state.set_head(workspace_id, new_directory.version, &final_sha);
        state.workspace(workspace_id).role = Some(role);
        self.save_state()?;
        Ok(json!({
            "workspaceId": workspace_id,
            "accountId": bundle.account_id,
            "deviceId": bundle.device_id,
            "safetyCodeVerified": true,
            "mode": "steady_current_epoch",
            "historyScope": "current_epoch_only",
            "directoryVersion": report["version"].as_u64().unwrap_or(new_directory.version),
            "directorySha256": final_sha,
            "keyEpoch": report["keyEpoch"].as_u64().unwrap_or(head.key_epoch),
            "rotationState": report["rotationState"].as_str().unwrap_or("steady"),
            "envelopeEpochs": [head.key_epoch],
        }))
    }

    /// 从工作区目录移除指定设备并强制轮换（含恢复包新版本，需要恢复码）。
    pub fn remove_device_from_workspace(
        &mut self,
        workspace_id: &str,
        device_id: &str,
        recovery_codes: &RecoveryCodes,
    ) -> Result<Value, CliError> {
        validate_device_id(device_id, "deviceId", "workspace.directory")
            .map_err(CliError::from_kernel)?;
        let identity = self.identity()?;
        let (head, head_sha) = sync_directory(self, workspace_id)?;
        if head.rotation_state != "steady" {
            return Err(cli_err(
                "workspace.rotation-pending",
                "工作区已处于轮换 pending 状态，禁止移除设备",
            ));
        }
        let state_snapshot = self.state.clone();
        let (role, _) = require_actor_device(&head, &identity, state_snapshot.as_ref())?;
        require_owner_admin_role(&role)?;
        if device_id == identity.device_id {
            return Err(cli_err(
                "workspace.directory",
                "不能移除当前签名设备，请由其他 Owner/Admin 设备执行",
            ));
        }
        let Some((removed_account, removed_role)) = head
            .device_entry(device_id)
            .map(|(member, _)| (member.account_id.clone(), member.role.clone()))
        else {
            return Err(cli_err(
                "workspace.device-credential",
                "设备不在工作区目录中",
            ));
        };
        let new_members: Vec<DirectoryMember> = head
            .members
            .iter()
            .map(|member| {
                let mut cloned = member.clone();
                cloned
                    .devices
                    .retain(|device| device.device_id != device_id);
                cloned
            })
            .collect();
        let outcome = rotate_workspace(
            self,
            workspace_id,
            &head,
            &head_sha,
            new_members,
            "device_revoked",
            None,
            recovery_codes,
        )?;
        let mut summary = rotation_summary(workspace_id, &outcome);
        summary["removedDeviceId"] = json!(device_id);
        summary["removedDeviceAccountId"] = json!(removed_account);
        summary["removedDeviceRole"] = json!(removed_role);
        summary["reason"] = json!("device_revoked");
        summary["rotationState"] = json!("steady");
        Ok(summary)
    }

    /// 修改既有成员角色（steady 目录更新；不轮换密钥/不改历史访问；服务端校验
    /// last-owner 与签名者 Owner/Admin）。
    pub fn set_member_role(
        &mut self,
        workspace_id: &str,
        member_account_id: &str,
        new_role: &str,
    ) -> Result<Value, CliError> {
        validate_account_id(member_account_id, "memberAccountId", "workspace.directory")
            .map_err(CliError::from_kernel)?;
        if !WORKSPACE_ROLES.contains(&new_role) {
            return Err(cli_err("workspace.directory", "成员角色不受支持"));
        }
        let identity = self.identity()?;
        let (head, head_sha) = sync_directory(self, workspace_id)?;
        if head.rotation_state != "steady" {
            return Err(cli_err(
                "workspace.rotation-pending",
                "工作区已处于轮换 pending 状态，禁止修改成员角色",
            ));
        }
        let state_snapshot = self.state.clone();
        let (role, _) = require_actor_device(&head, &identity, state_snapshot.as_ref())?;
        require_owner_admin_role(&role)?;
        let Some(member) = head
            .members
            .iter()
            .find(|member| member.account_id == member_account_id)
        else {
            return Err(cli_err(
                "workspace.forbidden",
                "目标账号不是工作区 active 成员",
            ));
        };
        let previous_role = member.role.clone();
        if previous_role == new_role {
            return Ok(json!({
                "workspaceId": workspace_id,
                "memberAccountId": member_account_id,
                "previousRole": previous_role,
                "role": new_role,
                "changed": false,
                "directoryVersion": head.version,
                "directorySha256": head_sha,
                "keyEpoch": head.key_epoch,
                "rotationState": head.rotation_state,
            }));
        }
        let new_members: Vec<DirectoryMember> = head
            .members
            .iter()
            .map(|member| {
                let mut cloned = member.clone();
                if member.account_id == member_account_id {
                    cloned.role = new_role.to_string();
                }
                cloned
            })
            .collect();
        let new_directory = build_signed_directory(
            workspace_id,
            head.version + 1,
            Some(head_sha),
            head.key_epoch,
            "steady",
            None,
            new_members,
            &identity,
        )?;
        let report = self.signed_json(
            "PUT",
            &format!("/api/workspaces/{workspace_id}/directory"),
            Some(&json!({ "directory": new_directory })),
            workspace_id,
            &[],
        )?;
        let final_sha = new_directory
            .directory_sha256()
            .map_err(CliError::from_kernel)?;
        let state = self.require_state()?;
        state.set_head(workspace_id, new_directory.version, &final_sha);
        if member_account_id == identity.account_id.as_str() {
            state.workspace(workspace_id).role = Some(new_role.to_string());
        } else {
            state.workspace(workspace_id).role = Some(role);
        }
        self.save_state()?;
        Ok(json!({
            "workspaceId": workspace_id,
            "memberAccountId": member_account_id,
            "previousRole": previous_role,
            "role": new_role,
            "changed": true,
            "directoryVersion": report["version"].as_u64().unwrap_or(new_directory.version),
            "directorySha256": final_sha,
            "keyEpoch": report["keyEpoch"].as_u64().unwrap_or(head.key_epoch),
            "rotationState": report["rotationState"].as_str().unwrap_or("steady"),
            "signerDeviceId": identity.device_id,
        }))
    }
}

pub(crate) fn cmd_device_add_to_workspace(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let approve_code = args.require("approve-safety-code")?.to_string();
    let rotate_from_now = args.has_flag("rotate-from-now");
    let bundle = match args.value("bundle") {
        Some(path) => load_device_bundle_file(path)?,
        None => rt
            .take_inline_bundle()
            .ok_or_else(|| CliError::usage("缺少必填参数 --bundle"))?,
    };
    let codes = if rotate_from_now {
        if let Some(recovery_file) = args.value("recovery-file") {
            Some(load_recovery_codes_file(&workspace_id, recovery_file)?)
        } else if let Some(codes) = rt.take_inline_recovery() {
            Some(codes)
        } else {
            return Err(cli_err(
                "workspace.recovery",
                "rotate-from-now 需要 --recovery-file 提供恢复码",
            ));
        }
    } else {
        if args.value("recovery-file").is_some() || rt.inline_recovery.is_some() {
            rt.take_inline_recovery();
            return Err(CliError::usage("--recovery-file 仅用于 --rotate-from-now"));
        }
        None
    };
    rt.add_device_to_workspace(
        &workspace_id,
        &bundle,
        &approve_code,
        rotate_from_now,
        codes.as_ref(),
    )
}

pub(crate) fn cmd_device_remove_from_workspace(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let device_id = args.require("device")?.to_string();
    let codes = resolve_recovery_codes(rt, &workspace_id, args, true)?.expect("recovery codes");
    rt.remove_device_from_workspace(&workspace_id, &device_id, &codes)
}

pub(crate) fn cmd_member_set_role(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let member_account = args.require("member")?.to_string();
    let role = args.require("role")?.to_string();
    rt.set_member_role(&workspace_id, &member_account, &role)
}

/// 解析恢复码输入：优先显式文件（CLI 或主进程对话框路径），否则取桌面门面设置的一次性内联码。
pub(crate) fn resolve_recovery_codes(
    rt: &mut WorkspaceClient,
    workspace_id: &str,
    args: &ParsedArgs,
    required: bool,
) -> Result<Option<RecoveryCodes>, CliError> {
    if let Some(path) = args.value("recovery-file") {
        return Ok(Some(load_recovery_codes_file(workspace_id, path)?));
    }
    if let Some(codes) = rt.take_inline_recovery() {
        return Ok(Some(codes));
    }
    if required {
        return Err(CliError::usage("缺少必填参数 --recovery-file"));
    }
    Ok(None)
}

pub(crate) fn cmd_workspace_rotate(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let codes = resolve_recovery_codes(rt, &workspace_id, args, true)?.expect("recovery codes");
    let (head, head_sha) = sync_directory(rt, &workspace_id)?;
    let outcome = rotate_workspace(
        rt,
        &workspace_id,
        &head,
        &head_sha,
        head.members.clone(),
        "explicit_rotate",
        None,
        &codes,
    )?;
    Ok(rotation_summary(&workspace_id, &outcome))
}

pub(crate) fn cmd_member_remove(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let member_account = args.require("member")?.to_string();
    let codes = resolve_recovery_codes(rt, &workspace_id, args, true)?.expect("recovery codes");
    let (head, head_sha) = sync_directory(rt, &workspace_id)?;
    if head.rotation_state != "steady" {
        return Err(cli_err(
            "workspace.rotation-pending",
            "工作区已处于轮换 pending 状态",
        ));
    }
    if !head
        .members
        .iter()
        .any(|member| member.account_id == member_account)
    {
        return Err(cli_err(
            "workspace.forbidden",
            "目标账号不是工作区 active 成员",
        ));
    }
    let new_members: Vec<DirectoryMember> = head
        .members
        .iter()
        .filter(|member| member.account_id != member_account)
        .cloned()
        .collect();
    let outcome = rotate_workspace(
        rt,
        &workspace_id,
        &head,
        &head_sha,
        new_members,
        "member_removed",
        Some(&member_account),
        &codes,
    )?;
    let mut summary = rotation_summary(&workspace_id, &outcome);
    summary["note"] =
        json!("被移除成员/设备后续请求将被拒绝；已导出或离线持有的旧 epoch 明文不可收回");
    Ok(summary)
}

pub(crate) fn cmd_invite_create(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let invitee = args.require("invitee")?.to_string();
    let role = args.require("role")?.to_string();
    let history_scope = args
        .value("history-scope")
        .unwrap_or("from_now")
        .to_string();
    if !WORKSPACE_ROLES.contains(&role.as_str()) {
        return Err(cli_err("workspace.directory", "邀请角色非法"));
    }
    if !matches!(history_scope.as_str(), "from_now" | "full") {
        return Err(cli_err(
            "workspace.directory",
            "historyScope 仅支持 from_now/full",
        ));
    }
    let mut body = json!({
        "inviteeAccountId": invitee,
        "role": role,
        "historyScope": history_scope,
    });
    if history_scope == "full" {
        body["grantHistory"] = json!(true);
    }
    if let Some(raw) = args.value("expires-in-secs") {
        let value: u64 = raw
            .parse()
            .map_err(|_| CliError::usage("--expires-in-secs 必须为整数"))?;
        body["expiresInSecs"] = json!(value);
    }
    rt.signed_json(
        "POST",
        &format!("/api/workspaces/{workspace_id}/invitations"),
        Some(&body),
        &workspace_id,
        &[],
    )
}

pub(crate) fn cmd_invite_list(
    rt: &mut WorkspaceClient,
    _args: &ParsedArgs,
) -> Result<Value, CliError> {
    rt.session_json("GET", "/api/invitations", None)
}

pub(crate) fn cmd_invite_list_workspace(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?;
    rt.session_json(
        "GET",
        &format!("/api/workspaces/{workspace_id}/invitations"),
        None,
    )
}

pub(crate) fn cmd_invite_revoke(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let invitation_id = args.require("invitation")?.to_string();
    rt.signed_json(
        "POST",
        &format!("/api/workspaces/{workspace_id}/invitations/{invitation_id}/revoke"),
        Some(&json!({})),
        &workspace_id,
        &[],
    )
}

pub(crate) fn device_fingerprint_from_core(
    account_id: &str,
    device_id: &str,
    sig_public_key: &str,
    kex_public_key: &str,
    credential_sha256: &str,
) -> Result<String, CliError> {
    hivepost_workspace_core::device_fingerprint_hex(
        account_id,
        device_id,
        sig_public_key,
        kex_public_key,
        credential_sha256,
    )
    .map_err(CliError::from_kernel)
}

pub(crate) fn cmd_invite_approve(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let invitation_id = args.require("invitation")?.to_string();
    let approved_code = args.require("approve-safety-code")?.to_string();
    if !rt.desktop_mode && args.value("recovery-file").is_none() {
        return Err(CliError::usage("缺少必填参数 --recovery-file"));
    }
    let bundle: DeviceBundle = match args.value("bundle") {
        Some(bundle_file) => read_json_file(
            Path::new(bundle_file),
            "workspace.device-credential",
            "设备目录包",
            MAX_SECRET_FILE_BYTES * 8,
        )?,
        None => rt
            .take_inline_bundle()
            .ok_or_else(|| CliError::usage("缺少必填参数 --bundle"))?,
    };
    if bundle.format != DEVICE_BUNDLE_FORMAT || bundle.schema != CLIENT_SCHEMA {
        return Err(cli_err(
            "workspace.device-credential",
            "设备目录包 format/schema 不受支持",
        ));
    }
    validate_account_id(
        &bundle.account_id,
        "accountId",
        "workspace.device-credential",
    )
    .map_err(CliError::from_kernel)?;
    validate_device_id(&bundle.device_id, "deviceId", "workspace.device-credential")
        .map_err(CliError::from_kernel)?;
    validate_ed25519_public_hex(
        &bundle.sig_public_key,
        "sigPublicKey",
        "workspace.device-credential",
    )
    .map_err(CliError::from_kernel)?;
    validate_x25519_public_hex(
        &bundle.kex_public_key,
        "kexPublicKey",
        "workspace.device-credential",
    )
    .map_err(CliError::from_kernel)?;
    if !is_lower_hex_exact(&bundle.credential_sha256, 32) {
        return Err(cli_err(
            "workspace.device-credential",
            "设备目录包 credentialSha256 非法",
        ));
    }
    let fingerprint = device_fingerprint_from_core(
        &bundle.account_id,
        &bundle.device_id,
        &bundle.sig_public_key,
        &bundle.kex_public_key,
        &bundle.credential_sha256,
    )?;
    let safety_code = safety_code_from_fingerprint(&fingerprint);
    if bundle.fingerprint != fingerprint || bundle.safety_code != safety_code {
        return Err(cli_err(
            "workspace.device-credential",
            "设备目录包指纹/安全码自洽校验失败",
        ));
    }
    validate_code_confirmation(&safety_code, &approved_code, "受邀设备")?;
    let invitations = rt.session_json(
        "GET",
        &format!("/api/workspaces/{workspace_id}/invitations"),
        None,
    )?;
    let invitation = invitations["invitations"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|item| item["id"].as_str() == Some(invitation_id.as_str()))
        })
        .cloned()
        .ok_or_else(|| cli_err("workspace.forbidden", "邀请不存在"))?;
    if invitation["status"].as_str() != Some("pending") {
        return Err(cli_err(
            "workspace.invite-pending",
            "邀请不处于 pending 状态",
        ));
    }
    if invitation["inviteeAccountId"].as_str() != Some(bundle.account_id.as_str()) {
        return Err(cli_err(
            "workspace.forbidden",
            "设备目录包 accountId 与邀请被邀请人不一致",
        ));
    }
    let invite_role = invitation["role"].as_str().unwrap_or_default().to_string();
    let history_scope = invitation["historyScope"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    // from_now 轮换需要恢复码重建恢复包版本；full 在 CLI 保持原有恢复码文件必填校验，
    // 桌面门面（desktop_mode）允许 full 不提供恢复码。
    let mut recovery_codes_for_from_now: Option<RecoveryCodes> = None;
    if history_scope == "from_now" {
        if rt.desktop_mode && args.value("recovery-file").is_none() && rt.inline_recovery.is_none()
        {
            return Err(cli_err(
                "workspace.recovery",
                "邀请 from_now 需要恢复码输入",
            ));
        }
        recovery_codes_for_from_now =
            Some(resolve_recovery_codes(rt, &workspace_id, args, true)?.expect("recovery codes"));
    } else if !rt.desktop_mode {
        let path = args.require("recovery-file")?;
        recovery_codes_for_from_now = Some(load_recovery_codes_file(&workspace_id, path)?);
    }
    let (head, head_sha) = sync_directory(rt, &workspace_id)?;
    if head.rotation_state != "steady" {
        return Err(cli_err(
            "workspace.rotation-pending",
            "工作区已处于轮换 pending 状态",
        ));
    }
    if head
        .members
        .iter()
        .any(|member| member.account_id == bundle.account_id)
    {
        return Err(cli_err("workspace.forbidden", "该账号已是工作区成员"));
    }
    if head.device_entry(&bundle.device_id).is_some() {
        return Err(cli_err(
            "workspace.device-credential",
            "该设备已存在于工作区目录",
        ));
    }
    let mut new_members = head.members.clone();
    new_members.push(DirectoryMember {
        member_id: bundle.account_id.clone(),
        account_id: bundle.account_id.clone(),
        role: invite_role.clone(),
        status: "active".to_string(),
        devices: vec![DirectoryDevice {
            device_id: bundle.device_id.clone(),
            sig_public_key: bundle.sig_public_key.clone(),
            kex_public_key: bundle.kex_public_key.clone(),
            credential_sha256: bundle.credential_sha256.clone(),
        }],
    });
    if history_scope == "from_now" {
        let codes = recovery_codes_for_from_now
            .as_ref()
            .expect("from_now recovery codes");
        let outcome = rotate_workspace(
            rt,
            &workspace_id,
            &head,
            &head_sha,
            new_members,
            "invite_from_now",
            None,
            codes,
        )?;
        let mut summary = rotation_summary(&workspace_id, &outcome);
        summary["invitationId"] = json!(invitation_id);
        summary["inviteeAccountId"] = json!(bundle.account_id);
        summary["historyScope"] = json!(history_scope);
        summary["role"] = json!(invite_role);
        summary["invitationStatus"] = json!("pending");
        summary["safetyCodeVerified"] = json!(true);
        summary["next"] = json!("被邀请账号执行 invite-accept 完成接受");
        return Ok(summary);
    }
    if history_scope != "full" {
        return Err(cli_err("workspace.directory", "邀请 historyScope 不受支持"));
    }
    let identity = rt.identity()?;
    let state_snapshot = rt.state.clone();
    let (role, _credential_sha) = require_actor_device(&head, &identity, state_snapshot.as_ref())?;
    require_owner_admin_role(&role)?;
    let new_directory = build_signed_directory(
        &workspace_id,
        head.version + 1,
        Some(head_sha.clone()),
        head.key_epoch,
        "steady",
        None,
        new_members,
        &identity,
    )?;
    let report = rt.signed_json(
        "PUT",
        &format!("/api/workspaces/{workspace_id}/directory"),
        Some(&json!({ "directory": new_directory })),
        &workspace_id,
        &[],
    )?;
    let final_sha = new_directory
        .directory_sha256()
        .map_err(CliError::from_kernel)?;
    let envelopes = fetch_my_envelopes(rt, &workspace_id, &identity)?;
    let epochs: Vec<u64> = (1..=head.key_epoch).collect();
    let wks = unseal_epochs(&new_directory, &identity, &envelopes, &epochs)?;
    for (epoch, wk) in &wks {
        let envelope = seal_envelope_to(
            &workspace_id,
            &bundle.account_id,
            &bundle.device_id,
            &bundle.kex_public_key,
            *epoch,
            wk,
            &identity,
        )?;
        let _ = rt.signed_json(
            "POST",
            &format!("/api/workspaces/{workspace_id}/envelopes"),
            Some(&json!({ "envelope": envelope })),
            &workspace_id,
            &[],
        )?;
    }
    let state = rt.require_state()?;
    state.set_head(&workspace_id, new_directory.version, &final_sha);
    let entry = state.workspace(&workspace_id);
    entry.role = Some(role);
    let recovery_version = entry.latest_recovery_version;
    rt.save_state()?;
    Ok(json!({
        "workspaceId": workspace_id,
        "invitationId": invitation_id,
        "inviteeAccountId": bundle.account_id,
        "historyScope": history_scope,
        "role": invite_role,
        "invitationStatus": "pending",
        "safetyCodeVerified": true,
        "directoryVersion": report["version"],
        "keyEpoch": report["keyEpoch"],
        "envelopeEpochs": epochs,
        "recoveryVersion": recovery_version,
        "next": "被邀请账号执行 invite-accept 完成接受",
    }))
}

pub(crate) fn cmd_invite_accept(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let invitation_id = args.require("invitation")?.to_string();
    let identity = rt.identity()?;
    let account_id = identity.account_id.clone();
    ensure_login_account(rt, &account_id)?;
    let view = rt.signed_json(
        "POST",
        &format!("/api/workspaces/{workspace_id}/invitations/{invitation_id}/accept"),
        Some(&json!({})),
        &workspace_id,
        &[],
    )?;
    if view["status"].as_str() != Some("accepted") {
        return Err(cli_err(
            "workspace.invite-pending",
            "邀请未进入 accepted 状态",
        ));
    }
    let role = view["role"].as_str().unwrap_or_default().to_string();
    let history_scope = view["historyScope"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let invited_key_epoch = view["invitedKeyEpoch"].as_u64().unwrap_or(0);
    let (head, head_sha) = fetch_verified_chain(rt, &workspace_id, None)?;
    let (actor_role, _credential_sha) = require_actor_device(&head, &identity, rt.state.as_ref())?;
    if actor_role != role {
        return Err(cli_err("workspace.directory", "目录角色与邀请不一致"));
    }
    if !WORKSPACE_ROLES.contains(&actor_role.as_str()) {
        return Err(cli_err("workspace.directory", "目录成员角色非法"));
    }
    let envelopes = fetch_my_envelopes(rt, &workspace_id, &identity)?;
    let mut ready_epochs: Vec<u64> = Vec::new();
    let mut commitments: BTreeMap<String, String> = BTreeMap::new();
    let mut wks: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    match history_scope.as_str() {
        "from_now" => {
            for envelope in &envelopes {
                if envelope.key_epoch <= invited_key_epoch {
                    return Err(cli_err(
                        "workspace.history-denied",
                        "from_now 新成员不得持有旧 epoch 信封",
                    ));
                }
            }
            let envelope = envelopes
                .iter()
                .find(|envelope| envelope.key_epoch == head.key_epoch)
                .ok_or_else(|| cli_err("workspace.key-unavailable", "缺少当前 epoch 的信封"))?;
            let wk = open_envelope_for_device(envelope, &head, &identity, head.key_epoch)?;
            commitments.insert(
                head.key_epoch.to_string(),
                workspace_key_commitment(&wk, &workspace_id, head.key_epoch),
            );
            ready_epochs.push(head.key_epoch);
            wks.insert(head.key_epoch, wk);
        }
        "full" => {
            for epoch in 1..=head.key_epoch {
                let envelope = envelopes
                    .iter()
                    .find(|envelope| envelope.key_epoch == epoch)
                    .ok_or_else(|| {
                        cli_err(
                            "workspace.history-denied",
                            format!("缺少 epoch {epoch} 的信封"),
                        )
                    })?;
                let wk = open_envelope_for_device(envelope, &head, &identity, epoch)?;
                commitments.insert(
                    epoch.to_string(),
                    workspace_key_commitment(&wk, &workspace_id, epoch),
                );
                ready_epochs.push(epoch);
                wks.insert(epoch, wk);
            }
        }
        _ => return Err(cli_err("workspace.directory", "邀请历史范围不受支持")),
    }
    let list = rt.session_json(
        "GET",
        &format!("/api/workspaces/{workspace_id}/objects"),
        None,
    )?;
    let objects = list["objects"].as_array().cloned().unwrap_or_default();
    let mut sample_choice: Option<(u64, String)> = None;
    for item in &objects {
        let Some(epoch) = item["keyEpoch"].as_u64() else {
            continue;
        };
        let Some(key) = item["objectKey"].as_str() else {
            continue;
        };
        if !wks.contains_key(&epoch) {
            continue;
        }
        let candidate = (epoch, key.to_string());
        if epoch == head.key_epoch {
            sample_choice = Some(candidate);
            break;
        }
        if sample_choice.is_none() {
            sample_choice = Some(candidate);
        }
    }
    let mut sample_verified = false;
    let mut sample_object_key: Option<String> = None;
    if let Some((epoch, key)) = sample_choice {
        let path = format!("/api/workspaces/{workspace_id}/objects/{key}");
        let bytes = rt.signed_request_bytes("GET", &path, &[], &workspace_id, &[])?;
        let wk = wks.get(&epoch).expect("epoch key");
        let (_header, _plaintext) = open_workspace_object(wk, &bytes, &workspace_id, Some(epoch))
            .map_err(CliError::from_kernel)?;
        sample_verified = true;
        sample_object_key = Some(key);
    }
    let state = rt.require_state()?;
    state.set_head(&workspace_id, head.version, &head_sha);
    let entry = state.workspace(&workspace_id);
    entry.role = Some(role.clone());
    for (epoch, commitment) in &commitments {
        entry
            .verified_commitments
            .insert(epoch.clone(), commitment.clone());
    }
    for epoch in &ready_epochs {
        if !entry.ready_epochs.contains(epoch) {
            entry.ready_epochs.push(*epoch);
        }
    }
    entry.ready_epochs.sort_unstable();
    let recovery_version = entry.latest_recovery_version;
    rt.save_state()?;
    Ok(json!({
        "workspaceId": workspace_id,
        "invitationId": invitation_id,
        "status": "accepted",
        "role": role,
        "historyScope": history_scope,
        "directoryVersion": head.version,
        "keyEpoch": head.key_epoch,
        "readyEpochs": ready_epochs,
        "verifiedCommitments": commitments,
        "sampleVerified": sample_verified,
        "sampleObjectKey": sample_object_key,
        "recoveryVersion": recovery_version,
    }))
}

pub(crate) fn default_object_type(object_key: &str) -> &'static str {
    match object_key.split('/').next().unwrap_or_default() {
        "version" => "version_body",
        "record" => "record_meta",
        "asset" => "asset",
        "evidence" => "evidence_meta",
        "fact" => "fact_segment",
        "sync" => "sync_envelope",
        _ => "other",
    }
}

pub(crate) fn cmd_object_put(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let object_key = args.require("key")?.to_string();
    let input = args.require("in")?.to_string();
    let object_type = args
        .value("type")
        .map(str::to_string)
        .unwrap_or_else(|| default_object_type(&object_key).to_string());
    validate_object_key(&object_key).map_err(CliError::from_kernel)?;
    let plaintext = fs::read(&input).map_err(|_| cli_err(CODE_IO, "读取明文输入文件失败"))?;
    let identity = rt.identity()?;
    let (head, _head_sha) = sync_directory(rt, &workspace_id)?;
    if head.rotation_state != "steady" {
        return Err(cli_err(
            "workspace.rotation-pending",
            "轮换未完成期间禁止写入对象",
        ));
    }
    let envelopes = fetch_my_envelopes(rt, &workspace_id, &identity)?;
    let wk = load_wk_for_epoch(&head, &identity, &envelopes, head.key_epoch)?;
    let container = seal_workspace_object(
        &wk,
        &workspace_id,
        &object_key,
        &object_type,
        head.key_epoch,
        head.key_epoch,
        &plaintext,
    )
    .map_err(CliError::from_kernel)?;
    let mut metadata_header: Option<String> = None;
    if let Some(raw) = args.value("metadata") {
        let value: Value = serde_json::from_str(raw)
            .map_err(|_| CliError::usage("--metadata 必须为合法 JSON 对象"))?;
        if !value.is_object() {
            return Err(CliError::usage("--metadata 必须为 JSON 对象"));
        }
        let bytes =
            serde_json::to_vec(&value).map_err(|_| cli_err(CODE_IO, "metadata 编码失败"))?;
        if bytes.len() > 8 * 1024 {
            return Err(cli_err("workspace.quota", "对象 metadata 超过 8 KiB 上限"));
        }
        metadata_header = Some(base64::engine::general_purpose::STANDARD.encode(&bytes));
    }
    let mut extra: Vec<(&str, &str)> = Vec::new();
    if let Some(header) = &metadata_header {
        extra.push(("X-Hivepost-Object-Metadata-B64", header.as_str()));
    }
    let path = format!("/api/workspaces/{workspace_id}/objects/{object_key}");
    let response = rt.signed_request_bytes("PUT", &path, &container, &workspace_id, &extra)?;
    let report: Value = serde_json::from_slice(&response)
        .map_err(|_| cli_err(CODE_HTTP, "对象写入响应不是合法 JSON"))?;
    let digest = crate::workspace_vault::object::container_digest(&container)
        .map_err(CliError::from_kernel)?;
    let state = rt.require_state()?;
    let entry = state.workspace(&workspace_id);
    entry.verified_commitments.insert(
        head.key_epoch.to_string(),
        workspace_key_commitment(&wk, &workspace_id, head.key_epoch),
    );
    if !entry.ready_epochs.contains(&head.key_epoch) {
        entry.ready_epochs.push(head.key_epoch);
        entry.ready_epochs.sort_unstable();
    }
    rt.save_state()?;
    Ok(json!({
        "workspaceId": workspace_id,
        "objectKey": report["objectKey"],
        "objectType": report["objectType"],
        "keyEpoch": report["keyEpoch"],
        "cipherSha256": report["cipherSha256"],
        "containerDigest": digest,
        "byteSize": report["byteSize"],
        "idempotent": report["idempotent"],
    }))
}

pub(crate) fn cmd_object_get(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let object_key = args.require("key")?.to_string();
    let out = args.require("out")?.to_string();
    validate_object_key(&object_key).map_err(CliError::from_kernel)?;
    let identity = rt.identity()?;
    let (head, _head_sha) = sync_directory(rt, &workspace_id)?;
    let path = format!("/api/workspaces/{workspace_id}/objects/{object_key}");
    let bytes = rt.signed_request_bytes("GET", &path, &[], &workspace_id, &[])?;
    let epoch = parse_workspace_object(&bytes)
        .map_err(CliError::from_kernel)?
        .header
        .key_epoch;
    if epoch > head.key_epoch {
        return Err(cli_err(
            "workspace.key-epoch",
            "对象 epoch 高于当前 head epoch",
        ));
    }
    let envelopes = fetch_my_envelopes(rt, &workspace_id, &identity)?;
    let envelope = envelopes
        .iter()
        .find(|envelope| envelope.key_epoch == epoch)
        .ok_or_else(|| {
            if epoch < head.key_epoch {
                cli_err("workspace.history-denied", "本设备没有该历史 epoch 的信封")
            } else {
                cli_err("workspace.key-unavailable", "本设备没有当前 epoch 的信封")
            }
        })?;
    let wk = open_envelope_for_device(envelope, &head, &identity, epoch)?;
    let (header, plaintext) = open_workspace_object(&wk, &bytes, &workspace_id, Some(epoch))
        .map_err(CliError::from_kernel)?;
    if header.object_key != object_key {
        return Err(cli_err(
            "workspace.object",
            "对象 header objectKey 与请求不一致",
        ));
    }
    write_private_file(Path::new(&out), &plaintext, true).map_err(CliError::from_kernel)?;
    Ok(json!({
        "workspaceId": workspace_id,
        "objectKey": object_key,
        "objectType": header.object_type,
        "keyEpoch": epoch,
        "byteSize": plaintext.len(),
        "out": out,
    }))
}

pub(crate) fn cmd_object_list(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?;
    rt.session_json(
        "GET",
        &format!("/api/workspaces/{workspace_id}/objects"),
        None,
    )
}

pub(crate) fn cmd_directory_show(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let version = match args.value("version") {
        Some(raw) => Some(
            raw.parse::<u64>()
                .map_err(|_| CliError::usage("--version 必须为整数"))?,
        ),
        None => None,
    };
    let (directory, sha) = match version {
        None => {
            rt.load_state_if_exists()?;
            if rt.state.is_some() {
                sync_directory(rt, &workspace_id)?
            } else {
                fetch_verified_chain(rt, &workspace_id, None)?
            }
        }
        Some(version) => {
            let (candidate, sha) = fetch_directory_version(rt, &workspace_id, Some(version))?;
            if version == 1 {
                verify_directory_chain(None, &candidate).map_err(CliError::from_kernel)?;
            } else {
                let (previous, _) = fetch_directory_version(rt, &workspace_id, Some(version - 1))?;
                verify_directory_chain(Some(&previous), &candidate)
                    .map_err(CliError::from_kernel)?;
            }
            (candidate, sha)
        }
    };
    let mut out_path: Option<String> = None;
    if let Some(out) = args.value("out") {
        let canonical = directory.canonical_json().map_err(CliError::from_kernel)?;
        write_private_file(Path::new(out), &canonical, false).map_err(CliError::from_kernel)?;
        out_path = Some(out.to_string());
    }
    Ok(json!({
        "workspaceId": workspace_id,
        "version": directory.version,
        "directorySha256": sha,
        "keyEpoch": directory.key_epoch,
        "rotationState": directory.rotation_state,
        "signerDeviceId": directory.signer_device_id,
        "members": directory.members.iter().map(|member| json!({
            "accountId": member.account_id,
            "role": member.role,
            "deviceCount": member.devices.len(),
        })).collect::<Vec<_>>(),
        "out": out_path,
    }))
}

pub(crate) fn cmd_workspace_delete(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let confirm_name = args.require("confirm-name")?.to_string();
    let mut body = json!({ "confirmName": confirm_name });
    if let Some(raw) = args.value("retention-days") {
        let days: u32 = raw
            .parse()
            .map_err(|_| CliError::usage("--retention-days 必须为整数"))?;
        body["retentionDays"] = json!(days);
    }
    let report = rt.signed_json(
        "DELETE",
        &format!("/api/workspaces/{workspace_id}"),
        Some(&body),
        &workspace_id,
        &[],
    )?;
    rt.load_state_if_exists()?;
    let mut removed_local = false;
    if let Some(state) = rt.state.as_mut() {
        removed_local = state.workspaces.remove(&workspace_id).is_some();
    }
    if removed_local {
        rt.save_state()?;
    }
    Ok(json!({
        "workspaceId": report["workspaceId"],
        "status": report["status"],
        "retentionDays": report["retentionDays"],
        "deletedAtMs": report["deletedAtMs"],
        "purgeAfterMs": report["purgeAfterMs"],
        "localStateRemoved": removed_local,
    }))
}

struct OwnedUnlockInputs {
    recovery_code: Option<String>,
    keeper_code: Option<String>,
}

fn read_unlock_inputs(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
    workspace_id: &str,
) -> Result<OwnedUnlockInputs, CliError> {
    if args.value("codes-file").is_none()
        && args.value("recovery-code-file").is_none()
        && args.value("keeper-code-file").is_none()
    {
        if let Some((recovery_code, keeper_code)) = rt.take_inline_unlock() {
            return Ok(OwnedUnlockInputs {
                recovery_code,
                keeper_code,
            });
        }
    }
    if let Some(path) = args.value("codes-file") {
        let codes = load_recovery_codes_file(workspace_id, path)?;
        return Ok(OwnedUnlockInputs {
            recovery_code: Some(codes.recovery_code),
            keeper_code: Some(codes.keeper_code),
        });
    }
    let recovery_code = match args.value("recovery-code-file") {
        Some(path) => Some(read_text_secret_file(path, "恢复码")?),
        None => None,
    };
    let keeper_code = match args.value("keeper-code-file") {
        Some(path) => Some(read_text_secret_file(path, "保管人码")?),
        None => None,
    };
    if recovery_code.is_none() && keeper_code.is_none() {
        return Err(CliError::usage(
            "需要 --codes-file 或 --recovery-code-file/--keeper-code-file",
        ));
    }
    Ok(OwnedUnlockInputs {
        recovery_code,
        keeper_code,
    })
}
pub(crate) fn cmd_recovery_fetch(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let out = args.require("out")?.to_string();
    let _identity = rt.identity()?;
    let (head, head_sha) = sync_directory(rt, &workspace_id)?;
    if head.rotation_state != "steady" {
        return Err(cli_err(
            "workspace.rotation-pending",
            "工作区处于轮换 pending 状态，禁止读取恢复包",
        ));
    }
    let view = rt.signed_json(
        "GET",
        &format!("/api/workspaces/{workspace_id}/recovery-package"),
        None,
        &workspace_id,
        &[],
    )?;
    let package: WorkspaceRecoveryPackage = serde_json::from_value(view["package"].clone())
        .map_err(|_| cli_err("workspace.recovery", "恢复包字段非法或含未知字段"))?;
    package.validate_shape().map_err(CliError::from_kernel)?;
    if package.workspace_id != workspace_id {
        return Err(cli_err(
            "workspace.recovery",
            "恢复包 workspaceId 与目标工作区不一致",
        ));
    }
    let canonical = package.canonical_json().map_err(CliError::from_kernel)?;
    let sha = sha256_hex(&canonical);
    if view["packageSha256"].as_str() != Some(sha.as_str()) {
        return Err(cli_err("workspace.recovery", "恢复包摘要与响应不一致"));
    }
    let signer = head
        .device_entry(&package.updated_by_device_id)
        .map(|(member, device)| (member.role.clone(), device.sig_public_key.clone()));
    let Some((signer_role, signer_pub)) = signer else {
        return Err(cli_err(
            "workspace.recovery",
            "恢复包签名设备不在已验证目录中",
        ));
    };
    require_owner_admin_role(&signer_role)?;
    package
        .verify_signature(&signer_pub)
        .map_err(CliError::from_kernel)?;
    write_private_file(Path::new(&out), &canonical, false).map_err(CliError::from_kernel)?;
    let mut directory_out: Option<String> = None;
    if let Some(path) = args.value("directory-out") {
        let dir_canonical = head.canonical_json().map_err(CliError::from_kernel)?;
        write_private_file(Path::new(path), &dir_canonical, false)
            .map_err(CliError::from_kernel)?;
        directory_out = Some(path.to_string());
    }
    Ok(json!({
        "workspaceId": workspace_id,
        "recoveryVersion": package.recovery_version,
        "packageSha256": sha,
        "updatedByDeviceId": package.updated_by_device_id,
        "keyEpochs": package.key_epochs,
        "packageFile": out,
        "directoryFile": directory_out,
        "directoryVersion": head.version,
        "headSha256": head_sha,
    }))
}
pub(crate) fn cmd_recovery_unseal(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let package_file = args.value("package-file").map(str::to_string);
    let directory_file = args.value("directory-file").map(str::to_string);
    let inputs = read_unlock_inputs(rt, args, &workspace_id)?;
    let unlock = RecoveryUnlockInputs {
        recovery_code: inputs.recovery_code.as_deref(),
        keeper_code: inputs.keeper_code.as_deref(),
        hsm_secret_key_hex: None,
    };
    let offline = package_file.is_some();
    let (package, directory, directory_version) = if let Some(pkg_path) = &package_file {
        let dir_path = directory_file.clone().ok_or_else(|| {
            CliError::usage("离线解封需要同时提供 --package-file 与 --directory-file")
        })?;
        let dir_bytes = fs::read(&dir_path).map_err(|_| cli_err(CODE_IO, "读取目录文件失败"))?;
        if dir_bytes.len() > MAX_DIRECTORY_BYTES {
            return Err(cli_err("workspace.directory", "目录文件超过大小上限"));
        }
        let directory = parse_workspace_directory(&dir_bytes).map_err(CliError::from_kernel)?;
        directory
            .verify_signature()
            .map_err(CliError::from_kernel)?;
        if directory.workspace_id != workspace_id {
            return Err(cli_err(
                "workspace.directory",
                "目录文件 workspaceId 与目标工作区不一致",
            ));
        }
        let pkg_bytes = fs::read(pkg_path).map_err(|_| cli_err(CODE_IO, "读取恢复包文件失败"))?;
        let package =
            parse_workspace_recovery_package(&pkg_bytes).map_err(CliError::from_kernel)?;
        (package, directory, None)
    } else {
        let _identity = rt.identity()?;
        let (head, _sha) = sync_directory(rt, &workspace_id)?;
        if head.rotation_state != "steady" {
            return Err(cli_err(
                "workspace.rotation-pending",
                "工作区处于轮换 pending 状态，禁止解封恢复包",
            ));
        }
        let view = rt.signed_json(
            "GET",
            &format!("/api/workspaces/{workspace_id}/recovery-package"),
            None,
            &workspace_id,
            &[],
        )?;
        let package: WorkspaceRecoveryPackage = serde_json::from_value(view["package"].clone())
            .map_err(|_| cli_err("workspace.recovery", "恢复包字段非法或含未知字段"))?;
        package.validate_shape().map_err(CliError::from_kernel)?;
        let canonical = package.canonical_json().map_err(CliError::from_kernel)?;
        if view["packageSha256"].as_str() != Some(sha256_hex(&canonical).as_str()) {
            return Err(cli_err("workspace.recovery", "恢复包摘要与响应不一致"));
        }
        let version = head.version;
        (package, head, Some(version))
    };
    if package.workspace_id != workspace_id {
        return Err(cli_err(
            "workspace.recovery",
            "恢复包 workspaceId 与目标工作区不一致",
        ));
    }
    let signer = directory
        .device_entry(&package.updated_by_device_id)
        .map(|(member, device)| (member.role.clone(), device.sig_public_key.clone()));
    let Some((signer_role, signer_pub)) = signer else {
        return Err(cli_err(
            "workspace.recovery",
            "恢复包签名设备不在已验证目录中",
        ));
    };
    require_owner_admin_role(&signer_role)?;
    let keyring = open_workspace_recovery_package(&package, &signer_pub, &unlock)
        .map_err(CliError::from_kernel)?;
    let epochs: Vec<u64> = keyring.keys.iter().map(|entry| entry.key_epoch).collect();
    let expected_epochs: Vec<u64> = (1..=directory.key_epoch).collect();
    if epochs != expected_epochs {
        return Err(cli_err(
            "workspace.recovery",
            "恢复密钥环 epoch 集合与已验证目录 head 不一致",
        ));
    }
    rt.load_state_if_exists()?;
    let known_commitments: BTreeMap<String, String> = rt
        .state
        .as_ref()
        .and_then(|state| state.workspaces.get(&workspace_id))
        .map(|entry| entry.verified_commitments.clone())
        .unwrap_or_default();
    let mut commitments_checked = 0usize;
    for entry in &keyring.keys {
        let wk = entry.wk_bytes().map_err(CliError::from_kernel)?;
        let computed = workspace_key_commitment(&wk, &workspace_id, entry.key_epoch);
        if let Some(expected) = known_commitments.get(&entry.key_epoch.to_string()) {
            if expected != &computed {
                return Err(cli_err(
                    "workspace.key-envelope",
                    "恢复出的密钥环与已验证 keyCommitment 不一致",
                ));
            }
            commitments_checked += 1;
        }
    }
    let mut sample_verified = false;
    let mut sample_object_key: Option<String> = None;
    if let Some(key) = args.value("sample-object") {
        if offline {
            return Err(CliError::usage("离线解封不支持 --sample-object"));
        }
        let path = format!("/api/workspaces/{workspace_id}/objects/{key}");
        let bytes = rt.signed_request_bytes("GET", &path, &[], &workspace_id, &[])?;
        let header = parse_workspace_object(&bytes)
            .map_err(CliError::from_kernel)?
            .header;
        let Some(key_entry) = keyring
            .keys
            .iter()
            .find(|entry| entry.key_epoch == header.key_epoch)
        else {
            return Err(cli_err(
                "workspace.key-epoch",
                "样本对象 epoch 不在恢复出的密钥环中",
            ));
        };
        let wk = key_entry.wk_bytes().map_err(CliError::from_kernel)?;
        let (opened, _plaintext) =
            open_workspace_object(&wk, &bytes, &workspace_id, Some(header.key_epoch))
                .map_err(CliError::from_kernel)?;
        if opened.object_key != key {
            return Err(cli_err("workspace.object", "样本对象 objectKey 不匹配"));
        }
        sample_verified = true;
        sample_object_key = Some(key.to_string());
    }
    Ok(json!({
        "workspaceId": workspace_id,
        "offline": offline,
        "recoveryVersion": package.recovery_version,
        "keyEpochs": epochs,
        "directoryVersion": directory_version,
        "directoryKeyEpoch": directory.key_epoch,
        "commitmentsChecked": commitments_checked,
        "sampleVerified": sample_verified,
        "sampleObjectKey": sample_object_key,
    }))
}

/// 阻断恢复准入的设备属于本账号时的可操作提示（风险 1a）：只读列出本账号仍在目录中
/// 的可用 Owner/Admin active 设备 ID 与标签，并提示先手动执行 `device-revoke --device`；
/// 绝不自动撤销任何设备。阻断设备不属于本账号或无匹配时保持原错误。
fn recovery_denied_with_blocking_devices_hint(
    rt: &mut WorkspaceClient,
    head: &WorkspaceDirectory,
    identity: &LocalIdentity,
    error: CliError,
) -> CliError {
    let Some(member) = head.members.iter().find(|member| {
        member.account_id == identity.account_id
            && member.status == "active"
            && matches!(member.role.as_str(), "workspace_owner" | "workspace_admin")
    }) else {
        return error;
    };
    let Ok(devices_view) = rt.session_json("GET", "/api/account/devices", None) else {
        return error;
    };
    let Some(devices) = devices_view["devices"].as_array() else {
        return error;
    };
    let mut blocking: Vec<(String, String)> = Vec::new();
    for entry in &member.devices {
        if entry.device_id == identity.device_id {
            continue;
        }
        for device in devices {
            if device["deviceId"].as_str() == Some(entry.device_id.as_str())
                && device["status"].as_str() == Some("active")
                && device["sigPublicKey"].as_str() == Some(entry.sig_public_key.as_str())
                && device["kexPublicKey"].as_str() == Some(entry.kex_public_key.as_str())
                && device["credentialSha256"].as_str() == Some(entry.credential_sha256.as_str())
            {
                let label = device["label"].as_str().unwrap_or_default().trim();
                let label = if label.is_empty() {
                    "（无标签）"
                } else {
                    label
                };
                blocking.push((entry.device_id.clone(), label.to_string()));
                break;
            }
        }
    }
    if blocking.is_empty() {
        return error;
    }
    let listed = blocking
        .iter()
        .map(|(device_id, label)| format!("{device_id}（标签：{label}）"))
        .collect::<Vec<_>>()
        .join("、");
    let commands = blocking
        .iter()
        .map(|(device_id, _)| format!("device-revoke --device {device_id}"))
        .collect::<Vec<_>>()
        .join("；");
    cli_err(
        "workspace.recovery-denied",
        format!(
            "目录中仍存在本账号可用的 Owner/Admin active 设备，无法进入恢复模式：{listed}。\
             请确认是否为已丢失/旧设备，若是请先手动撤销后重试：{commands}；\
             本命令不会自动撤销这些设备。"
        ),
    )
}

/// R2 全流程（ADR 0103 §4 / ADR 0104 §6.2）：恢复模式读取 → 解封恢复包 →
/// RecoveryClaim（pending 恢复目录 + 全保留 epoch 信封 + 新恢复包）→
/// 强制轮换完成（新 WK_{E+1}、完成目录、新恢复包）→ 撤销本账号旧设备。
/// 中断续跑：pending 分支继续完成轮换；稳态且本设备已在目录中时补建缺失的
/// 恢复包版本（完成目录已提交但恢复包 PUT 前中断）并幂等撤销本账号旧设备。
pub(crate) fn cmd_workspace_recover(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let inputs = read_unlock_inputs(rt, args, &workspace_id)?;
    let identity = rt.identity()?;
    rt.load_state_if_exists()?;
    let known = local_known_head(rt, &workspace_id);
    let (head, head_sha) = fetch_directory_version(rt, &workspace_id, None)?;
    let mut fetch_version = |version: u64| {
        fetch_directory_version(rt, &workspace_id, Some(version))
            .map_err(|error| KernelError::coded(error.code, error.message))
    };
    verify_recovery_chain_to_head(
        &workspace_id,
        known.as_ref(),
        &head,
        &head_sha,
        &mut fetch_version,
    )
    .map_err(CliError::from_kernel)?;
    {
        let state = rt.require_state()?;
        state.set_head(&workspace_id, head.version, &head_sha);
        if let Some(member) = head
            .members
            .iter()
            .find(|member| member.account_id == identity.account_id)
        {
            state.workspace(&workspace_id).role = Some(member.role.clone());
        }
        rt.save_state()?;
    }
    let credential_sha256 = {
        let meta = rt
            .require_state()?
            .device_meta(&identity.device_id)
            .cloned()
            .ok_or_else(|| cli_err(CODE_STATE, "本地设备元数据缺失"))?;
        match meta.credential_sha256 {
            Some(sha) => sha,
            None => meta
                .credential
                .as_ref()
                .ok_or_else(|| cli_err("workspace.device-credential", "本地设备凭证缺失"))?
                .credential_sha256()
                .map_err(CliError::from_kernel)?,
        }
    };
    let new_device_entry = DirectoryDevice {
        device_id: identity.device_id.clone(),
        sig_public_key: identity.sig_public_key(),
        kex_public_key: identity.kex_public_key(),
        credential_sha256: credential_sha256.clone(),
    };
    let recovery_package_path = format!("/api/workspaces/{workspace_id}/recovery-package");
    let recovery_read_path = format!("/api/workspaces/{workspace_id}/recovery-package/recovery");
    let codes = RecoveryCodes {
        recovery_code: inputs
            .recovery_code
            .clone()
            .ok_or_else(|| CliError::usage("需要恢复码与保管人码以重建恢复包"))?,
        keeper_code: inputs
            .keeper_code
            .clone()
            .ok_or_else(|| CliError::usage("需要保管人码以重建恢复包"))?,
    };

    let (claim_id_out, pending_dir, pending_sha, old_devices, retained_wks, base_version) =
        if head.rotation_state == "steady" {
            if head.device_entry(&identity.device_id).is_some() {
                // 已恢复稳态且当前设备在目录中：校验恢复包覆盖全部保留 epoch（缺失则补建版本），
                // 幂等撤销本账号不在目录中的旧 active 设备并输出已恢复摘要。
                let (role, _) = require_actor_device(&head, &identity, rt.state.as_ref())?;
                require_owner_admin_role(&role)?;
                let expected_epochs: Vec<u64> = (1..=head.key_epoch).collect();
                let mut pkg_view =
                    rt.signed_json("GET", &recovery_package_path, None, &workspace_id, &[])?;
                let (package, _package_sha, signer_pub) =
                    parse_recovery_package_for_directory(&pkg_view, &workspace_id, &head)?;
                let mut repaired_wks: Option<BTreeMap<u64, [u8; 32]>> = None;
                if package.key_epochs != expected_epochs {
                    // 完成目录已提交但新恢复包 PUT 前中断：用本设备全部保留 epoch 的信封
                    // 重建恢复包新版本（latest+1），服务端记录审计；再次重跑即幂等跳过。
                    let envelopes = fetch_my_envelopes(rt, &workspace_id, &identity)?;
                    let mut all_wks = BTreeMap::new();
                    for epoch in &expected_epochs {
                        let envelope = envelopes
                            .iter()
                            .find(|item| {
                                item.device_id == identity.device_id && item.key_epoch == *epoch
                            })
                            .ok_or_else(|| {
                                cli_err(
                                    "workspace.key-envelope",
                                    format!("本设备缺少 epoch {epoch} 的信封，无法补建恢复包"),
                                )
                            })?;
                        let wk = open_envelope_for_device(envelope, &head, &identity, *epoch)?;
                        all_wks.insert(*epoch, wk);
                    }
                    let next_version = package
                        .recovery_version
                        .checked_add(1)
                        .ok_or_else(|| cli_err("workspace.recovery", "恢复包版本溢出"))?;
                    let rebuilt = build_recovery_package(
                        &workspace_id,
                        next_version,
                        &identity,
                        &all_wks,
                        &codes,
                    )?;
                    let put_view = rt.signed_json(
                        "PUT",
                        &recovery_package_path,
                        Some(&json!({ "package": rebuilt })),
                        &workspace_id,
                        &[],
                    )?;
                    if put_view["recoveryVersion"].as_u64() != Some(next_version) {
                        return Err(cli_err("workspace.recovery", "恢复包新版本响应不一致"));
                    }
                    pkg_view = put_view;
                    repaired_wks = Some(all_wks);
                }
                let mut healed_wks = repaired_wks;
                if healed_wks.is_none() {
                    let local_ready = rt
                        .state
                        .as_ref()
                        .and_then(|state| state.workspaces.get(&workspace_id))
                        .map(|entry| entry.ready_epochs.clone())
                        .unwrap_or_default();
                    if expected_epochs
                        .iter()
                        .any(|epoch| !local_ready.contains(epoch))
                    {
                        // 中断前本地状态尚未最终落盘：用恢复码解封现有恢复包补齐本地
                        // readyEpochs/commitments（不改变服务端恢复包版本）。
                        healed_wks = Some(unseal_retained_epochs(
                            &package,
                            &signer_pub,
                            &inputs,
                            &expected_epochs,
                        )?);
                    }
                }
                let directory_device_ids: BTreeSet<&str> = head
                    .members
                    .iter()
                    .find(|member| member.account_id == identity.account_id)
                    .map(|member| {
                        member
                            .devices
                            .iter()
                            .map(|device| device.device_id.as_str())
                            .collect()
                    })
                    .unwrap_or_default();
                let devices_view = rt.session_json("GET", "/api/account/devices", None)?;
                let mut revoked = Vec::new();
                if let Some(devices) = devices_view["devices"].as_array() {
                    for device in devices {
                        let id = device["deviceId"].as_str().unwrap_or_default();
                        if id.is_empty()
                            || id == identity.device_id
                            || directory_device_ids.contains(id)
                            || device["status"].as_str() != Some("active")
                        {
                            continue;
                        }
                        let resp = rt.session_json(
                            "POST",
                            &format!("/api/account/devices/{id}/revoke"),
                            Some(&json!({})),
                        )?;
                        if resp["deviceId"].as_str() == Some(id) {
                            revoked.push(id.to_string());
                        }
                    }
                }
                let recovery_version = pkg_view["recoveryVersion"]
                    .as_u64()
                    .ok_or_else(|| cli_err("workspace.recovery", "恢复包响应缺少版本"))?;
                let state = rt.require_state()?;
                if let Some(all_wks) = &healed_wks {
                    let entry = state.workspace(&workspace_id);
                    entry.role = Some(role);
                    entry.verified_commitments.clear();
                    for (epoch, wk) in all_wks {
                        entry.verified_commitments.insert(
                            epoch.to_string(),
                            workspace_key_commitment(wk, &workspace_id, *epoch),
                        );
                    }
                    entry.ready_epochs = all_wks.keys().copied().collect();
                }
                state.workspace(&workspace_id).latest_recovery_version = Some(recovery_version);
                rt.save_state()?;
                return Ok(json!({
                    "workspaceId": workspace_id,
                    "claimId": Value::Null,
                    "directoryVersion": head.version,
                    "pendingDirectoryVersion": head.version,
                    "keyEpoch": head.key_epoch,
                    "newKeyEpoch": head.key_epoch,
                    "recoveryVersion": recovery_version,
                    "revokedDeviceIds": revoked,
                    "directorySha256": head_sha,
                }));
            }
            // 稳态且新设备不在目录：恢复模式读取（服务端硬校验触发条件）。
            let read = match rt.signed_json("GET", &recovery_read_path, None, &workspace_id, &[]) {
                Ok(value) => value,
                Err(error) if error.code == "workspace.recovery-denied" => {
                    return Err(recovery_denied_with_blocking_devices_hint(
                        rt, &head, &identity, error,
                    ));
                }
                Err(error) => return Err(error),
            };
            if read["workspaceId"].as_str() != Some(workspace_id.as_str())
                || read["rotationState"].as_str() != Some("steady")
                || read["directoryVersion"].as_u64() != Some(head.version)
                || read["directorySha256"].as_str() != Some(head_sha.as_str())
                || read["keyEpoch"].as_u64() != Some(head.key_epoch)
            {
                return Err(cli_err(
                    "workspace.recovery",
                    "恢复模式读取响应与已验证 head 不一致",
                ));
            }
            let (package, _package_sha, signer_pub) =
                parse_recovery_package_for_directory(&read, &workspace_id, &head)?;
            let latest_recovery_version = package.recovery_version;
            let expected_epochs: Vec<u64> = (1..=head.key_epoch).collect();
            let retained_wks =
                unseal_retained_epochs(&package, &signer_pub, &inputs, &expected_epochs)?;
            let new_recovery_version = latest_recovery_version
                .checked_add(1)
                .ok_or_else(|| cli_err("workspace.recovery", "恢复包版本溢出"))?;
            let root_public_key = {
                let root_secret = {
                    let payload = rt.keystore_payload()?;
                    payload.account_root_private_key.clone().ok_or_else(|| {
                        cli_err("account.root-recovery", "本地 keystore 不含账号根私钥")
                    })?
                };
                AccountRoot::from_secret_hex(&root_secret)
                    .map_err(CliError::from_kernel)?
                    .public_key_hex()
            };
            let mut pending_members = head.members.clone();
            let own_member = pending_members
                .iter_mut()
                .find(|member| member.account_id == identity.account_id)
                .ok_or_else(|| cli_err("workspace.recovery-denied", "当前账号不是工作区成员"))?;
            require_owner_admin_role(&own_member.role)?;
            if own_member
                .devices
                .iter()
                .any(|device| device.device_id == identity.device_id)
            {
                return Err(cli_err("workspace.recovery-conflict", "新设备已在目录中"));
            }
            own_member.devices.push(new_device_entry.clone());
            let pending_dir = build_signed_directory(
                &workspace_id,
                head.version + 1,
                Some(head_sha.clone()),
                head.key_epoch,
                "pending",
                Some(RotationInfo {
                    target_epoch: head.key_epoch + 1,
                    initiated_by_device_id: identity.device_id.clone(),
                    reason: "recovery".to_string(),
                }),
                pending_members,
                &identity,
            )?;
            let pending_sha = pending_dir
                .directory_sha256()
                .map_err(CliError::from_kernel)?;
            let mut claim = WorkspaceRecoveryClaim {
                format: WORKSPACE_RECOVERY_CLAIM_FORMAT.to_string(),
                schema: SCHEMA_V1,
                claim_id: new_recovery_claim_id(),
                workspace_id: workspace_id.clone(),
                account_id: identity.account_id.clone(),
                new_device_id: identity.device_id.clone(),
                root_public_key,
                previous_directory_sha256: head_sha.clone(),
                target_directory_version: pending_dir.version,
                key_epoch: head.key_epoch,
                rotation_state: "pending".to_string(),
                rotation_target_epoch: head.key_epoch + 1,
                recovery_version: new_recovery_version,
                retained_epochs: expected_epochs.clone(),
                issued_at_ms: now_ms().max(1),
                signature: String::new(),
            };
            claim
                .sign(&identity.sig_secret_hex())
                .map_err(CliError::from_kernel)?;
            let claim_id = claim.claim_id.clone();
            let mut envelopes = Vec::with_capacity(retained_wks.len());
            for (epoch, wk) in &retained_wks {
                let envelope = seal_envelope_to(
                    &workspace_id,
                    &identity.account_id,
                    &identity.device_id,
                    &identity.kex_public_key(),
                    *epoch,
                    wk,
                    &identity,
                )?;
                envelopes.push(envelope);
            }
            let package_new = build_recovery_package(
                &workspace_id,
                new_recovery_version,
                &identity,
                &retained_wks,
                &codes,
            )?;
            let package_sha = sha256_hex(
                &package_new
                    .canonical_json()
                    .map_err(CliError::from_kernel)?,
            );
            let claim_body = json!({
                "claim": claim.clone(),
                "directory": pending_dir.clone(),
                "envelopes": envelopes.clone(),
                "recoveryPackage": package_new,
            });
            let accepted = rt.signed_json(
                "POST",
                &format!("/api/workspaces/{workspace_id}/recovery-claim"),
                Some(&claim_body),
                &workspace_id,
                &[],
            )?;
            if accepted["accepted"].as_bool() != Some(true)
                || accepted["workspaceId"].as_str() != Some(workspace_id.as_str())
                || accepted["claimId"].as_str() != Some(claim_id.as_str())
                || accepted["accountId"].as_str() != Some(identity.account_id.as_str())
                || accepted["deviceId"].as_str() != Some(identity.device_id.as_str())
                || accepted["directoryVersion"].as_u64() != Some(pending_dir.version)
                || accepted["directorySha256"].as_str() != Some(pending_sha.as_str())
                || accepted["keyEpoch"].as_u64() != Some(head.key_epoch)
                || accepted["rotationState"].as_str() != Some("pending")
                || accepted["rotationTargetEpoch"].as_u64() != Some(head.key_epoch + 1)
                || accepted["recoveryVersion"].as_u64() != Some(new_recovery_version)
                || accepted["recoveryPackageSha256"].as_str() != Some(package_sha.as_str())
                || accepted["retainedEpochs"] != json!(&expected_epochs)
                || accepted["envelopesStored"].as_u64() != Some(envelopes.len() as u64)
            {
                return Err(cli_err(
                    "workspace.recovery-claim",
                    "恢复准入响应字段与提交不一致",
                ));
            }
            let old_devices: Vec<String> = head
                .members
                .iter()
                .find(|member| member.account_id == identity.account_id)
                .map(|member| {
                    member
                        .devices
                        .iter()
                        .filter(|device| device.device_id != identity.device_id)
                        .map(|device| device.device_id.clone())
                        .collect()
                })
                .unwrap_or_default();
            (
                Some(claim_id),
                pending_dir,
                pending_sha,
                old_devices,
                retained_wks,
                new_recovery_version,
            )
        } else {
            // pending 中断续跑：仅限 recovery 轮换、本设备为 Owner/Admin 且为发起/签名设备。
            let Some(rotation) = head.rotation.as_ref() else {
                return Err(cli_err(
                    "workspace.rotation-pending",
                    "pending 目录缺少 rotation",
                ));
            };
            if rotation.reason != "recovery" {
                return Err(cli_err(
                    "workspace.recovery-conflict",
                    "当前 pending 轮换不是恢复轮换，请按正常轮换流程完成",
                ));
            }
            if rotation.initiated_by_device_id != identity.device_id
                || head.signer_device_id != identity.device_id
            {
                return Err(cli_err(
                    "workspace.recovery-denied",
                    "当前设备不是该恢复轮换的发起设备",
                ));
            }
            let (role, _) = require_actor_device(&head, &identity, rt.state.as_ref())?;
            require_owner_admin_role(&role)?;
            let pkg_view =
                rt.signed_json("GET", &recovery_package_path, None, &workspace_id, &[])?;
            let (package, _sha, signer_pub) =
                parse_recovery_package_for_directory(&pkg_view, &workspace_id, &head)?;
            if package.updated_by_device_id != identity.device_id {
                return Err(cli_err(
                    "workspace.recovery-claim",
                    "恢复包 updatedByDeviceId 与当前恢复设备不一致",
                ));
            }
            let latest_version = package.recovery_version;
            let expected_epochs: Vec<u64> = (1..=head.key_epoch).collect();
            let retained_wks =
                unseal_retained_epochs(&package, &signer_pub, &inputs, &expected_epochs)?;
            let old_devices: Vec<String> = head
                .members
                .iter()
                .find(|member| member.account_id == identity.account_id)
                .map(|member| {
                    member
                        .devices
                        .iter()
                        .filter(|device| device.device_id != identity.device_id)
                        .map(|device| device.device_id.clone())
                        .collect()
                })
                .unwrap_or_default();
            (
                None,
                head.clone(),
                head_sha.clone(),
                old_devices,
                retained_wks,
                latest_version,
            )
        };

    // 完成强制轮换：新 WK_{E+1} + 完成目录（恢复账号仅保留新设备）+ 新恢复包。
    let new_epoch = pending_dir
        .key_epoch
        .checked_add(1)
        .ok_or_else(|| cli_err("workspace.key-epoch", "keyEpoch 溢出"))?;
    let new_member_entry = pending_dir
        .members
        .iter()
        .find(|member| member.account_id == identity.account_id)
        .and_then(|member| {
            member
                .devices
                .iter()
                .find(|device| device.device_id == identity.device_id)
        })
        .cloned()
        .ok_or_else(|| cli_err("workspace.directory", "恢复 pending 目录缺少新设备条目"))?;
    let mut completion_members = pending_dir.members.clone();
    {
        let own_member = completion_members
            .iter_mut()
            .find(|member| member.account_id == identity.account_id)
            .ok_or_else(|| cli_err("workspace.directory", "恢复目录缺少恢复账号成员"))?;
        own_member.devices = vec![new_member_entry.clone()];
    }
    let new_wk = random_bytes::<32>();
    for member in &completion_members {
        for device in &member.devices {
            let envelope = seal_envelope_to(
                &workspace_id,
                &member.account_id,
                &device.device_id,
                &device.kex_public_key,
                new_epoch,
                &new_wk,
                &identity,
            )?;
            let posted = rt.signed_json(
                "POST",
                &format!("/api/workspaces/{workspace_id}/envelopes"),
                Some(&json!({ "envelope": envelope })),
                &workspace_id,
                &[],
            )?;
            if posted["keyEpoch"].as_u64() != Some(new_epoch)
                || posted["recipientDeviceId"].as_str() != Some(device.device_id.as_str())
            {
                return Err(cli_err(
                    "workspace.key-envelope",
                    "新 epoch 信封上传响应不一致",
                ));
            }
        }
    }
    let completion = build_signed_directory(
        &workspace_id,
        pending_dir.version + 1,
        Some(pending_sha.clone()),
        new_epoch,
        "steady",
        None,
        completion_members.clone(),
        &identity,
    )?;
    let final_sha = completion
        .directory_sha256()
        .map_err(CliError::from_kernel)?;
    let completion_report = rt.signed_json(
        "PUT",
        &format!("/api/workspaces/{workspace_id}/directory"),
        Some(&json!({ "directory": completion.clone() })),
        &workspace_id,
        &[],
    )?;
    if completion_report["rotationState"].as_str() != Some("steady")
        || completion_report["rotationCompleted"].as_bool() != Some(true)
    {
        return Err(cli_err("workspace.key-epoch", "服务端未完成恢复轮换"));
    }
    let mut all_wks = retained_wks;
    all_wks.insert(new_epoch, new_wk);
    let final_recovery_version = base_version
        .checked_add(1)
        .ok_or_else(|| cli_err("workspace.recovery", "恢复包版本溢出"))?;
    let completion_package = build_recovery_package(
        &workspace_id,
        final_recovery_version,
        &identity,
        &all_wks,
        &codes,
    )?;
    let package_view = rt.signed_json(
        "PUT",
        &format!("/api/workspaces/{workspace_id}/recovery-package"),
        Some(&json!({ "package": completion_package })),
        &workspace_id,
        &[],
    )?;
    if package_view["recoveryVersion"].as_u64() != Some(final_recovery_version) {
        return Err(cli_err("workspace.recovery", "恢复包新版本响应不一致"));
    }
    if let Some(key) = args.value("sample-object") {
        let path = format!("/api/workspaces/{workspace_id}/objects/{key}");
        let bytes = rt.signed_request_bytes("GET", &path, &[], &workspace_id, &[])?;
        let header = parse_workspace_object(&bytes)
            .map_err(CliError::from_kernel)?
            .header;
        let Some(wk) = all_wks.get(&header.key_epoch) else {
            return Err(cli_err(
                "workspace.key-epoch",
                "样本对象 epoch 不在恢复密钥环中",
            ));
        };
        let (opened, _plaintext) =
            open_workspace_object(wk, &bytes, &workspace_id, Some(header.key_epoch))
                .map_err(CliError::from_kernel)?;
        if opened.object_key != key {
            return Err(cli_err("workspace.object", "样本对象 objectKey 不匹配"));
        }
    }
    // 撤销恢复账号全部旧设备：目录中旧设备（含已撤销的幂等重试）以及不在完成目录中的
    // 其余 active 设备（如多次 account-recover 产生的设备）。
    let mut revoke_ids: Vec<String> = old_devices.clone();
    let completion_device_ids: BTreeSet<&str> = completion_members
        .iter()
        .find(|member| member.account_id == identity.account_id)
        .map(|member| {
            member
                .devices
                .iter()
                .map(|device| device.device_id.as_str())
                .collect()
        })
        .unwrap_or_default();
    let devices_view = rt.session_json("GET", "/api/account/devices", None)?;
    if let Some(devices) = devices_view["devices"].as_array() {
        for device in devices {
            let id = device["deviceId"].as_str().unwrap_or_default();
            if id.is_empty()
                || id == identity.device_id
                || completion_device_ids.contains(id)
                || device["status"].as_str() != Some("active")
                || revoke_ids.iter().any(|existing| existing == id)
            {
                continue;
            }
            revoke_ids.push(id.to_string());
        }
    }
    let mut revoked_device_ids = Vec::new();
    for old_id in &revoke_ids {
        let resp = rt.session_json(
            "POST",
            &format!("/api/account/devices/{old_id}/revoke"),
            Some(&json!({})),
        )?;
        if resp["deviceId"].as_str() != Some(old_id.as_str()) {
            return Err(cli_err("workspace.device-revoked", "撤销旧设备响应不一致"));
        }
        revoked_device_ids.push(old_id.clone());
    }
    {
        let state = rt.require_state()?;
        state.set_head(&workspace_id, completion.version, &final_sha);
        let role = completion
            .members
            .iter()
            .find(|member| member.account_id == identity.account_id)
            .map(|member| member.role.clone())
            .ok_or_else(|| cli_err("workspace.directory", "完成目录缺少本账号成员"))?;
        let entry = state.workspace(&workspace_id);
        entry.role = Some(role);
        entry.verified_commitments.clear();
        for (epoch, wk) in &all_wks {
            entry.verified_commitments.insert(
                epoch.to_string(),
                workspace_key_commitment(wk, &workspace_id, *epoch),
            );
        }
        entry.ready_epochs = all_wks.keys().copied().collect();
        entry.latest_recovery_version = Some(final_recovery_version);
    }
    rt.save_state()?;
    Ok(json!({
        "workspaceId": workspace_id,
        "claimId": claim_id_out.map(Value::String).unwrap_or(Value::Null),
        "directoryVersion": completion.version,
        "pendingDirectoryVersion": pending_dir.version,
        "keyEpoch": pending_dir.key_epoch,
        "newKeyEpoch": new_epoch,
        "recoveryVersion": final_recovery_version,
        "revokedDeviceIds": revoked_device_ids,
        "directorySha256": final_sha,
    }))
}
