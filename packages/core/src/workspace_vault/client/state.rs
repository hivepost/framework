//! 客户端非敏感本地状态文件与 0600 私有文件工具（S1 切片 3）。
//!
//! - `workspace-client-state.json`：账号 id、设备公钥元数据（含公开的已签
//!   `DeviceCredential`）、选中设备、每工作区的本地已知目录 head /
//!   已验证 keyCommitment / 已就绪 epoch / 恢复包最新版本；
//! - 绝不写入 WK、设备/账号根私钥、口令、恢复码/保管人码或明文正文。

use super::*;
use crate::workspace_vault::canonical::{
    is_lower_hex_exact, random_bytes, validate_account_id, validate_device_id,
    validate_ed25519_public_hex, validate_workspace_id, validate_x25519_public_hex,
};
use crate::workspace_vault::device::MAX_LABEL_CHARS;
use crate::workspace_vault::keystore::{
    load_workspace_keystore_file, save_workspace_keystore_file, seal_workspace_device_keys,
    KeystorePayload, KEYSTORE_FILE_NAME,
};

use serde::de::DeserializeOwned;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

pub const CLIENT_STATE_FILE_NAME: &str = "workspace-client-state.json";
pub const CLIENT_STATE_FORMAT: &str = "hivepost-workspace-client-state";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalDeviceMeta {
    pub device_id: String,
    pub label: String,
    pub sig_public_key: String,
    pub kex_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_sha256: Option<String>,
    /// 公开的已签设备凭证（非秘密）；用于派生设备指纹/安全码与二维码载荷。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<DeviceCredential>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceLocalState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha256: Option<String>,
    #[serde(default)]
    pub verified_commitments: BTreeMap<String, String>,
    #[serde(default)]
    pub ready_epochs: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_recovery_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientState {
    pub format: String,
    pub schema: u32,
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default)]
    pub devices: Vec<LocalDeviceMeta>,
    #[serde(default)]
    pub workspaces: BTreeMap<String, WorkspaceLocalState>,
}

impl ClientState {
    pub(crate) fn new(account_id: String) -> Self {
        Self {
            format: CLIENT_STATE_FORMAT.to_string(),
            schema: CLIENT_SCHEMA,
            account_id,
            device_id: None,
            devices: Vec::new(),
            workspaces: BTreeMap::new(),
        }
    }

    pub(crate) fn workspace(&mut self, workspace_id: &str) -> &mut WorkspaceLocalState {
        self.workspaces.entry(workspace_id.to_string()).or_default()
    }

    pub(crate) fn set_head(&mut self, workspace_id: &str, version: u64, sha256: &str) {
        let entry = self.workspace(workspace_id);
        entry.head_version = Some(version);
        entry.head_sha256 = Some(sha256.to_string());
        entry.updated_at_ms = Some(now_ms());
    }

    pub(crate) fn device_meta(&self, device_id: &str) -> Option<&LocalDeviceMeta> {
        self.devices.iter().find(|meta| meta.device_id == device_id)
    }

    pub(crate) fn validate(&self) -> Result<(), KernelError> {
        if self.format != CLIENT_STATE_FORMAT {
            return Err(KernelError::coded(CODE_STATE, "客户端状态 format 不受支持"));
        }
        if self.schema != CLIENT_SCHEMA {
            return Err(KernelError::coded(CODE_STATE, "客户端状态 schema 不受支持"));
        }
        validate_account_id(&self.account_id, "accountId", CODE_STATE)?;
        let mut seen = BTreeSet::new();
        for device in &self.devices {
            validate_device_id(&device.device_id, "deviceId", CODE_STATE)?;
            if !seen.insert(device.device_id.as_str()) {
                return Err(KernelError::coded(CODE_STATE, "本地状态存在重复 deviceId"));
            }
            validate_ed25519_public_hex(&device.sig_public_key, "sigPublicKey", CODE_STATE)?;
            validate_x25519_public_hex(&device.kex_public_key, "kexPublicKey", CODE_STATE)?;
            if device.label.contains('\0') || device.label.chars().count() > MAX_LABEL_CHARS {
                return Err(KernelError::coded(CODE_STATE, "本地设备 label 非法"));
            }
            if let Some(sha) = &device.credential_sha256 {
                if !is_lower_hex_exact(sha, 32) {
                    return Err(KernelError::coded(
                        CODE_STATE,
                        "credentialSha256 必须为 64 位小写十六进制",
                    ));
                }
            }
            if let Some(credential) = &device.credential {
                credential.validate_shape()?;
                if credential.account_id != self.account_id
                    || credential.device_id != device.device_id
                    || credential.sig_public_key != device.sig_public_key
                    || credential.kex_public_key != device.kex_public_key
                    || credential.label != device.label
                {
                    return Err(KernelError::coded(
                        CODE_STATE,
                        "本地设备凭证与设备元数据不一致",
                    ));
                }
                let sha = credential.credential_sha256()?;
                if device.credential_sha256.as_deref() != Some(sha.as_str()) {
                    return Err(KernelError::coded(
                        CODE_STATE,
                        "本地设备凭证摘要与 credentialSha256 不一致",
                    ));
                }
            }
        }
        if let Some(selected) = &self.device_id {
            if !seen.contains(selected.as_str()) {
                return Err(KernelError::coded(CODE_STATE, "选中设备不在本地设备列表中"));
            }
        }
        self.validate_workspaces()?;
        Ok(())
    }

    fn validate_workspaces(&self) -> Result<(), KernelError> {
        for (workspace_id, state) in &self.workspaces {
            validate_workspace_id(workspace_id, CODE_STATE)?;
            match (&state.head_version, &state.head_sha256) {
                (Some(version), Some(sha)) => {
                    if *version == 0 || !is_lower_hex_exact(sha, 32) {
                        return Err(KernelError::coded(CODE_STATE, "本地目录 head 状态非法"));
                    }
                }
                (None, None) => {}
                _ => {
                    return Err(KernelError::coded(
                        CODE_STATE,
                        "本地目录 head version/sha256 必须成对出现",
                    ))
                }
            }
            for (epoch, commitment) in &state.verified_commitments {
                let parsed: u64 = epoch
                    .parse()
                    .map_err(|_| KernelError::coded(CODE_STATE, "已验证 epoch 键非法"))?;
                if parsed == 0 || !is_lower_hex_exact(commitment, 32) {
                    return Err(KernelError::coded(CODE_STATE, "已验证 keyCommitment 非法"));
                }
            }
            for epoch in &state.ready_epochs {
                if *epoch == 0 {
                    return Err(KernelError::coded(CODE_STATE, "已解锁 epoch 不能为 0"));
                }
            }
            if let Some(version) = state.latest_recovery_version {
                if version == 0 {
                    return Err(KernelError::coded(CODE_STATE, "恢复包版本必须 >= 1"));
                }
            }
        }
        Ok(())
    }
}

pub fn state_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CLIENT_STATE_FILE_NAME)
}

pub fn load_client_state_file(path: &Path) -> Result<Option<ClientState>, KernelError> {
    if !path.exists() {
        return Ok(None);
    }
    let metadata = fs::metadata(path)?;
    if metadata.len() as usize > MAX_LOCAL_STATE_BYTES {
        return Err(KernelError::coded(
            CODE_STATE,
            "客户端状态文件超过 2 MiB 上限",
        ));
    }
    let bytes = fs::read(path)?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| KernelError::coded(CODE_STATE, "客户端状态文件不是合法 JSON"))?;
    let state: ClientState = serde_json::from_value(value)
        .map_err(|_| KernelError::coded(CODE_STATE, "客户端状态字段非法或含未知字段"))?;
    state.validate()?;
    Ok(Some(state))
}

pub fn save_client_state_file(path: &Path, state: &ClientState) -> Result<(), KernelError> {
    state.validate()?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|_| KernelError::coded(CODE_STATE, "客户端状态序列化失败"))?;
    write_private_atomic(path, &bytes, true)
}

/// 0600 原子私有文件写入（`overwrite=false` 时拒绝覆盖既有文件）。
pub fn write_private_file(path: &Path, bytes: &[u8], overwrite: bool) -> Result<(), KernelError> {
    write_private_atomic(path, bytes, overwrite)
}

fn write_private_atomic(path: &Path, bytes: &[u8], overwrite: bool) -> Result<(), KernelError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if !overwrite && path.exists() {
        return Err(KernelError::coded(
            CODE_STATE_EXISTS,
            "目标文件已存在，拒绝覆盖",
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("output");
    let tmp = path.with_file_name(format!(
        ".{file_name}.{}.tmp",
        hex::encode(random_bytes::<8>())
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(KernelError::coded(CODE_STATE, "写入文件失败"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub(crate) fn keystore_path(state_dir: &Path) -> PathBuf {
    state_dir.join(KEYSTORE_FILE_NAME)
}

pub(crate) fn load_keystore_payload(
    state_dir: &Path,
    passphrase: &str,
) -> Result<KeystorePayload, CliError> {
    load_workspace_keystore_file(&keystore_path(state_dir), passphrase)
        .map_err(CliError::from_kernel)
}

pub(crate) fn save_keystore_payload(
    state_dir: &Path,
    passphrase: &str,
    payload: &KeystorePayload,
) -> Result<(), CliError> {
    fs::create_dir_all(state_dir).map_err(|_| cli_err(CODE_IO, "创建本地状态目录失败"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
    }
    let sealed = seal_workspace_device_keys(passphrase, payload).map_err(CliError::from_kernel)?;
    save_workspace_keystore_file(&keystore_path(state_dir), &sealed).map_err(CliError::from_kernel)
}

pub(crate) fn remove_keystore_file(state_dir: &Path) -> Result<(), CliError> {
    let path = keystore_path(state_dir);
    if path.exists() {
        fs::remove_file(&path).map_err(|_| cli_err(CODE_STATE, "删除本地 keystore 文件失败"))?;
    }
    Ok(())
}

/// 读取口令/恢复码等短文本秘密文件（仅内存；超 4 KiB 或空文件拒绝）。
pub(crate) fn read_text_secret_file(path: &str, kind: &str) -> Result<String, CliError> {
    let bytes = fs::read(path).map_err(|_| cli_err(CODE_CLI, format!("读取{kind}文件失败")))?;
    if bytes.len() > MAX_SECRET_FILE_BYTES {
        return Err(cli_err(CODE_CLI, format!("{kind}文件超过上限")));
    }
    let text =
        String::from_utf8(bytes).map_err(|_| cli_err(CODE_CLI, format!("{kind}文件不是 UTF-8")))?;
    let trimmed = text.trim_matches(|ch| ch == '\r' || ch == '\n');
    if trimmed.trim().is_empty() {
        return Err(cli_err(CODE_CLI, format!("{kind}文件为空")));
    }
    Ok(trimmed.to_string())
}

/// 读取有大小上限的 JSON 文件（字段/未知字段校验由目标类型负责）。
pub(crate) fn read_json_file<T: DeserializeOwned>(
    path: &Path,
    code: &'static str,
    label: &str,
    max_bytes: usize,
) -> Result<T, CliError> {
    let metadata = fs::metadata(path).map_err(|_| cli_err(code, format!("读取{label}失败")))?;
    if metadata.len() as usize > max_bytes {
        return Err(cli_err(code, format!("{label}超过大小上限")));
    }
    let bytes = fs::read(path).map_err(|_| cli_err(code, format!("读取{label}失败")))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| cli_err(code, format!("{label}不是合法 JSON")))?;
    serde_json::from_value(value).map_err(|_| cli_err(code, format!("{label}字段非法或含未知字段")))
}
