//! 桌面端工作区 E2EE 会话门面（ADR 0108 切片 B）。
//!
//! 与 CLI 共用同一套流程/格式/验链/恢复实现，只做：
//! - 会话（登录/锁定/断开/解锁）与一次性内联输入（恢复码/设备目录包）适配；
//! - 面向 NAPI/preload 的公开 DTO 汇总（不含任何私钥/WK/口令/恢复码/套件内容）；
//! - 主进程对话框选定路径后的路径式读写（0600 原子写、拒绝覆盖沿用 CLI/内核）。
//!
//! 所有口令/恢复码只作为单次调用输入，调用结束即清空字段；返回值与错误消息不包含秘密。

use super::cli::{dispatch, ParsedArgs};
use super::flow::*;
use super::http::WorkspaceHttpClient;
use super::state::{keystore_path, read_json_file, state_file_path, write_private_file};
use super::*;
use crate::workspace_vault::device::{safety_code_from_fingerprint, DeviceCredential};
use crate::workspace_vault::directory::verify_directory_chain;
use crate::workspace_vault::envelope::workspace_key_commitment;
use crate::workspace_vault::object::{
    open_workspace_object, parse_workspace_object, seal_workspace_object, validate_object_key,
    WorkspaceObjectHeader,
};
use base64::Engine as _;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

/// 桌面门面恢复码输入：主进程对话框选定的恢复码文件路径，或用户输入框瞬时提交的恢复码+保管人码。
#[derive(Debug, Clone)]
pub enum RecoveryInput {
    CodesPath(String),
    Inline {
        recovery_code: String,
        keeper_code: String,
    },
}

impl RecoveryInput {
    /// 从 NAPI 可选字段构造；空值归一为 `None`，混合或残缺输入 fail-closed。
    pub fn from_parts(
        codes_path: Option<&str>,
        recovery_code: Option<&str>,
        keeper_code: Option<&str>,
    ) -> Result<Option<Self>, CliError> {
        let path = codes_path.map(str::trim).filter(|value| !value.is_empty());
        let recovery = recovery_code
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let keeper = keeper_code.map(str::trim).filter(|value| !value.is_empty());
        match (path, recovery, keeper) {
            (Some(path), None, None) => Ok(Some(Self::CodesPath(path.to_string()))),
            (None, Some(recovery_code), Some(keeper_code)) => Ok(Some(Self::Inline {
                recovery_code: recovery_code.to_string(),
                keeper_code: keeper_code.to_string(),
            })),
            (None, None, None) => Ok(None),
            _ => Err(cli_err(
                "workspace.recovery",
                "recoveryInput 必须为 codesPath 或 recoveryCode + keeperCode",
            )),
        }
    }
}

fn require_connected(rt: &WorkspaceClient) -> Result<(), CliError> {
    if rt.has_session() {
        Ok(())
    } else {
        Err(cli_err("auth.required", "尚未连接平台服务器，请先登录账号"))
    }
}

fn require_unlocked(rt: &WorkspaceClient) -> Result<(), CliError> {
    if rt.is_unlocked() {
        Ok(())
    } else {
        Err(cli_err(
            "workspace.keystore",
            "本地工作区密钥尚未解锁，请先输入 keystore 口令",
        ))
    }
}

fn status_json(rt: &mut WorkspaceClient) -> Result<Value, CliError> {
    rt.load_state_if_exists()?;
    let account_id = rt
        .state
        .as_ref()
        .map(|state| state.account_id.clone())
        .or_else(|| rt.login_account_id.clone());
    let selected_device_id = rt
        .state
        .as_ref()
        .and_then(|state| state.device_id.clone())
        .or_else(|| rt.selected_device.clone());
    let mut devices: Vec<Value> = Vec::new();
    if let Some(state) = rt.state.as_ref() {
        for meta in &state.devices {
            let mut item = json!({
                "deviceId": meta.device_id,
                "label": meta.label,
                "sigPublicKey": meta.sig_public_key,
                "kexPublicKey": meta.kex_public_key,
                "credentialSha256": meta.credential_sha256,
                "revoked": false,
                "current": Some(meta.device_id.as_str()) == selected_device_id.as_deref(),
            });
            if let Some(credential) = &meta.credential {
                if let Ok(fingerprint) = credential.fingerprint_hex() {
                    item["fingerprint"] = json!(fingerprint);
                }
                if let Ok(safety_code) = credential.safety_code() {
                    item["safetyCode"] = json!(safety_code);
                }
            }
            devices.push(item);
        }
    }
    let workspaces: Vec<Value> = rt
        .state
        .as_ref()
        .map(|state| {
            state
                .workspaces
                .iter()
                .map(|(workspace_id, entry)| {
                    json!({
                        "workspaceId": workspace_id,
                        "name": Value::Null,
                        "role": entry.role,
                        "headVersion": entry.head_version,
                        "headSha256": entry.head_sha256,
                        "keyEpoch": Value::Null,
                        "rotationState": Value::Null,
                        "readyEpochs": entry.ready_epochs,
                        "latestRecoveryVersion": entry.latest_recovery_version,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({
        "connected": rt.has_session(),
        "serverUrl": rt.server,
        "username": rt.username,
        "accountId": account_id,
        "hasLocalState": state_file_path(&rt.state_dir).exists(),
        "hasKeystore": keystore_path(&rt.state_dir).exists(),
        "unlocked": rt.is_unlocked(),
        "selectedDeviceId": selected_device_id,
        "devices": devices,
        "workspaces": workspaces,
    }))
}

impl WorkspaceClient {
    /// 会话/本地状态总览（公开元数据；不含密钥/口令/恢复码）。
    pub fn desktop_status(&mut self) -> Result<Value, CliError> {
        status_json(self)
    }

    /// 连接（登录）平台服务器：会话 Cookie/CSRF 仅保存在内核内存，口令立即丢弃。
    pub fn desktop_connect(
        &mut self,
        server_url: &str,
        username: &str,
        password: &str,
    ) -> Result<Value, CliError> {
        let trimmed_server = server_url.trim().trim_end_matches('/').to_string();
        let trimmed_user = username.trim().to_string();
        if trimmed_user.is_empty() || password.is_empty() {
            return Err(cli_err("auth.validation", "请输入账号与登录口令"));
        }
        let mut http = WorkspaceHttpClient::new(&trimmed_server)?;
        let info = http.login(&trimmed_user, password)?;
        self.server = Some(trimmed_server);
        self.username = Some(trimmed_user);
        self.login_password = None;
        self.login_account_id = Some(info.account_id);
        self.http = Some(http);
        status_json(self)
    }

    /// 断开：尽力登出并丢弃会话、WK、密钥与明文；磁盘公开状态/密封 keystore 保留。
    pub fn desktop_disconnect(&mut self) -> Result<Value, CliError> {
        if let Some(http) = self.http.as_ref() {
            if http.has_session() {
                let _ =
                    http.request_json("POST", "/api/auth/logout", Some(&json!({})), None, "", &[]);
            }
        }
        self.lock();
        self.server = None;
        self.username = None;
        self.selected_device = None;
        self.state = None;
        Ok(json!({ "disconnected": true }))
    }

    /// 解锁本地 keystore（Argon2id）；错误口令返回 `workspace.keystore-unseal` 且保持锁定态。
    pub fn desktop_unlock(&mut self, keystore_password: &str) -> Result<Value, CliError> {
        if keystore_password.is_empty() {
            return Err(cli_err("workspace.keystore", "请输入 keystore 口令"));
        }
        self.keystore = None;
        self.keystore_password = Some(keystore_password.to_string());
        let result = self.keystore_payload().map(|_| ());
        self.keystore_password = None;
        result?;
        status_json(self)
    }

    /// 锁定：丢弃已解封密钥/瞬时口令，保留平台登录会话（直到显式断开/登出）。
    pub fn desktop_lock(&mut self) -> Result<Value, CliError> {
        self.lock_keep_session();
        Ok(json!({ "locked": true }))
    }

    /// 账号初始化（生成账号根 + 首设备）；成功后 keystore 保持解锁以便立即导出恢复套件。
    pub fn desktop_account_init(
        &mut self,
        label: &str,
        keystore_password: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        if keystore_password.is_empty() {
            return Err(cli_err("workspace.keystore", "请设置本地 keystore 口令"));
        }
        self.keystore_password = Some(keystore_password.to_string());
        let parsed = ParsedArgs::command_only("init").with_value("label", label.trim());
        let result = dispatch(self, &parsed);
        if result.is_ok() {
            let _ = self.keystore_payload();
        }
        self.keystore_password = None;
        result
    }

    /// 导出账号根恢复套件（套件字节由内核 0600 原子写，拒绝覆盖，不经 IPC）。
    pub fn desktop_account_recovery_export(
        &mut self,
        dest_path: &str,
        kit_password: &str,
    ) -> Result<Value, CliError> {
        require_unlocked(self)?;
        if kit_password.is_empty() {
            return Err(cli_err("workspace.keystore", "请设置恢复套件口令"));
        }
        self.kit_password = Some(kit_password.to_string());
        let parsed =
            ParsedArgs::command_only("account-recovery-export").with_value("out", dest_path);
        let result = dispatch(self, &parsed);
        self.kit_password = None;
        result
    }

    /// 从账号根恢复套件恢复账号（R2.1）；要求本地工作区 state/keystore 为空。
    pub fn desktop_account_recover(
        &mut self,
        kit_path: &str,
        kit_password: &str,
        keystore_password: &str,
        label: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        if kit_password.is_empty() || keystore_password.is_empty() {
            return Err(cli_err(
                "workspace.keystore",
                "请输入恢复套件口令与新 keystore 口令",
            ));
        }
        self.kit_password = Some(kit_password.to_string());
        self.keystore_password = Some(keystore_password.to_string());
        let parsed = ParsedArgs::command_only("account-recover")
            .with_value("kit", kit_path)
            .with_value("label", label.trim());
        let result = dispatch(self, &parsed);
        if result.is_ok() {
            let _ = self.keystore_payload();
        }
        self.keystore_password = None;
        self.kit_password = None;
        result
    }

    pub fn desktop_device_add_request(
        &mut self,
        label: &str,
        out_path: &str,
        keystore_password: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        self.keystore_password = Some(keystore_password.to_string());
        let parsed = ParsedArgs::command_only("device-add-request")
            .with_value("label", label.trim())
            .with_value("out", out_path);
        let result = dispatch(self, &parsed);
        self.keystore_password = None;
        result
    }

    pub fn desktop_device_approve(
        &mut self,
        request_path: &str,
        out_path: &str,
        keystore_password: Option<&str>,
    ) -> Result<Value, CliError> {
        let password = keystore_password.map(str::trim).filter(|v| !v.is_empty());
        if password.is_none() && !self.is_unlocked() {
            return Err(cli_err(
                "workspace.keystore",
                "本地工作区密钥尚未解锁，请输入 keystore 口令",
            ));
        }
        if let Some(password) = password {
            self.keystore_password = Some(password.to_string());
        }
        let parsed = ParsedArgs::command_only("device-approve")
            .with_value("in", request_path)
            .with_value("out", out_path);
        let result = dispatch(self, &parsed);
        if password.is_some() {
            self.keystore_password = None;
        }
        result
    }

    pub fn desktop_device_import(
        &mut self,
        approval_path: &str,
        expected_safety_code: Option<&str>,
        keystore_password: &str,
    ) -> Result<Value, CliError> {
        if let Some(expected) = expected_safety_code
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let approval: DeviceApproval = read_json_file(
                Path::new(approval_path),
                "workspace.device-credential",
                "设备凭证批准文件",
                MAX_SECRET_FILE_BYTES * 8,
            )?;
            let actual = approval
                .credential
                .safety_code()
                .map_err(CliError::from_kernel)?;
            validate_code_confirmation(&actual, expected, "设备")?;
        }
        self.keystore_password = Some(keystore_password.to_string());
        let parsed = ParsedArgs::command_only("device-import").with_value("in", approval_path);
        let result = dispatch(self, &parsed);
        self.keystore_password = None;
        result.map(|mut value| {
            if let Some(object) = value.as_object_mut() {
                object.insert("registered".to_string(), json!(true));
            }
            value
        })
    }

    /// 当前/指定本地设备的公开目录包（含指纹、安全码、二维码文本载荷）；不写文件。
    pub fn desktop_device_bundle(&mut self, device_id: Option<&str>) -> Result<Value, CliError> {
        require_unlocked(self)?;
        if let Some(device_id) = device_id.map(str::trim).filter(|value| !value.is_empty()) {
            self.selected_device = Some(device_id.to_string());
        }
        let identity = self.identity()?;
        let meta = {
            let state = self.require_state()?;
            state.device_meta(&identity.device_id).cloned()
        }
        .ok_or_else(|| cli_err(CODE_STATE, "本地设备元数据缺失"))?;
        let credential: DeviceCredential = meta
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
        Ok(json!({
            "format": bundle.format,
            "schema": bundle.schema,
            "accountId": bundle.account_id,
            "deviceId": bundle.device_id,
            "sigPublicKey": bundle.sig_public_key,
            "kexPublicKey": bundle.kex_public_key,
            "credentialSha256": bundle.credential_sha256,
            "label": bundle.label,
            "fingerprint": fingerprint,
            "safetyCode": safety_code,
            "qrPayload": credential.qr_payload().map_err(CliError::from_kernel)?,
            "bundle": bundle,
        }))
    }

    /// 服务端设备列表 + 本机公开元数据（含指纹/安全码/撤销状态）。
    pub fn desktop_device_list(&mut self) -> Result<Value, CliError> {
        require_connected(self)?;
        self.load_state_if_exists()?;
        let mut view = self.session_json("GET", "/api/account/devices", None)?;
        if let Some(devices) = view["devices"].as_array_mut() {
            for device in devices.iter_mut() {
                let fields = (
                    device["accountId"].as_str().map(str::to_string),
                    device["deviceId"].as_str().map(str::to_string),
                    device["sigPublicKey"].as_str().map(str::to_string),
                    device["kexPublicKey"].as_str().map(str::to_string),
                    device["credentialSha256"].as_str().map(str::to_string),
                );
                if let (Some(account_id), Some(device_id), Some(sig), Some(kex), Some(sha)) = fields
                {
                    if let Ok(fingerprint) =
                        device_fingerprint_from_core(&account_id, &device_id, &sig, &kex, &sha)
                    {
                        device["fingerprint"] = json!(fingerprint);
                        device["safetyCode"] = json!(safety_code_from_fingerprint(&fingerprint));
                    }
                }
            }
        }
        let local = self
            .state
            .as_ref()
            .map(|state| state.devices.clone())
            .unwrap_or_default();
        let local_devices: Vec<Value> = local
            .iter()
            .map(|meta| {
                let mut item = json!({
                    "deviceId": meta.device_id,
                    "label": meta.label,
                    "sigPublicKey": meta.sig_public_key,
                    "kexPublicKey": meta.kex_public_key,
                    "credentialSha256": meta.credential_sha256,
                    "hasCredential": meta.credential.is_some(),
                });
                if let Some(credential) = &meta.credential {
                    if let Ok(fingerprint) = credential.fingerprint_hex() {
                        item["fingerprint"] = json!(fingerprint);
                    }
                    if let Ok(safety_code) = credential.safety_code() {
                        item["safetyCode"] = json!(safety_code);
                    }
                }
                item
            })
            .collect();
        if let Some(object) = view.as_object_mut() {
            object.insert("localDevices".to_string(), json!(local_devices));
        }
        Ok(view)
    }

    pub fn desktop_device_revoke(
        &mut self,
        device_id: &str,
        keystore_password: Option<&str>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        let device_id = device_id.trim();
        self.load_state_if_exists()?;
        let local_present = self
            .state
            .as_ref()
            .is_some_and(|state| state.device_meta(device_id).is_some());
        let password = keystore_password.map(str::trim).filter(|v| !v.is_empty());
        if local_present && password.is_none() {
            return Err(cli_err(
                "workspace.keystore",
                "撤销本机设备需要 keystore 口令",
            ));
        }
        if let Some(password) = password {
            self.keystore_password = Some(password.to_string());
        }
        let parsed = ParsedArgs::command_only("device-revoke").with_value("device", device_id);
        let result = dispatch(self, &parsed);
        if self
            .state
            .as_ref()
            .is_some_and(|state| state.devices.is_empty())
        {
            self.keystore = None;
        }
        self.keystore_password = None;
        result
    }

    pub fn desktop_workspace_create(
        &mut self,
        slug: &str,
        name: &str,
        recovery_out_path: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let parsed = ParsedArgs::command_only("workspace-create")
            .with_value("slug", slug.trim())
            .with_value("name", name.trim())
            .with_value("recovery-out", recovery_out_path);
        dispatch(self, &parsed)
    }

    pub fn desktop_workspace_initialize(
        &mut self,
        workspace_id: &str,
        recovery_out_path: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let parsed = ParsedArgs::command_only("workspace-init")
            .with_value("workspace", workspace_id)
            .with_value("recovery-out", recovery_out_path);
        dispatch(self, &parsed)
    }

    pub fn desktop_workspace_list(&mut self) -> Result<Value, CliError> {
        require_connected(self)?;
        self.load_state_if_exists()?;
        let mut view = self.session_json("GET", "/api/workspaces", None)?;
        let local = self
            .state
            .as_ref()
            .map(|state| state.workspaces.clone())
            .unwrap_or_default();
        if let Some(items) = view["workspaces"].as_array_mut() {
            for item in items {
                let workspace_id = item["workspaceId"].as_str().map(str::to_string);
                if let Some(workspace_id) = workspace_id {
                    let entry = local.get(&workspace_id).cloned().unwrap_or_default();
                    if let Some(object) = item.as_object_mut() {
                        object.insert(
                            "local".to_string(),
                            serde_json::to_value(entry).unwrap_or(Value::Null),
                        );
                    }
                }
            }
        }
        Ok(view)
    }

    pub fn desktop_workspace_show(&mut self, workspace_id: &str) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let parsed =
            ParsedArgs::command_only("workspace-show").with_value("workspace", workspace_id);
        dispatch(self, &parsed)
    }

    /// 目录公开视图：完整成员/角色/设备/epoch/轮换信息 + 完整链验证结果。
    pub fn desktop_directory_show(
        &mut self,
        workspace_id: &str,
        version: Option<u64>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        self.load_state_if_exists()?;
        let (directory, sha) = match version {
            None => {
                if self.state.is_some() {
                    sync_directory(self, workspace_id)?
                } else {
                    fetch_verified_chain(self, workspace_id, None)?
                }
            }
            Some(version) => {
                if version == 0 {
                    return Err(cli_err("workspace.directory", "目录版本必须 >= 1"));
                }
                let (candidate, sha) = fetch_directory_version(self, workspace_id, Some(version))?;
                if version == 1 {
                    verify_directory_chain(None, &candidate).map_err(CliError::from_kernel)?;
                } else {
                    let (previous, _) =
                        fetch_directory_version(self, workspace_id, Some(version - 1))?;
                    verify_directory_chain(Some(&previous), &candidate)
                        .map_err(CliError::from_kernel)?;
                }
                (candidate, sha)
            }
        };
        let members: Vec<Value> = directory
            .members
            .iter()
            .map(|member| {
                let devices: Vec<Value> = member
                    .devices
                    .iter()
                    .map(|device| {
                        json!({
                            "deviceId": device.device_id,
                            "sigPublicKey": device.sig_public_key,
                            "kexPublicKey": device.kex_public_key,
                            "credentialSha256": device.credential_sha256,
                        })
                    })
                    .collect();
                json!({
                    "accountId": member.account_id,
                    "role": member.role,
                    "status": member.status,
                    "devices": devices,
                })
            })
            .collect();
        Ok(json!({
            "workspaceId": workspace_id,
            "version": directory.version,
            "previousSha256": directory.previous_sha256,
            "directorySha256": sha,
            "keyEpoch": directory.key_epoch,
            "rotationState": directory.rotation_state,
            "rotation": directory.rotation,
            "members": members,
            "issuedAtMs": directory.issued_at_ms,
            "signerDeviceId": directory.signer_device_id,
            "verified": true,
        }))
    }

    fn apply_recovery_input(
        &mut self,
        parsed: ParsedArgs,
        recovery: Option<&RecoveryInput>,
    ) -> Result<ParsedArgs, CliError> {
        match recovery {
            Some(RecoveryInput::CodesPath(path)) => {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(cli_err("workspace.recovery", "恢复码文件路径为空"));
                }
                Ok(parsed.with_value("recovery-file", trimmed))
            }
            Some(RecoveryInput::Inline {
                recovery_code,
                keeper_code,
            }) => {
                let recovery_code = recovery_code.trim();
                let keeper_code = keeper_code.trim();
                if recovery_code.is_empty() || keeper_code.is_empty() {
                    return Err(cli_err("workspace.recovery", "恢复码与保管人码不能为空"));
                }
                self.inline_recovery = Some(RecoveryCodes {
                    recovery_code: recovery_code.to_string(),
                    keeper_code: keeper_code.to_string(),
                });
                Ok(parsed)
            }
            None => Ok(parsed),
        }
    }

    pub fn desktop_workspace_rotate(
        &mut self,
        workspace_id: &str,
        recovery: Option<&RecoveryInput>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        if recovery.is_none() {
            return Err(cli_err("workspace.recovery", "轮换密钥需要恢复码输入"));
        }
        let parsed =
            ParsedArgs::command_only("workspace-rotate").with_value("workspace", workspace_id);
        let parsed = self.apply_recovery_input(parsed, recovery)?;
        let result = dispatch(self, &parsed);
        self.inline_recovery = None;
        result
    }

    pub fn desktop_invite_create(
        &mut self,
        workspace_id: &str,
        invitee_account_id: &str,
        role: &str,
        history_scope: &str,
        grant_history: bool,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let scope = history_scope.trim();
        if !matches!(scope, "from_now" | "full") {
            return Err(cli_err(
                "workspace.directory",
                "historyScope 仅支持 from_now/full",
            ));
        }
        if scope == "full" && !grant_history {
            return Err(cli_err(
                "workspace.directory",
                "historyScope=full 需要显式勾选 grantHistory",
            ));
        }
        let parsed = ParsedArgs::command_only("invite-create")
            .with_value("workspace", workspace_id)
            .with_value("invitee", invitee_account_id.trim())
            .with_value("role", role.trim())
            .with_value("history-scope", scope);
        dispatch(self, &parsed)
    }

    pub fn desktop_invite_list(&mut self, workspace_id: Option<&str>) -> Result<Value, CliError> {
        require_connected(self)?;
        match workspace_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(workspace_id) => {
                let parsed = ParsedArgs::command_only("invite-list-workspace")
                    .with_value("workspace", workspace_id);
                dispatch(self, &parsed)
            }
            None => dispatch(self, &ParsedArgs::command_only("invite-list")),
        }
    }

    pub fn desktop_invite_revoke(
        &mut self,
        workspace_id: &str,
        invitation_id: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let parsed = ParsedArgs::command_only("invite-revoke")
            .with_value("workspace", workspace_id)
            .with_value("invitation", invitation_id.trim());
        dispatch(self, &parsed)
    }

    pub fn desktop_invite_approve(
        &mut self,
        workspace_id: &str,
        invitation_id: &str,
        bundle_path: Option<&str>,
        bundle_json: Option<&str>,
        approve_safety_code: &str,
        recovery: Option<&RecoveryInput>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let mut parsed = ParsedArgs::command_only("invite-approve")
            .with_value("workspace", workspace_id)
            .with_value("invitation", invitation_id.trim())
            .with_value("approve-safety-code", approve_safety_code.trim());
        if let Some(raw) = bundle_json.map(str::trim).filter(|value| !value.is_empty()) {
            let bundle: DeviceBundle = serde_json::from_str(raw).map_err(|_| {
                cli_err(
                    "workspace.device-credential",
                    "设备目录包字段非法或含未知字段",
                )
            })?;
            self.inline_bundle = Some(bundle);
        } else if let Some(path) = bundle_path.map(str::trim).filter(|value| !value.is_empty()) {
            parsed = parsed.with_value("bundle", path);
        } else {
            return Err(cli_err("workspace.device-credential", "需要提供设备目录包"));
        }
        let parsed = self.apply_recovery_input(parsed, recovery)?;
        let result = dispatch(self, &parsed);
        self.inline_recovery = None;
        self.inline_bundle = None;
        result
    }

    pub fn desktop_invite_accept(
        &mut self,
        workspace_id: &str,
        invitation_id: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let parsed = ParsedArgs::command_only("invite-accept")
            .with_value("workspace", workspace_id)
            .with_value("invitation", invitation_id.trim());
        dispatch(self, &parsed)
    }

    pub fn desktop_member_remove(
        &mut self,
        workspace_id: &str,
        member_account_id: &str,
        recovery: Option<&RecoveryInput>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        if recovery.is_none() {
            return Err(cli_err("workspace.recovery", "移除成员需要恢复码输入"));
        }
        let parsed = ParsedArgs::command_only("member-remove")
            .with_value("workspace", workspace_id)
            .with_value("member", member_account_id.trim());
        let parsed = self.apply_recovery_input(parsed, recovery)?;
        let result = dispatch(self, &parsed);
        self.inline_recovery = None;
        result
    }

    pub fn desktop_member_set_role(
        &mut self,
        workspace_id: &str,
        member_account_id: &str,
        role: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let parsed = ParsedArgs::command_only("member-set-role")
            .with_value("workspace", workspace_id)
            .with_value("member", member_account_id.trim())
            .with_value("role", role.trim());
        dispatch(self, &parsed)
    }

    pub fn desktop_add_device_to_workspace(
        &mut self,
        workspace_id: &str,
        bundle_path: Option<&str>,
        bundle_json: Option<&str>,
        approve_safety_code: &str,
        rotate_from_now: bool,
        recovery: Option<&RecoveryInput>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let mut parsed = ParsedArgs::command_only("device-add-to-workspace")
            .with_value("workspace", workspace_id)
            .with_value("approve-safety-code", approve_safety_code.trim());
        if let Some(raw) = bundle_json.map(str::trim).filter(|value| !value.is_empty()) {
            let bundle: DeviceBundle = serde_json::from_str(raw).map_err(|_| {
                cli_err(
                    "workspace.device-credential",
                    "设备目录包字段非法或含未知字段",
                )
            })?;
            self.inline_bundle = Some(bundle);
        } else if let Some(path) = bundle_path.map(str::trim).filter(|value| !value.is_empty()) {
            parsed = parsed.with_value("bundle", path);
        } else {
            return Err(cli_err("workspace.device-credential", "需要提供设备目录包"));
        }
        if rotate_from_now {
            parsed = parsed.with_flag("rotate-from-now");
            let Some(recovery) = recovery else {
                return Err(cli_err(
                    "workspace.recovery",
                    "rotateFromNow=true 需要恢复码输入",
                ));
            };
            parsed = self.apply_recovery_input(parsed, Some(recovery))?;
        } else if recovery.is_some() {
            return Err(cli_err(
                "workspace.recovery",
                "steady 模式不接受 recoveryInput（不自动授予历史 epoch）",
            ));
        }
        let result = dispatch(self, &parsed);
        self.inline_recovery = None;
        self.inline_bundle = None;
        result
    }

    pub fn desktop_remove_device_from_workspace(
        &mut self,
        workspace_id: &str,
        device_id: &str,
        recovery: Option<&RecoveryInput>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        if recovery.is_none() {
            return Err(cli_err(
                "workspace.recovery",
                "移除设备并轮换需要恢复码输入",
            ));
        }
        let parsed = ParsedArgs::command_only("device-remove-from-workspace")
            .with_value("workspace", workspace_id)
            .with_value("device", device_id.trim());
        let parsed = self.apply_recovery_input(parsed, recovery)?;
        let result = dispatch(self, &parsed);
        self.inline_recovery = None;
        result
    }

    pub fn desktop_object_list(&mut self, workspace_id: &str) -> Result<Value, CliError> {
        require_connected(self)?;
        let parsed = ParsedArgs::command_only("object-list").with_value("workspace", workspace_id);
        dispatch(self, &parsed)
    }

    fn open_object_plaintext(
        &mut self,
        workspace_id: &str,
        object_key: &str,
    ) -> Result<(WorkspaceObjectHeader, Vec<u8>), CliError> {
        validate_object_key(object_key).map_err(CliError::from_kernel)?;
        let identity = self.identity()?;
        let (head, _head_sha) = sync_directory(self, workspace_id)?;
        let path = format!("/api/workspaces/{workspace_id}/objects/{object_key}");
        let bytes = self.signed_request_bytes("GET", &path, &[], workspace_id, &[])?;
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
        let envelopes = fetch_my_envelopes(self, workspace_id, &identity)?;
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
        let (header, plaintext) = open_workspace_object(&wk, &bytes, workspace_id, Some(epoch))
            .map_err(CliError::from_kernel)?;
        if header.object_key != object_key {
            return Err(cli_err(
                "workspace.object",
                "对象 header objectKey 与请求不一致",
            ));
        }
        Ok((header, plaintext))
    }

    /// 对象读取解密：文本 ≤1 MiB 返回 utf8 正文；二进制或更大的对象不返回正文、提示走文件导出。
    pub fn desktop_object_read(
        &mut self,
        workspace_id: &str,
        object_key: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let (header, plaintext) = self.open_object_plaintext(workspace_id, object_key)?;
        let byte_length = plaintext.len();
        if byte_length <= 1024 * 1024 {
            if let Ok(text) = std::str::from_utf8(&plaintext) {
                return Ok(json!({
                    "workspaceId": workspace_id,
                    "objectKey": object_key,
                    "objectType": header.object_type,
                    "keyEpoch": header.key_epoch,
                    "byteLength": byte_length,
                    "encoding": "utf8",
                    "content": text,
                    "exportRequired": false,
                }));
            }
        }
        Ok(json!({
            "workspaceId": workspace_id,
            "objectKey": object_key,
            "objectType": header.object_type,
            "keyEpoch": header.key_epoch,
            "byteLength": byte_length,
            "encoding": "base64",
            "content": Value::Null,
            "exportRequired": true,
        }))
    }

    fn put_object_bytes(
        &mut self,
        workspace_id: &str,
        object_key: &str,
        object_type: Option<&str>,
        plaintext: &[u8],
        metadata: Option<&str>,
    ) -> Result<Value, CliError> {
        validate_object_key(object_key).map_err(CliError::from_kernel)?;
        let object_type = object_type
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| default_object_type(object_key).to_string());
        let identity = self.identity()?;
        let (head, _head_sha) = sync_directory(self, workspace_id)?;
        if head.rotation_state != "steady" {
            return Err(cli_err(
                "workspace.rotation-pending",
                "轮换未完成期间禁止写入对象",
            ));
        }
        let envelopes = fetch_my_envelopes(self, workspace_id, &identity)?;
        let wk = load_wk_for_epoch(&head, &identity, &envelopes, head.key_epoch)?;
        let container = seal_workspace_object(
            &wk,
            workspace_id,
            object_key,
            &object_type,
            head.key_epoch,
            head.key_epoch,
            plaintext,
        )
        .map_err(CliError::from_kernel)?;
        let mut metadata_header: Option<String> = None;
        if let Some(raw) = metadata.map(str::trim).filter(|value| !value.is_empty()) {
            let value: Value = serde_json::from_str(raw)
                .map_err(|_| cli_err("workspace.object", "对象 metadata 必须为合法 JSON 对象"))?;
            if !value.is_object() {
                return Err(cli_err(
                    "workspace.object",
                    "对象 metadata 必须为 JSON 对象",
                ));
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
        let response = self.signed_request_bytes("PUT", &path, &container, workspace_id, &extra)?;
        let report: Value = serde_json::from_slice(&response)
            .map_err(|_| cli_err(CODE_HTTP, "对象写入响应不是合法 JSON"))?;
        let digest = crate::workspace_vault::object::container_digest(&container)
            .map_err(CliError::from_kernel)?;
        let state = self.require_state()?;
        let entry = state.workspace(workspace_id);
        entry.verified_commitments.insert(
            head.key_epoch.to_string(),
            workspace_key_commitment(&wk, workspace_id, head.key_epoch),
        );
        if !entry.ready_epochs.contains(&head.key_epoch) {
            entry.ready_epochs.push(head.key_epoch);
            entry.ready_epochs.sort_unstable();
        }
        self.save_state()?;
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

    pub fn desktop_object_write_text(
        &mut self,
        workspace_id: &str,
        object_key: &str,
        object_type: &str,
        text: &str,
        metadata: Option<&str>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        self.put_object_bytes(
            workspace_id,
            object_key,
            Some(object_type),
            text.as_bytes(),
            metadata,
        )
    }

    pub fn desktop_object_import_file(
        &mut self,
        workspace_id: &str,
        object_key: &str,
        object_type: &str,
        source_path: &str,
        metadata: Option<&str>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let metadata_file =
            fs::metadata(source_path).map_err(|_| cli_err(CODE_IO, "读取明文输入文件失败"))?;
        if metadata_file.len() as usize > crate::workspace_vault::object::MAX_OBJECT_FILE_BYTES {
            return Err(cli_err(
                "workspace.object-too-large",
                "对象容器超过 16 MiB 上限",
            ));
        }
        let plaintext =
            fs::read(source_path).map_err(|_| cli_err(CODE_IO, "读取明文输入文件失败"))?;
        self.put_object_bytes(
            workspace_id,
            object_key,
            Some(object_type),
            &plaintext,
            metadata,
        )
    }

    pub fn desktop_object_export_file(
        &mut self,
        workspace_id: &str,
        object_key: &str,
        dest_path: &str,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let (header, plaintext) = self.open_object_plaintext(workspace_id, object_key)?;
        let byte_length = plaintext.len();
        write_private_file(Path::new(dest_path), &plaintext, true)
            .map_err(CliError::from_kernel)?;
        Ok(json!({
            "workspaceId": workspace_id,
            "objectKey": object_key,
            "objectType": header.object_type,
            "keyEpoch": header.key_epoch,
            "byteLength": byte_length,
            "destPath": dest_path,
        }))
    }

    pub fn desktop_plugins_list(&mut self, workspace_id: &str) -> Result<Value, CliError> {
        require_connected(self)?;
        self.session_json(
            "GET",
            &format!("/api/workspaces/{workspace_id}/plugins"),
            None,
        )
    }

    pub fn desktop_plugin_set(
        &mut self,
        workspace_id: &str,
        plugin_id: &str,
        enabled: bool,
        granted_permissions: Option<Vec<String>>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let plugin_id = plugin_id.trim();
        if plugin_id.is_empty()
            || plugin_id.contains('/')
            || plugin_id.contains("..")
            || plugin_id.contains(char::is_whitespace)
        {
            return Err(cli_err("workspace.shape", "插件标识非法"));
        }
        let permissions = if enabled {
            granted_permissions.unwrap_or_default()
        } else {
            Vec::new()
        };
        let body = json!({
            "enabled": enabled,
            "grantedPermissions": permissions,
        });
        self.signed_json(
            "PUT",
            &format!("/api/workspaces/{workspace_id}/plugins/{plugin_id}"),
            Some(&body),
            workspace_id,
            &[],
        )
    }

    pub fn desktop_workspace_recover(
        &mut self,
        workspace_id: &str,
        recovery: Option<&RecoveryInput>,
        sample_object: Option<&str>,
    ) -> Result<Value, CliError> {
        require_connected(self)?;
        require_unlocked(self)?;
        let Some(recovery) = recovery else {
            return Err(cli_err("workspace.recovery", "需要恢复码与保管人码输入"));
        };
        let mut parsed =
            ParsedArgs::command_only("workspace-recover").with_value("workspace", workspace_id);
        if let Some(sample) = sample_object
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            parsed = parsed.with_value("sample-object", sample);
        }
        match recovery {
            RecoveryInput::CodesPath(path) => {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(cli_err("workspace.recovery", "恢复码文件路径为空"));
                }
                parsed = parsed.with_value("codes-file", trimmed);
            }
            RecoveryInput::Inline {
                recovery_code,
                keeper_code,
            } => {
                let recovery_code = recovery_code.trim();
                let keeper_code = keeper_code.trim();
                if recovery_code.is_empty() || keeper_code.is_empty() {
                    return Err(cli_err("workspace.recovery", "需要恢复码与保管人码输入"));
                }
                self.inline_unlock = Some((
                    Some(recovery_code.to_string()),
                    Some(keeper_code.to_string()),
                ));
            }
        }
        let result = dispatch(self, &parsed);
        self.inline_unlock = None;
        result
    }
}
