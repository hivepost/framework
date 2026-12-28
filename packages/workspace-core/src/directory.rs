//! 工作区签名目录（schema 1）与哈希链/版本/轮换状态纯校验（ADR 0102 §4）。
//!
//! 本模块不连接数据库或网络；服务端仓储/CAS 事务在切片 2 使用这些纯函数。

use super::canonical::*;
use crate::error::KernelError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_DIRECTORY_BYTES: usize = 256 * 1024;
pub const MAX_MEMBERS: usize = 64;
pub const MAX_ACTIVE_DEVICES: usize = 256;
pub const MAX_DEVICES_PER_MEMBER: usize = 16;
pub const ROTATION_REASONS: [&str; 5] = [
    "member_removed",
    "device_revoked",
    "invite_from_now",
    "explicit_rotate",
    "recovery",
];

const CODE: &str = "workspace.directory";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RotationInfo {
    pub target_epoch: u64,
    pub initiated_by_device_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectoryDevice {
    pub device_id: String,
    pub sig_public_key: String,
    pub kex_public_key: String,
    pub credential_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectoryMember {
    pub member_id: String,
    pub account_id: String,
    pub role: String,
    pub status: String,
    pub devices: Vec<DirectoryDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceDirectory {
    pub format: String,
    pub schema: u32,
    pub workspace_id: String,
    pub version: u64,
    pub previous_sha256: Option<String>,
    pub key_epoch: u64,
    pub rotation_state: String,
    pub rotation: Option<RotationInfo>,
    pub members: Vec<DirectoryMember>,
    pub issued_at_ms: u64,
    pub signer_device_id: String,
    pub signature: String,
}

impl WorkspaceDirectory {
    pub fn validate_shape(&self) -> Result<(), KernelError> {
        self.validate_unsigned_fields()?;
        decode_lower_hex_exact::<64>(&self.signature, "signature", CODE)?;
        Ok(())
    }

    fn validate_unsigned_fields(&self) -> Result<(), KernelError> {
        if self.format != WORKSPACE_DIRECTORY_FORMAT {
            return Err(err("workspace.unsupported", "目录 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err("workspace.unsupported", "目录 schema 不受支持"));
        }
        validate_workspace_id(&self.workspace_id, CODE)?;
        if self.version == 0 {
            return Err(err(CODE, "目录 version 必须 >= 1"));
        }
        if self.version == 1 {
            if self.previous_sha256.is_some() {
                return Err(err(CODE, "version=1 的 previousSha256 必须为 null"));
            }
        } else {
            let Some(hash) = self.previous_sha256.as_deref() else {
                return Err(err(CODE, "version>1 必须带 previousSha256"));
            };
            if !is_lower_hex_exact(hash, 32) {
                return Err(err(CODE, "previousSha256 必须为 64 位小写十六进制"));
            }
        }
        if self.key_epoch == 0 {
            return Err(err(CODE, "keyEpoch 必须 >= 1"));
        }
        match self.rotation_state.as_str() {
            "steady" => {
                if self.rotation.is_some() {
                    return Err(err(CODE, "steady 目录的 rotation 必须为 null"));
                }
            }
            "pending" => {
                let rotation = self
                    .rotation
                    .as_ref()
                    .ok_or_else(|| err(CODE, "pending 目录缺少 rotation"))?;
                if rotation.target_epoch != self.key_epoch.saturating_add(1) {
                    return Err(err(CODE, "pending 的 targetEpoch 必须等于 keyEpoch+1"));
                }
                validate_device_id(
                    &rotation.initiated_by_device_id,
                    "rotation.initiatedByDeviceId",
                    CODE,
                )?;
                if !ROTATION_REASONS.contains(&rotation.reason.as_str()) {
                    return Err(err(CODE, "rotation.reason 不受支持"));
                }
            }
            _ => return Err(err(CODE, "rotationState 仅支持 steady/pending")),
        }
        if self.issued_at_ms == 0 {
            return Err(err(CODE, "issuedAtMs 必须大于 0"));
        }
        if self.members.is_empty() {
            return Err(err(CODE, "members 不能为空"));
        }
        if self.members.len() > MAX_MEMBERS {
            return Err(err(CODE, "成员数超过 64 上限"));
        }
        let mut total_devices = 0usize;
        let mut seen_accounts = std::collections::BTreeSet::new();
        let mut seen_devices = std::collections::BTreeSet::new();
        let mut has_owner_with_device = false;
        for member in &self.members {
            validate_account_id(&member.member_id, "memberId", CODE)?;
            validate_account_id(&member.account_id, "accountId", CODE)?;
            if member.member_id != member.account_id {
                return Err(err(
                    CODE,
                    "memberId 必须等于 accountId（S1 不引入独立成员主体）",
                ));
            }
            if !WORKSPACE_ROLES.contains(&member.role.as_str()) {
                return Err(err(CODE, "成员角色不受支持"));
            }
            if member.status != "active" {
                return Err(err(CODE, "成员状态当前仅允许 active"));
            }
            if !seen_accounts.insert(member.account_id.as_str()) {
                return Err(err(CODE, "目录中存在重复 accountId"));
            }
            if member.devices.len() > MAX_DEVICES_PER_MEMBER {
                return Err(err(CODE, "单账号设备数超过 16 上限"));
            }
            if member.role == "workspace_owner" && !member.devices.is_empty() {
                has_owner_with_device = true;
            }
            for device in &member.devices {
                validate_device_id(&device.device_id, "deviceId", CODE)?;
                validate_ed25519_public_hex(&device.sig_public_key, "sigPublicKey", CODE)?;
                validate_x25519_public_hex(&device.kex_public_key, "kexPublicKey", CODE)?;
                if !is_lower_hex_exact(&device.credential_sha256, 32) {
                    return Err(err(CODE, "credentialSha256 必须为 64 位小写十六进制"));
                }
                if !seen_devices.insert(device.device_id.as_str()) {
                    return Err(err(CODE, "目录中存在重复 deviceId"));
                }
                total_devices += 1;
                if total_devices > MAX_ACTIVE_DEVICES {
                    return Err(err(CODE, "活跃设备数超过 256 上限"));
                }
            }
        }
        if !has_owner_with_device {
            return Err(err(
                CODE,
                "目录至少需要一个 active 且带设备的 workspace_owner",
            ));
        }
        validate_device_id(&self.signer_device_id, "signerDeviceId", CODE)?;
        let (signer_member, _) = self
            .device_entry(&self.signer_device_id)
            .ok_or_else(|| err(CODE, "signerDeviceId 不在目录的 active 设备中"))?;
        if !OWNER_ADMIN_ROLES.contains(&signer_member.role.as_str()) {
            return Err(err(
                CODE,
                "签名者必须属于 workspace_owner 或 workspace_admin 成员",
            ));
        }
        if let Some(rotation) = &self.rotation {
            let (initiator_member, _) = self
                .device_entry(&rotation.initiated_by_device_id)
                .ok_or_else(|| err(CODE, "rotation.initiatedByDeviceId 不在目录 active 设备中"))?;
            if !OWNER_ADMIN_ROLES.contains(&initiator_member.role.as_str()) {
                return Err(err(
                    CODE,
                    "轮换发起设备必须属于 workspace_owner 或 workspace_admin",
                ));
            }
        }
        Ok(())
    }

    pub fn device_entry(&self, device_id: &str) -> Option<(&DirectoryMember, &DirectoryDevice)> {
        for member in &self.members {
            if member.status != "active" {
                continue;
            }
            for device in &member.devices {
                if device.device_id == device_id {
                    return Some((member, device));
                }
            }
        }
        None
    }

    pub fn is_authorized_signer_device(&self, device_id: &str) -> bool {
        self.device_entry(device_id)
            .is_some_and(|(member, _)| OWNER_ADMIN_ROLES.contains(&member.role.as_str()))
    }

    pub fn unsigned_value(&self) -> Value {
        remove_key(
            serde_json::to_value(self).unwrap_or(Value::Null),
            "signature",
        )
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }

    /// 完整目录（含 signature）规范字节的 SHA-256（目录链的 `directory_sha256`）。
    pub fn directory_sha256(&self) -> Result<String, KernelError> {
        Ok(sha256_hex(&self.canonical_json()?))
    }

    pub fn verify_signature(&self) -> Result<(), KernelError> {
        self.validate_shape()?;
        let (_, device) = self
            .device_entry(&self.signer_device_id)
            .ok_or_else(|| err(CODE, "签名者不在目录中"))?;
        verify_value_signature(
            &device.sig_public_key,
            DOMAIN_WORKSPACE_DIRECTORY,
            &self.unsigned_value(),
            &self.signature,
            CODE,
            "工作区目录",
        )
    }

    /// 用 `signerDeviceId` 对应的 Ed25519 私钥签发目录。
    /// `signerDeviceId` 必须已写入目录且其公钥与私钥匹配；覆盖写入 `signature`。
    pub fn sign(&mut self, signer_secret_hex: &str) -> Result<(), KernelError> {
        self.signature = "0".repeat(128);
        self.validate_unsigned_fields()?;
        let (_, device) = self
            .device_entry(&self.signer_device_id)
            .ok_or_else(|| err(CODE, "签名者不在目录中"))?;
        let secret = ed25519_secret_from_hex(signer_secret_hex, CODE)?;
        let derived_public = hex::encode(secret.verifying_key().to_bytes());
        if derived_public != device.sig_public_key {
            return Err(err(CODE, "签名私钥与目录中的 signerDeviceId 公钥不匹配"));
        }
        let canonical = canonicalize_value(&self.unsigned_value())?;
        let message = domain_separated_message(DOMAIN_WORKSPACE_DIRECTORY, &canonical);
        self.signature = sign_message_hex(&secret, &message);
        self.verify_signature()
    }

    /// 轮换完成版目录验收的纯函数辅助：所有 active 设备应满足的条件由调用方
    /// （切片 2 事务）汇总信封后检查；本函数只检查目录内是否覆盖给定设备集合。
    pub fn active_device_ids(&self) -> Vec<String> {
        let mut ids = Vec::new();
        for member in &self.members {
            if member.status != "active" {
                continue;
            }
            for device in &member.devices {
                ids.push(device.device_id.clone());
            }
        }
        ids
    }
}

/// 解析目录 JSON 并做结构与尺寸校验（不验签）。
pub fn parse_workspace_directory(bytes: &[u8]) -> Result<WorkspaceDirectory, KernelError> {
    if bytes.is_empty() || bytes.len() > MAX_DIRECTORY_BYTES {
        return Err(err(CODE, "目录超过 256 KiB 上限或为空"));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| err(CODE, "目录不是合法 JSON"))?;
    let directory: WorkspaceDirectory =
        serde_json::from_value(value).map_err(|_| err(CODE, "目录字段非法或含未知字段"))?;
    directory.validate_shape()?;
    Ok(directory)
}

/// 验证目录链（客户端/服务端共用的纯函数）：
/// - `trusted_previous = None`：要求候选为首版（`version=1, previousSha256=null`）；
/// - 其余要求版本严格 +1、`previousSha256` 指向上一版完整文档哈希；
/// - 签名者必须在前一版目录的 active Owner/Admin 设备中且公钥一致；
/// - 拒绝回滚/跳号/分叉与非法 epoch/轮换状态迁移。
pub fn verify_directory_chain(
    trusted_previous: Option<&WorkspaceDirectory>,
    candidate: &WorkspaceDirectory,
) -> Result<(), KernelError> {
    candidate.verify_signature()?;
    let Some(previous) = trusted_previous else {
        if candidate.version != 1 || candidate.previous_sha256.is_some() {
            return Err(err(CODE, "首版目录必须 version=1 且 previousSha256=null"));
        }
        return Ok(());
    };
    previous.verify_signature()?;
    if candidate.workspace_id != previous.workspace_id {
        return Err(err(CODE, "目录 workspaceId 与前序目录不一致"));
    }
    let expected_version = previous
        .version
        .checked_add(1)
        .ok_or_else(|| err(CODE, "目录版本溢出"))?;
    if candidate.version != expected_version {
        return Err(err(CODE, "目录版本必须严格 +1（拒绝回滚/跳号/分叉）"));
    }
    let previous_hash = previous.directory_sha256()?;
    if candidate.previous_sha256.as_deref() != Some(previous_hash.as_str()) {
        return Err(err(CODE, "目录 previousSha256 与前序目录哈希不匹配"));
    }
    let (previous_member, previous_device) = previous
        .device_entry(&candidate.signer_device_id)
        .ok_or_else(|| err(CODE, "签名者不在已信任前序目录的 active 设备中"))?;
    if !OWNER_ADMIN_ROLES.contains(&previous_member.role.as_str()) {
        return Err(err(CODE, "签名者在前序目录中不是 Owner/Admin 设备"));
    }
    let (_, candidate_signer_device) = candidate
        .device_entry(&candidate.signer_device_id)
        .ok_or_else(|| err(CODE, "签名者不在新目录中"))?;
    if candidate_signer_device.sig_public_key != previous_device.sig_public_key {
        return Err(err(CODE, "签名设备公钥与已信任前序目录不一致"));
    }
    verify_value_signature(
        &previous_device.sig_public_key,
        DOMAIN_WORKSPACE_DIRECTORY,
        &candidate.unsigned_value(),
        &candidate.signature,
        CODE,
        "工作区目录",
    )?;

    if candidate.key_epoch < previous.key_epoch {
        return Err(err("workspace.key-epoch", "keyEpoch 不得回退"));
    }
    match (
        previous.rotation_state.as_str(),
        candidate.rotation_state.as_str(),
    ) {
        ("steady", "steady") => {
            if candidate.key_epoch != previous.key_epoch {
                return Err(err(
                    "workspace.key-epoch",
                    "steady→steady 不得改变 keyEpoch（轮换必须先进入 pending）",
                ));
            }
        }
        ("steady", "pending") => {
            if candidate.key_epoch != previous.key_epoch {
                return Err(err(
                    "workspace.key-epoch",
                    "pending 目录必须保持旧活动 keyEpoch",
                ));
            }
            let rotation = candidate
                .rotation
                .as_ref()
                .ok_or_else(|| err(CODE, "pending 目录缺少 rotation"))?;
            let Some((initiator_member, _)) =
                previous.device_entry(&rotation.initiated_by_device_id)
            else {
                return Err(err(CODE, "轮换发起设备不在前序目录 active 设备中"));
            };
            if !OWNER_ADMIN_ROLES.contains(&initiator_member.role.as_str()) {
                return Err(err(CODE, "轮换发起设备在前序目录中不是 Owner/Admin"));
            }
        }
        ("pending", "steady") => {
            let rotation = previous
                .rotation
                .as_ref()
                .ok_or_else(|| err(CODE, "pending 前序目录缺少 rotation"))?;
            if candidate.key_epoch != previous.key_epoch.saturating_add(1)
                || candidate.key_epoch != rotation.target_epoch
            {
                return Err(err(
                    "workspace.key-epoch",
                    "轮换完成目录的 keyEpoch 必须等于 targetEpoch",
                ));
            }
        }
        ("pending", "pending") => {
            return Err(err(
                "workspace.key-epoch",
                "已存在未完成轮换，禁止再次进入 pending",
            ));
        }
        _ => return Err(err(CODE, "目录 rotationState 不受支持")),
    }
    Ok(())
}
