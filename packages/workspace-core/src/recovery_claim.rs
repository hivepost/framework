//! 工作区恢复准入声明 `WorkspaceRecoveryClaim`（ADR 0103 §4.1 / ADR 0104 §3.2，S1 恢复切片 B）。
//!
//! 纯格式/校验/签名层：由恢复新设备 Ed25519 私钥按域分离签名
//! `hivepost/workspace-recovery-claim/v1` 签发；服务端验证形状、字段与签名。
//! 未知字段 fail-closed，错误统一 `workspace.recovery-claim`。

use super::canonical::*;
use crate::error::KernelError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_RECOVERY_CLAIM_BYTES: usize = 8 * 1024;
const CODE: &str = "workspace.recovery-claim";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceRecoveryClaim {
    pub format: String,
    pub schema: u32,
    pub claim_id: String,
    pub workspace_id: String,
    pub account_id: String,
    pub new_device_id: String,
    pub root_public_key: String,
    pub previous_directory_sha256: String,
    pub target_directory_version: u64,
    pub key_epoch: u64,
    pub rotation_state: String,
    pub rotation_target_epoch: u64,
    pub recovery_version: u64,
    pub retained_epochs: Vec<u64>,
    pub issued_at_ms: u64,
    pub signature: String,
}

pub fn new_recovery_claim_id() -> String {
    format!("rc_{}", hex::encode(random_bytes::<16>()))
}

impl WorkspaceRecoveryClaim {
    pub fn validate_shape(&self) -> Result<(), KernelError> {
        if self.format != WORKSPACE_RECOVERY_CLAIM_FORMAT {
            return Err(err(CODE, "恢复准入声明 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err(CODE, "恢复准入声明 schema 不受支持"));
        }
        let Some(claim_hex) = self.claim_id.strip_prefix("rc_") else {
            return Err(err(CODE, "claimId 必须以 rc_ 开头"));
        };
        if !is_lower_hex_exact(claim_hex, 16) {
            return Err(err(CODE, "claimId 必须为 rc_ + 32 位小写十六进制"));
        }
        validate_workspace_id(&self.workspace_id, CODE)?;
        validate_account_id(&self.account_id, "accountId", CODE)?;
        validate_device_id(&self.new_device_id, "newDeviceId", CODE)?;
        validate_ed25519_public_hex(&self.root_public_key, "rootPublicKey", CODE)?;
        if !is_lower_hex_exact(&self.previous_directory_sha256, 32) {
            return Err(err(
                CODE,
                "previousDirectorySha256 必须为 64 位小写十六进制",
            ));
        }
        if self.target_directory_version < 2 {
            return Err(err(CODE, "targetDirectoryVersion 必须 >= 2"));
        }
        if self.key_epoch == 0 {
            return Err(err(CODE, "keyEpoch 必须 >= 1"));
        }
        if self.rotation_state != "pending" {
            return Err(err(CODE, "rotationState 必须为 pending"));
        }
        if self.rotation_target_epoch != self.key_epoch.saturating_add(1) {
            return Err(err(CODE, "rotationTargetEpoch 必须等于 keyEpoch + 1"));
        }
        if self.recovery_version < 2 {
            return Err(err(CODE, "recoveryVersion 必须 >= 2"));
        }
        if self.retained_epochs.is_empty() {
            return Err(err(CODE, "retainedEpochs 不能为空"));
        }
        let mut previous = 0u64;
        for epoch in &self.retained_epochs {
            if *epoch == 0 || *epoch <= previous {
                return Err(err(CODE, "retainedEpochs 必须升序去重且 >= 1"));
            }
            previous = *epoch;
        }
        if self.issued_at_ms == 0 {
            return Err(err(CODE, "issuedAtMs 必须大于 0"));
        }
        decode_lower_hex_exact::<64>(&self.signature, "signature", CODE)?;
        if self.canonical_json()?.len() > MAX_RECOVERY_CLAIM_BYTES {
            return Err(err(CODE, "恢复准入声明超过 8 KiB 上限"));
        }
        Ok(())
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

    /// 用 `newDeviceId` 的 Ed25519 私钥签名并覆盖 `signature`。
    pub fn sign(&mut self, signer_secret_hex: &str) -> Result<(), KernelError> {
        self.signature = "0".repeat(128);
        self.validate_shape()?;
        let secret = ed25519_secret_from_hex(signer_secret_hex, CODE)?;
        let canonical = canonicalize_value(&self.unsigned_value())?;
        let message = domain_separated_message(DOMAIN_WORKSPACE_RECOVERY_CLAIM, &canonical);
        self.signature = sign_message_hex(&secret, &message);
        self.verify_signature(&hex::encode(secret.verifying_key().to_bytes()))
    }

    pub fn verify_signature(&self, device_sig_public_key_hex: &str) -> Result<(), KernelError> {
        self.validate_shape()?;
        verify_value_signature(
            device_sig_public_key_hex,
            DOMAIN_WORKSPACE_RECOVERY_CLAIM,
            &self.unsigned_value(),
            &self.signature,
            CODE,
            "恢复准入声明",
        )
    }
}

pub fn parse_workspace_recovery_claim(bytes: &[u8]) -> Result<WorkspaceRecoveryClaim, KernelError> {
    if bytes.is_empty() || bytes.len() > MAX_RECOVERY_CLAIM_BYTES {
        return Err(err(CODE, "恢复准入声明为空或超过 8 KiB 上限"));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| err(CODE, "恢复准入声明不是合法 JSON"))?;
    let claim: WorkspaceRecoveryClaim =
        serde_json::from_value(value).map_err(|_| err(CODE, "恢复准入声明字段非法或含未知字段"))?;
    claim.validate_shape()?;
    Ok(claim)
}
