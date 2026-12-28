//! 工作区密钥信封 `WorkspaceKeyEnvelope`（schema 1，ADR 0102 §5）。
//!
//! 算法：X25519（临时密钥对 × 收件设备协商公钥）+ HKDF-SHA256 + AES-256-GCM，
//! 域分离承诺 `keyCommitment` 绑定 `workspaceId|keyEpoch`，发送设备 Ed25519 签名覆盖
//! 除 `signature` 外的完整规范信封。未知套件一律 fail-closed。

use super::canonical::*;
use super::directory::WorkspaceDirectory;
use crate::error::KernelError;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
pub const ENVELOPE_WK_BYTES: usize = 32;
pub const ENVELOPE_CIPHERTEXT_BYTES: usize = 32 + 16;
const CODE: &str = "workspace.key-envelope";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceKeyEnvelope {
    pub format: String,
    pub schema: u32,
    pub workspace_id: String,
    pub envelope_id: String,
    pub member_id: String,
    pub device_id: String,
    pub key_epoch: u64,
    pub recipient_key_agreement_public_key: String,
    pub ephemeral_public_key: String,
    pub nonce: String,
    pub ciphertext: String,
    pub key_commitment: String,
    pub sender_device_id: String,
    pub crypto_suite: String,
    pub created_at_ms: u64,
    pub signature: String,
}

impl WorkspaceKeyEnvelope {
    pub fn validate_shape(&self) -> Result<(), KernelError> {
        if self.format != KEY_ENVELOPE_FORMAT {
            return Err(err("workspace.unsupported", "密钥信封 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err("workspace.unsupported", "密钥信封 schema 不受支持"));
        }
        if self.crypto_suite != SUITE_ENVELOPE_V1 {
            return Err(err(
                "workspace.unsupported",
                "密钥信封 cryptoSuite 不受支持",
            ));
        }
        validate_workspace_id(&self.workspace_id, CODE)?;
        validate_envelope_id(&self.envelope_id, "envelopeId", CODE)?;
        validate_account_id(&self.member_id, "memberId", CODE)?;
        validate_device_id(&self.device_id, "deviceId", CODE)?;
        validate_device_id(&self.sender_device_id, "senderDeviceId", CODE)?;
        if self.key_epoch == 0 {
            return Err(err(CODE, "keyEpoch 必须 >= 1"));
        }
        if self.created_at_ms == 0 {
            return Err(err(CODE, "createdAtMs 必须大于 0"));
        }
        validate_x25519_public_hex(
            &self.recipient_key_agreement_public_key,
            "recipientKeyAgreementPublicKey",
            CODE,
        )?;
        validate_x25519_public_hex(&self.ephemeral_public_key, "ephemeralPublicKey", CODE)?;
        decode_lower_hex_exact::<12>(&self.nonce, "nonce", CODE)?;
        let ciphertext = decode_lower_hex_vec(&self.ciphertext, "ciphertext", CODE)?;
        if ciphertext.len() != ENVELOPE_CIPHERTEXT_BYTES {
            return Err(err(
                CODE,
                "ciphertext 长度必须为 48 字节（32B WK + 16B tag）",
            ));
        }
        decode_lower_hex_exact::<32>(&self.key_commitment, "keyCommitment", CODE)?;
        decode_lower_hex_exact::<64>(&self.signature, "signature", CODE)?;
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

    pub fn aad_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut value = serde_json::to_value(self)
            .map_err(|_| err("workspace.unsupported", "信封无法序列化"))?;
        value = remove_key(value, "ciphertext");
        value = remove_key(value, "signature");
        let canonical = canonicalize_value(&value)?;
        let mut out = Vec::with_capacity(DOMAIN_WORKSPACE_KEY_ENVELOPE.len() + 1 + canonical.len());
        out.extend_from_slice(DOMAIN_WORKSPACE_KEY_ENVELOPE.as_bytes());
        out.push(0);
        out.extend_from_slice(&canonical);
        Ok(out)
    }

    pub fn verify_signature(&self, sender_public_key_hex: &str) -> Result<(), KernelError> {
        self.validate_shape()?;
        verify_value_signature(
            sender_public_key_hex,
            DOMAIN_WORKSPACE_KEY_ENVELOPE,
            &self.unsigned_value(),
            &self.signature,
            CODE,
            "工作区密钥信封",
        )
    }
}

#[derive(Debug, Clone)]
pub struct EnvelopeSealInput {
    pub workspace_id: String,
    pub member_id: String,
    pub device_id: String,
    pub key_epoch: u64,
    pub recipient_kex_public_key_hex: String,
    pub sender_device_id: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct EnvelopeSealMaterial {
    pub envelope_id: String,
    pub ephemeral_secret_hex: String,
    pub nonce_hex: String,
}

/// 测试夹具/可重复向量用确定性材料；生产调用请用 `seal_workspace_key_envelope`。
pub fn seal_workspace_key_envelope_with_material(
    input: &EnvelopeSealInput,
    wk: &[u8; 32],
    sender_signing_secret_hex: &str,
    material: &EnvelopeSealMaterial,
) -> Result<WorkspaceKeyEnvelope, KernelError> {
    validate_workspace_id(&input.workspace_id, CODE)?;
    validate_account_id(&input.member_id, "memberId", CODE)?;
    validate_device_id(&input.device_id, "deviceId", CODE)?;
    validate_device_id(&input.sender_device_id, "senderDeviceId", CODE)?;
    validate_x25519_public_hex(
        &input.recipient_kex_public_key_hex,
        "recipientKeyAgreementPublicKey",
        CODE,
    )?;
    if input.key_epoch == 0 {
        return Err(err(CODE, "keyEpoch 必须 >= 1"));
    }
    let ephemeral_raw =
        decode_lower_hex_exact::<32>(&material.ephemeral_secret_hex, "ephemeralSecret", CODE)?;
    let nonce_raw = decode_lower_hex_exact::<12>(&material.nonce_hex, "nonce", CODE)?;
    let recipient_raw = decode_lower_hex_exact::<32>(
        &input.recipient_kex_public_key_hex,
        "recipientKeyAgreementPublicKey",
        CODE,
    )?;
    let recipient_public = X25519PublicKey::from(recipient_raw);
    let ephemeral_secret = StaticSecret::from(ephemeral_raw);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

    let mut envelope = WorkspaceKeyEnvelope {
        format: KEY_ENVELOPE_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: input.workspace_id.clone(),
        envelope_id: material.envelope_id.clone(),
        member_id: input.member_id.clone(),
        device_id: input.device_id.clone(),
        key_epoch: input.key_epoch,
        recipient_key_agreement_public_key: input.recipient_kex_public_key_hex.clone(),
        ephemeral_public_key: hex::encode(ephemeral_public.to_bytes()),
        nonce: material.nonce_hex.clone(),
        ciphertext: String::new(),
        key_commitment: String::new(),
        sender_device_id: input.sender_device_id.clone(),
        crypto_suite: SUITE_ENVELOPE_V1.to_string(),
        created_at_ms: input.created_at_ms,
        signature: String::new(),
    };
    validate_envelope_id(&envelope.envelope_id, "envelopeId", CODE)?;
    if envelope.created_at_ms == 0 {
        return Err(err(CODE, "createdAtMs 必须大于 0"));
    }
    let shared = ephemeral_secret.diffie_hellman(&recipient_public);
    if !shared.was_contributory() {
        return Err(err(CODE, "X25519 协商失败（低阶/全零共享值）"));
    }
    let shared_bytes: [u8; 32] = shared.to_bytes();
    let salt = envelope_salt_bytes(&input.workspace_id, input.key_epoch);
    let info = envelope_info_bytes(
        &input.workspace_id,
        &input.member_id,
        &input.device_id,
        &input.recipient_kex_public_key_hex,
    );
    let enc_key = envelope_enc_key(&shared_bytes, &salt, &info)?;
    envelope.key_commitment = workspace_key_commitment(wk, &input.workspace_id, input.key_epoch);
    let aad = envelope.aad_bytes()?;
    let cipher =
        Aes256Gcm::new_from_slice(&enc_key).map_err(|_| err(CODE, "信封加密初始化失败"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: wk.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| err(CODE, "信封加密失败"))?;
    if ciphertext.len() != ENVELOPE_CIPHERTEXT_BYTES {
        return Err(err(CODE, "信封密文长度异常"));
    }
    envelope.ciphertext = hex::encode(&ciphertext);
    let canonical = canonicalize_value(&envelope.unsigned_value())?;
    let message = domain_separated_message(DOMAIN_WORKSPACE_KEY_ENVELOPE, &canonical);
    let sender_secret = ed25519_secret_from_hex(sender_signing_secret_hex, CODE)?;
    envelope.signature = sign_message_hex(&sender_secret, &message);
    envelope.validate_shape()?;
    Ok(envelope)
}

/// 随机材料封装（CSPRNG）。
pub fn seal_workspace_key_envelope(
    input: &EnvelopeSealInput,
    wk: &[u8; 32],
    sender_signing_secret_hex: &str,
) -> Result<WorkspaceKeyEnvelope, KernelError> {
    let envelope_id = format!("we_{}", hex::encode(random_bytes::<16>()));
    let ephemeral_secret = hex::encode(random_bytes::<32>());
    let nonce = hex::encode(random_bytes::<12>());
    let material = EnvelopeSealMaterial {
        envelope_id,
        ephemeral_secret_hex: ephemeral_secret,
        nonce_hex: nonce,
    };
    seal_workspace_key_envelope_with_material(input, wk, sender_signing_secret_hex, &material)
}

fn envelope_salt_bytes(workspace_id: &str, key_epoch: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"hivepost/workspace-key-envelope/salt/v1|");
    hasher.update(workspace_id.as_bytes());
    hasher.update(b"|");
    hasher.update(key_epoch.to_string().as_bytes());
    hasher.finalize().into()
}

fn envelope_info_bytes(
    workspace_id: &str,
    member_id: &str,
    device_id: &str,
    recipient_kex_public_key_hex: &str,
) -> Vec<u8> {
    format!(
        "hivepost/workspace-key-envelope/v1|{workspace_id}|{member_id}|{device_id}|{recipient_kex_public_key_hex}"
    )
    .into_bytes()
}

fn envelope_enc_key(
    shared: &[u8; 32],
    salt: &[u8; 32],
    info: &[u8],
) -> Result<[u8; 32], KernelError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .map_err(|_| err(CODE, "信封 HKDF 派生失败"))?;
    Ok(out)
}

/// `keyCommitment = HMAC-SHA256(HKDF-SHA256(∅, WK_E, "hivepost/workspace-key-commitment/v1"), workspaceId + "|" + keyEpoch)`。
pub fn workspace_key_commitment(wk: &[u8; 32], workspace_id: &str, key_epoch: u64) -> String {
    let hk = Hkdf::<Sha256>::new(None, wk);
    let mut k_commit = [0u8; 32];
    hk.expand(DOMAIN_WORKSPACE_KEY_COMMITMENT.as_bytes(), &mut k_commit)
        .expect("32-byte HKDF output is always valid");
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&k_commit).expect("HMAC accepts any key length");
    mac.update(format!("{workspace_id}|{key_epoch}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[derive(Debug, Clone)]
pub struct EnvelopeExpectations<'a> {
    pub workspace_id: &'a str,
    pub member_id: &'a str,
    pub device_id: &'a str,
    pub key_epoch: u64,
    pub sender_device_id: &'a str,
    pub recipient_kex_public_key_hex: &'a str,
}

pub fn open_workspace_key_envelope(
    envelope: &WorkspaceKeyEnvelope,
    recipient_kex_secret_hex: &str,
    expectations: &EnvelopeExpectations<'_>,
    sender_sig_public_key_hex: &str,
) -> Result<[u8; 32], KernelError> {
    envelope.validate_shape()?;
    if envelope.workspace_id != expectations.workspace_id
        || envelope.member_id != expectations.member_id
        || envelope.device_id != expectations.device_id
        || envelope.key_epoch != expectations.key_epoch
        || envelope.sender_device_id != expectations.sender_device_id
        || envelope.recipient_key_agreement_public_key != expectations.recipient_kex_public_key_hex
    {
        return Err(err(CODE, "信封身份/epoch/收件公钥与期望不匹配"));
    }
    let recipient_secret_raw =
        decode_lower_hex_exact::<32>(recipient_kex_secret_hex, "recipientKexSecret", CODE)?;
    let recipient_secret = StaticSecret::from(recipient_secret_raw);
    let derived_recipient_public = hex::encode(X25519PublicKey::from(&recipient_secret).to_bytes());
    if derived_recipient_public != envelope.recipient_key_agreement_public_key {
        return Err(err(CODE, "本地 X25519 私钥与信封收件公钥不匹配"));
    }
    envelope.verify_signature(sender_sig_public_key_hex)?;
    let ephemeral_raw =
        decode_lower_hex_exact::<32>(&envelope.ephemeral_public_key, "ephemeralPublicKey", CODE)?;
    let ephemeral_public = X25519PublicKey::from(ephemeral_raw);
    let shared = recipient_secret.diffie_hellman(&ephemeral_public);
    if !shared.was_contributory() {
        return Err(err(CODE, "X25519 协商失败（低阶/全零共享值）"));
    }
    let shared_bytes: [u8; 32] = shared.to_bytes();
    let salt = envelope_salt_bytes(&envelope.workspace_id, envelope.key_epoch);
    let info = envelope_info_bytes(
        &envelope.workspace_id,
        &envelope.member_id,
        &envelope.device_id,
        &envelope.recipient_key_agreement_public_key,
    );
    let enc_key = envelope_enc_key(&shared_bytes, &salt, &info)?;
    let nonce_raw = decode_lower_hex_exact::<12>(&envelope.nonce, "nonce", CODE)?;
    let ciphertext = decode_lower_hex_vec(&envelope.ciphertext, "ciphertext", CODE)?;
    let aad = envelope.aad_bytes()?;
    let cipher =
        Aes256Gcm::new_from_slice(&enc_key).map_err(|_| err(CODE, "信封解密初始化失败"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: ciphertext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| err(CODE, "信封解密失败（AAD/密文/密钥不匹配）"))?;
    if plaintext.len() != ENVELOPE_WK_BYTES {
        return Err(err(CODE, "信封明文长度异常"));
    }
    let mut wk = [0u8; 32];
    wk.copy_from_slice(&plaintext);
    let expected_commitment =
        workspace_key_commitment(&wk, &envelope.workspace_id, envelope.key_epoch);
    if expected_commitment != envelope.key_commitment {
        return Err(err(CODE, "信封 keyCommitment 校验失败"));
    }
    Ok(wk)
}

/// 按目录做外层校验：收件设备 active 且公钥/成员匹配；发送者为 active Owner/Admin；
/// epoch 为当前活动 epoch（pending 时允许目标 epoch 信封）；再用发送设备公钥验签。
pub fn verify_envelope_for_directory(
    envelope: &WorkspaceKeyEnvelope,
    directory: &WorkspaceDirectory,
) -> Result<(), KernelError> {
    envelope.validate_shape()?;
    if envelope.workspace_id != directory.workspace_id {
        return Err(err(CODE, "信封 workspaceId 与目录不一致"));
    }
    let (recipient_member, recipient_device) = directory
        .device_entry(&envelope.device_id)
        .ok_or_else(|| err(CODE, "收件设备不在目录 active 设备中"))?;
    if recipient_member.account_id != envelope.member_id {
        return Err(err(CODE, "信封 memberId 与收件设备成员不一致"));
    }
    if recipient_device.kex_public_key != envelope.recipient_key_agreement_public_key {
        return Err(err(CODE, "信封收件公钥与目录设备公钥不一致"));
    }
    let (sender_member, sender_device) = directory
        .device_entry(&envelope.sender_device_id)
        .ok_or_else(|| err(CODE, "发送设备不在目录 active 设备中"))?;
    if !OWNER_ADMIN_ROLES.contains(&sender_member.role.as_str()) {
        return Err(err(CODE, "发送设备不属于 Owner/Admin"));
    }
    let epoch_allowed = envelope.key_epoch == directory.key_epoch
        || (directory.rotation_state == "pending"
            && directory
                .rotation
                .as_ref()
                .is_some_and(|rotation| envelope.key_epoch == rotation.target_epoch));
    if !epoch_allowed {
        return Err(err(CODE, "信封 keyEpoch 不是当前活动或轮换目标 epoch"));
    }
    envelope.verify_signature(&sender_device.sig_public_key)
}

/// 便捷入口：先按目录校验，再用目录内记录的公钥与期望打开信封。
pub fn open_workspace_key_envelope_for_directory(
    envelope: &WorkspaceKeyEnvelope,
    recipient_kex_secret_hex: &str,
    directory: &WorkspaceDirectory,
) -> Result<[u8; 32], KernelError> {
    verify_envelope_for_directory(envelope, directory)?;
    let (_, sender_device) = directory
        .device_entry(&envelope.sender_device_id)
        .ok_or_else(|| err(CODE, "发送设备不在目录 active 设备中"))?;
    let expectations = EnvelopeExpectations {
        workspace_id: &directory.workspace_id,
        member_id: &envelope.member_id,
        device_id: &envelope.device_id,
        key_epoch: envelope.key_epoch,
        sender_device_id: &envelope.sender_device_id,
        recipient_kex_public_key_hex: &envelope.recipient_key_agreement_public_key,
    };
    open_workspace_key_envelope(
        envelope,
        recipient_kex_secret_hex,
        &expectations,
        &sender_device.sig_public_key,
    )
}

pub fn parse_workspace_key_envelope(bytes: &[u8]) -> Result<WorkspaceKeyEnvelope, KernelError> {
    if bytes.is_empty() || bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(err(CODE, "信封为空或超过 16 KiB 上限"));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| err(CODE, "信封不是合法 JSON"))?;
    let envelope: WorkspaceKeyEnvelope =
        serde_json::from_value(value).map_err(|_| err(CODE, "信封字段非法或含未知字段"))?;
    envelope.validate_shape()?;
    Ok(envelope)
}
