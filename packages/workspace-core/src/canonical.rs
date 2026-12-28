//! JCS-1 规范化、域分离哈希/签名与通用编码校验（ADR 0102 §2）。
//!
//! 所有签名与哈希输入均为规范化字节串，与内核 `archive::canonicalize` 保持一致；
//! 二进制字段统一使用**小写**十六进制（无 `0x` 前缀）。

use crate::error::KernelError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
#[cfg(not(target_arch = "wasm32"))]
use rand::rngs::OsRng;
#[cfg(not(target_arch = "wasm32"))]
use rand::RngCore;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_arch = "wasm32")]
extern "C" {
    #[link_name = "hivepost_host_random"]
    fn host_random(ptr: *mut u8, len: usize) -> i32;
    #[link_name = "hivepost_host_now_ms"]
    fn host_now_ms() -> f64;
}

pub const JCS_VERSION: &str = "jcs-1";

pub const DOMAIN_DEVICE_CREDENTIAL: &str = "hivepost/device-credential/v1";
pub const DOMAIN_DEVICE_FINGERPRINT: &str = "hivepost/device-fingerprint/v1";
pub const DOMAIN_WORKSPACE_DIRECTORY: &str = "hivepost/workspace-directory/v1";
pub const DOMAIN_WORKSPACE_KEY_ENVELOPE: &str = "hivepost/workspace-key-envelope/v1";
pub const DOMAIN_WORKSPACE_KEY_COMMITMENT: &str = "hivepost/workspace-key-commitment/v1";
pub const DOMAIN_WORKSPACE_OBJECT: &str = "hivepost/workspace-object/v1";
pub const DOMAIN_WORKSPACE_RECOVERY: &str = "hivepost/workspace-recovery/v1";
pub const DOMAIN_WORKSPACE_RECOVERY_CLAIM: &str = "hivepost/workspace-recovery-claim/v1";
pub const DOMAIN_WORKSPACE_DEVICE_KEYS: &str = "hivepost/workspace-device-keys/v1";
pub const DOMAIN_ACCOUNT_ROOT_RECOVERY: &str = "hivepost/account-root-recovery/v1";

pub const DEVICE_CREDENTIAL_FORMAT: &str = "hivepost-device-credential";
pub const WORKSPACE_DIRECTORY_FORMAT: &str = "hivepost-workspace-directory";
pub const KEY_ENVELOPE_FORMAT: &str = "hivepost-workspace-key-envelope";
pub const WORKSPACE_OBJECT_FORMAT: &str = "hivepost-workspace-object";
pub const RECOVERY_PACKAGE_FORMAT: &str = "hivepost-workspace-recovery-package";
pub const KEYRING_FORMAT: &str = "hivepost-workspace-keyring";
pub const DEVICE_QR_FORMAT: &str = "hivepost-device-qr";
pub const DEVICE_KEYS_FORMAT: &str = "hivepost-workspace-device-keys";
pub const DEVICE_KEYS_PAYLOAD_FORMAT: &str = "hivepost-workspace-device-keys-payload";
pub const ACCOUNT_ROOT_RECOVERY_FORMAT: &str = "hivepost-account-root-recovery";
pub const ACCOUNT_ROOT_RECOVERY_PAYLOAD_FORMAT: &str = "hivepost-account-root-recovery-payload";
pub const WORKSPACE_RECOVERY_CLAIM_FORMAT: &str = "hivepost-workspace-recovery-claim";

pub const SCHEMA_V1: u32 = 1;

pub const SUITE_ED25519_V1: &str = "ed25519-v1";
pub const SUITE_X25519_HKDF_SHA256_V1: &str = "x25519-hkdf-sha256-v1";
pub const SUITE_AES256GCM_V1: &str = "aes-256-gcm-v1";
pub const SUITE_ENVELOPE_V1: &str = "x25519-hkdf-sha256-aes256gcm-v1";
pub const SUITE_RECOVERY_ARGON2_AES: &str = "argon2id+aes-256-gcm-v1";

pub const WORKSPACE_ROLES: [&str; 4] = [
    "workspace_owner",
    "workspace_admin",
    "workspace_editor",
    "workspace_viewer",
];
pub const OWNER_ADMIN_ROLES: [&str; 2] = ["workspace_owner", "workspace_admin"];

pub(crate) fn err(code: &'static str, message: impl Into<String>) -> KernelError {
    KernelError::coded(code, message)
}

pub fn now_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        let value = unsafe { host_now_ms() };
        if value.is_finite() && value > 0.0 {
            value as u64
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    #[cfg(target_arch = "wasm32")]
    {
        let status = unsafe { host_random(out.as_mut_ptr(), out.len()) };
        assert_eq!(status, 0, "hivepost_host_random failed");
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        OsRng.fill_bytes(&mut out);
    }
    out
}

/// `hivepost/<domain>/v1\n` + canonical bytes。
pub fn domain_separated_message(domain: &str, canonical_body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.len() + 1 + canonical_body.len());
    message.extend_from_slice(domain.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(canonical_body);
    message
}

/// `SHA-256(domain + "\n" + canonical bytes)`（小写 hex）。
pub fn domain_separated_hash_hex(domain: &str, canonical_body: &[u8]) -> String {
    sha256_hex(&domain_separated_message(domain, canonical_body))
}

pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>, KernelError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out.into_bytes())
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), KernelError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if let Some(i) = number.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = number.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(err("workspace.canonical", "工作区 DTO 内不允许浮点数"));
            }
        }
        Value::String(text) => {
            let encoded = serde_json::to_string(text)?;
            out.push_str(&encoded);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (idx, key) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(key.as_str())?;
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn canonicalize_serializable<T: Serialize>(value: &T) -> Result<Vec<u8>, KernelError> {
    let json = serde_json::to_value(value)
        .map_err(|_| err("workspace.unsupported", "对象无法序列化为 JSON"))?;
    canonicalize_value(&json)
}

pub(crate) fn is_lower_hex_digit(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

pub fn is_lower_hex_exact(value: &str, bytes_len: usize) -> bool {
    value.len() == bytes_len.saturating_mul(2) && value.bytes().all(is_lower_hex_digit)
}

pub(crate) fn decode_lower_hex_exact<const N: usize>(
    value: &str,
    field: &str,
    code: &'static str,
) -> Result<[u8; N], KernelError> {
    if !is_lower_hex_exact(value, N) {
        return Err(err(
            code,
            format!("{field} 必须为 {} 位小写十六进制", N * 2),
        ));
    }
    let bytes = hex::decode(value).map_err(|_| err(code, format!("{field} 不是合法十六进制")))?;
    let array: [u8; N] = bytes
        .try_into()
        .map_err(|_| err(code, format!("{field} 长度不符")))?;
    Ok(array)
}

pub(crate) fn decode_lower_hex_vec(
    value: &str,
    field: &str,
    code: &'static str,
) -> Result<Vec<u8>, KernelError> {
    if value.is_empty() || !value.len().is_multiple_of(2) || !value.bytes().all(is_lower_hex_digit)
    {
        return Err(err(
            code,
            format!("{field} 必须为非空且长度为偶数的小写十六进制"),
        ));
    }
    hex::decode(value).map_err(|_| err(code, format!("{field} 不是合法十六进制")))
}

pub(crate) fn validate_opaque_id(
    value: &str,
    field: &str,
    max_len: usize,
    code: &'static str,
) -> Result<(), KernelError> {
    if value.is_empty() || value.len() > max_len {
        return Err(err(code, format!("{field} 长度非法")));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(err(code, format!("{field} 含非法字符")));
    }
    Ok(())
}

pub fn validate_workspace_id(value: &str, code: &'static str) -> Result<(), KernelError> {
    if !value.starts_with("ws_") {
        return Err(err(code, "workspaceId 必须以 ws_ 开头"));
    }
    validate_opaque_id(value, "workspaceId", 128, code)
}

pub fn validate_account_id(
    value: &str,
    field: &str,
    code: &'static str,
) -> Result<(), KernelError> {
    validate_opaque_id(value, field, 128, code)
}

pub fn validate_device_id(value: &str, field: &str, code: &'static str) -> Result<(), KernelError> {
    let Some(hex_part) = value.strip_prefix("dv_") else {
        return Err(err(code, format!("{field} 必须以 dv_ 开头")));
    };
    if !is_lower_hex_exact(hex_part, 16) {
        return Err(err(code, format!("{field} 必须为 dv_ + 32 位小写十六进制")));
    }
    Ok(())
}

pub(crate) fn validate_envelope_id(
    value: &str,
    field: &str,
    code: &'static str,
) -> Result<(), KernelError> {
    let Some(hex_part) = value.strip_prefix("we_") else {
        return Err(err(code, format!("{field} 必须以 we_ 开头")));
    };
    if !is_lower_hex_exact(hex_part, 16) {
        return Err(err(code, format!("{field} 必须为 we_ + 32 位小写十六进制")));
    }
    Ok(())
}

pub fn validate_ed25519_public_hex(
    value: &str,
    field: &str,
    code: &'static str,
) -> Result<(), KernelError> {
    let raw = decode_lower_hex_exact::<32>(value, field, code)?;
    VerifyingKey::from_bytes(&raw)
        .map(|_| ())
        .map_err(|_| err(code, format!("{field} 不是合法 Ed25519 公钥")))
}

pub fn validate_x25519_public_hex(
    value: &str,
    field: &str,
    code: &'static str,
) -> Result<(), KernelError> {
    let raw = decode_lower_hex_exact::<32>(value, field, code)?;
    // X25519 全零/低阶点不是合法接收公钥（Edwards 类公开点由 ECDH 侧再拒绝全零共享值）。
    if raw.iter().all(|byte| *byte == 0) {
        return Err(err(code, format!("{field} 不能为全零 X25519 公钥")));
    }
    Ok(())
}

pub(crate) fn sign_message_hex(secret: &SigningKey, message: &[u8]) -> String {
    hex::encode(secret.sign(message).to_bytes())
}

pub(crate) fn verify_message_signature_hex(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
    code: &'static str,
    context: &str,
) -> Result<(), KernelError> {
    let public_raw = decode_lower_hex_exact::<32>(public_key_hex, "publicKey", code)?;
    let public_key = VerifyingKey::from_bytes(&public_raw)
        .map_err(|_| err(code, format!("{context} 签名公钥非法")))?;
    let signature_raw = decode_lower_hex_exact::<64>(signature_hex, "signature", code)?;
    let signature = Signature::from_bytes(&signature_raw);
    public_key
        .verify(message, &signature)
        .map_err(|_| err(code, format!("{context} 验签失败")))
}

pub(crate) fn remove_key(mut value: Value, key: &str) -> Value {
    if let Some(object) = value.as_object_mut() {
        object.remove(key);
    }
    value
}

pub(crate) fn verify_value_signature(
    public_key_hex: &str,
    domain: &str,
    unsigned_value: &Value,
    signature_hex: &str,
    code: &'static str,
    context: &str,
) -> Result<(), KernelError> {
    let canonical = canonicalize_value(unsigned_value)?;
    verify_message_signature_hex(
        public_key_hex,
        &domain_separated_message(domain, &canonical),
        signature_hex,
        code,
        context,
    )
}

pub(crate) fn ed25519_secret_from_hex(
    secret_hex: &str,
    code: &'static str,
) -> Result<SigningKey, KernelError> {
    let raw = decode_lower_hex_exact::<32>(secret_hex, "signingSecret", code)?;
    Ok(SigningKey::from_bytes(&raw))
}
