//! 通用摘要与规范化工具：内容寻址哈希、JCS 子集规范化与 Ed25519 验签原语。

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vodozemac::{Ed25519PublicKey, Ed25519Signature};

use crate::error::KernelError;

pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// 内容 SHA-256 十六进制小写摘要。
pub fn content_sha256_hex(content: &[u8]) -> String {
    hex::encode(Sha256::digest(content))
}

/// 字节 SHA-256 十六进制小写摘要（与 `content_sha256_hex` 同义）。
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// JCS 子集规范化（对象键排序、无浮点数、字符串按 JSON 转义）。
pub fn canonicalize(value: &Value) -> Result<String, KernelError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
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
                return Err(KernelError::coded(
                    "digest.canonical",
                    "规范化 DTO 内不允许浮点数",
                ));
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

fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.as_bytes()).ok()
}

fn raw_from_spki(encoded: &str, prefix: &[u8; 12]) -> Option<[u8; 32]> {
    let bytes = b64url_decode(encoded)?;
    if bytes.len() != 44 || &bytes[..12] != prefix {
        return None;
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes[12..]);
    Some(raw)
}

/// Ed25519 验签：`ed25519_spki` 为 SPKI DER 的 base64url，`signature` 为签名 base64url，
/// 被签对象经 `canonicalize` 规范化。
pub fn verify_signature(ed25519_spki: &str, signed: &Value, signature: &str) -> bool {
    let Some(pub_raw) = raw_from_spki(ed25519_spki, &ED25519_SPKI_PREFIX) else {
        return false;
    };
    let Ok(pubkey) = Ed25519PublicKey::from_slice(&pub_raw) else {
        return false;
    };
    let Some(sig_raw) = b64url_decode(signature) else {
        return false;
    };
    let Ok(sig) = Ed25519Signature::from_slice(&sig_raw) else {
        return false;
    };
    let Ok(message) = canonicalize(signed) else {
        return false;
    };
    pubkey.verify(message.as_bytes(), &sig).is_ok()
}
