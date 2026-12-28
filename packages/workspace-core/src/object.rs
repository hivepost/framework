//! 工作区密文对象容器 `HPWOBJ01`（ADR 0102 §6，2026-12-20 裁决 B）。
//!
//! `headerJson` 只放加密前参数（不含任何密文派生值），全部 header 字段进入 AAD；
//! 密文完整性由 AES-256-GCM tag + 容器外按实际字节计算的 `containerDigest` 保证。

use super::canonical::*;
use crate::error::KernelError;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

pub const OBJECT_MAGIC: &[u8; 8] = b"HPWOBJ01";
pub const MAX_OBJECT_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_OBJECT_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const OBJECT_NONCE_BYTES: usize = 12;
pub const OBJECT_TAG_BYTES: usize = 16;
pub const OBJECT_MIN_CIPHERTEXT_BYTES: usize = OBJECT_TAG_BYTES;
pub const MAX_OBJECT_KEY_LEN: usize = 160;
pub const OBJECT_KEY_PREFIXES: [&str; 7] = [
    "record", "version", "asset", "evidence", "fact", "sync", "other",
];
pub const OBJECT_TYPES: [&str; 7] = [
    "record_meta",
    "version_body",
    "asset",
    "evidence_meta",
    "fact_segment",
    "sync_envelope",
    "other",
];

const CODE: &str = "workspace.object";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceObjectHeader {
    pub format: String,
    pub schema: u32,
    pub workspace_id: String,
    pub object_key: String,
    pub object_type: String,
    pub key_epoch: u64,
    pub crypto_suite: String,
    pub nonce: String,
}

impl WorkspaceObjectHeader {
    pub fn validate_fields(&self) -> Result<(), KernelError> {
        if self.format != WORKSPACE_OBJECT_FORMAT {
            return Err(err("workspace.unsupported", "对象容器 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err("workspace.unsupported", "对象容器 schema 不受支持"));
        }
        if self.crypto_suite != SUITE_AES256GCM_V1 {
            return Err(err(
                "workspace.unsupported",
                "对象容器 cryptoSuite 不受支持",
            ));
        }
        validate_workspace_id(&self.workspace_id, CODE)?;
        validate_object_key(&self.object_key)?;
        if !OBJECT_TYPES.contains(&self.object_type.as_str()) {
            return Err(err(CODE, "objectType 不在白名单内"));
        }
        if self.key_epoch == 0 {
            return Err(err(CODE, "keyEpoch 必须 >= 1"));
        }
        decode_lower_hex_exact::<12>(&self.nonce, "nonce", CODE)?;
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }
}

pub fn validate_object_key(object_key: &str) -> Result<(), KernelError> {
    if object_key.is_empty() || object_key.len() > MAX_OBJECT_KEY_LEN {
        return Err(err(CODE, "objectKey 长度非法"));
    }
    if object_key.contains("..") || object_key.contains('\0') {
        return Err(err(CODE, "objectKey 不得包含 .. 或 NUL"));
    }
    let mut parts = object_key.split('/');
    let prefix = parts.next().unwrap_or_default();
    let tail = parts.next().unwrap_or_default();
    if parts.next().is_some() {
        return Err(err(CODE, "objectKey 只能包含一个斜杠"));
    }
    if !OBJECT_KEY_PREFIXES.contains(&prefix) {
        return Err(err(CODE, "objectKey 前缀不在白名单内"));
    }
    if tail.is_empty() || tail.chars().count() > MAX_OBJECT_KEY_LEN {
        return Err(err(CODE, "objectKey 后半段长度非法"));
    }
    if !tail
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(err(CODE, "objectKey 后半段含非法字符"));
    }
    Ok(())
}

pub fn derive_object_key(
    wk: &[u8; 32],
    workspace_id: &str,
    key_epoch: u64,
    object_type: &str,
    object_key: &str,
) -> Result<[u8; 32], KernelError> {
    let info = format!(
        "hivepost-workspace-object/v1|{workspace_id}|{key_epoch}|{object_type}|{object_key}"
    );
    let hk = Hkdf::<Sha256>::new(Some(workspace_id.as_bytes()), wk);
    let mut out = [0u8; 32];
    hk.expand(info.as_bytes(), &mut out)
        .map_err(|_| err(CODE, "对象内容密钥 HKDF 派生失败"))?;
    Ok(out)
}

pub fn object_aad(header: &WorkspaceObjectHeader) -> Result<Vec<u8>, KernelError> {
    let canonical = header.canonical_json()?;
    let mut out = Vec::with_capacity(DOMAIN_WORKSPACE_OBJECT.len() + 1 + canonical.len());
    out.extend_from_slice(DOMAIN_WORKSPACE_OBJECT.as_bytes());
    out.push(0);
    out.extend_from_slice(&canonical);
    Ok(out)
}

pub struct ParsedWorkspaceObject<'a> {
    pub header: WorkspaceObjectHeader,
    pub header_bytes: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// 纯结构解析与校验（不持有 WK，不解密）。
pub fn parse_workspace_object(bytes: &[u8]) -> Result<ParsedWorkspaceObject<'_>, KernelError> {
    if bytes.len() > MAX_OBJECT_FILE_BYTES {
        return Err(err(
            "workspace.object-too-large",
            "对象容器超过 16 MiB 上限",
        ));
    }
    if bytes.len() < 8 + 4 {
        return Err(err(CODE, "对象容器过短"));
    }
    if &bytes[..8] != OBJECT_MAGIC {
        return Err(err(CODE, "对象容器 magic 非法"));
    }
    let header_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if header_len == 0 || header_len > MAX_OBJECT_HEADER_BYTES {
        return Err(err(CODE, "headerLen 必须在 1..=16384"));
    }
    let header_end = 12usize
        .checked_add(header_len)
        .ok_or_else(|| err(CODE, "headerLen 溢出"))?;
    if header_end > bytes.len() {
        return Err(err(CODE, "对象容器被截断（header 不完整）"));
    }
    let header_bytes = &bytes[12..header_end];
    let header_text =
        std::str::from_utf8(header_bytes).map_err(|_| err(CODE, "headerJson 不是合法 UTF-8"))?;
    let value: Value =
        serde_json::from_str(header_text).map_err(|_| err(CODE, "headerJson 不是合法 JSON"))?;
    let canonical = canonicalize_value(&value)?;
    if canonical != header_bytes {
        return Err(err(CODE, "headerJson 必须是 JCS 规范 JSON"));
    }
    let header: WorkspaceObjectHeader =
        serde_json::from_value(value).map_err(|_| err(CODE, "header 字段非法或含未知字段"))?;
    header.validate_fields()?;
    let ciphertext = &bytes[header_end..];
    if ciphertext.len() < OBJECT_MIN_CIPHERTEXT_BYTES {
        return Err(err(CODE, "ciphertext 长度不足 16 字节（缺少 GCM tag）"));
    }
    Ok(ParsedWorkspaceObject {
        header,
        header_bytes,
        ciphertext,
    })
}

/// `containerDigest = SHA-256(offset 12+N 到文件末尾的 ciphertext 字节，含 16B tag)`。
pub fn container_digest(bytes: &[u8]) -> Result<String, KernelError> {
    if bytes.len() > MAX_OBJECT_FILE_BYTES {
        return Err(err(
            "workspace.object-too-large",
            "对象容器超过 16 MiB 上限",
        ));
    }
    if bytes.len() < 12 || &bytes[..8] != OBJECT_MAGIC {
        return Err(err(CODE, "对象容器 magic 或长度非法"));
    }
    let header_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if header_len == 0 || header_len > MAX_OBJECT_HEADER_BYTES {
        return Err(err(CODE, "headerLen 必须在 1..=16384"));
    }
    let start = 12usize
        .checked_add(header_len)
        .ok_or_else(|| err(CODE, "headerLen 溢出"))?;
    if start > bytes.len() {
        return Err(err(CODE, "对象容器被截断（header 不完整）"));
    }
    Ok(sha256_hex(&bytes[start..]))
}

/// 服务端/上传入口的纯校验：结构/套件/尺寸/objectKey/epoch；并返回按实际字节计算的容器摘要。
pub fn validate_workspace_object_for_write(
    bytes: &[u8],
    expected_workspace_id: &str,
    active_key_epoch: u64,
) -> Result<(WorkspaceObjectHeader, String), KernelError> {
    let parsed = parse_workspace_object(bytes)?;
    if parsed.header.workspace_id != expected_workspace_id {
        return Err(err(CODE, "对象 workspaceId 与目标工作区不一致"));
    }
    if parsed.header.key_epoch != active_key_epoch {
        return Err(err(
            "workspace.key-epoch",
            "对象 keyEpoch 必须等于当前活动 epoch（轮换 pending 期间禁止新写入）",
        ));
    }
    Ok((parsed.header, container_digest(bytes)?))
}

pub fn seal_workspace_object(
    wk: &[u8; 32],
    workspace_id: &str,
    object_key: &str,
    object_type: &str,
    key_epoch: u64,
    active_key_epoch: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, KernelError> {
    let nonce = hex::encode(random_bytes::<12>());
    seal_workspace_object_with_material(
        wk,
        workspace_id,
        object_key,
        object_type,
        key_epoch,
        active_key_epoch,
        plaintext,
        &nonce,
    )
}

/// 确定性 nonce 版本（仅测试夹具/重复向量）；生产请用随机版本。
pub fn seal_workspace_object_with_material(
    wk: &[u8; 32],
    workspace_id: &str,
    object_key: &str,
    object_type: &str,
    key_epoch: u64,
    active_key_epoch: u64,
    plaintext: &[u8],
    nonce_hex: &str,
) -> Result<Vec<u8>, KernelError> {
    let header = WorkspaceObjectHeader {
        format: WORKSPACE_OBJECT_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: workspace_id.to_string(),
        object_key: object_key.to_string(),
        object_type: object_type.to_string(),
        key_epoch,
        crypto_suite: SUITE_AES256GCM_V1.to_string(),
        nonce: nonce_hex.to_string(),
    };
    header.validate_fields()?;
    if key_epoch != active_key_epoch {
        return Err(err(
            "workspace.key-epoch",
            "对象 keyEpoch 必须等于当前活动 epoch（轮换 pending 期间禁止新写入）",
        ));
    }
    let nonce_raw = decode_lower_hex_exact::<12>(nonce_hex, "nonce", CODE)?;
    let header_bytes = header.canonical_json()?;
    if header_bytes.is_empty() || header_bytes.len() > MAX_OBJECT_HEADER_BYTES {
        return Err(err(CODE, "headerJson 超过 16384 字节上限"));
    }
    let ciphertext_len = plaintext
        .len()
        .checked_add(OBJECT_TAG_BYTES)
        .ok_or_else(|| err("workspace.object-too-large", "对象大小溢出"))?;
    let total_len = 12usize
        .checked_add(header_bytes.len())
        .and_then(|v| v.checked_add(ciphertext_len))
        .ok_or_else(|| err("workspace.object-too-large", "对象大小溢出"))?;
    if total_len > MAX_OBJECT_FILE_BYTES {
        return Err(err(
            "workspace.object-too-large",
            "对象容器超过 16 MiB 上限（含 12B 头前缀、header 与 16B tag）",
        ));
    }
    let object_key_bytes = derive_object_key(wk, workspace_id, key_epoch, object_type, object_key)?;
    let aad = object_aad(&header)?;
    let cipher = Aes256Gcm::new_from_slice(&object_key_bytes)
        .map_err(|_| err(CODE, "对象加密初始化失败"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| err(CODE, "对象加密失败"))?;
    if ciphertext.len() != ciphertext_len {
        return Err(err(CODE, "对象密文长度异常"));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(OBJECT_MAGIC);
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// 客户端读取：解析校验 + 派生内容密钥 + 验证 AAD/tag 解密。
/// `expected_key_epoch = Some(e)` 时要求 header.keyEpoch == e（否则 `workspace.key-epoch`）。
pub fn open_workspace_object(
    wk: &[u8; 32],
    bytes: &[u8],
    expected_workspace_id: &str,
    expected_key_epoch: Option<u64>,
) -> Result<(WorkspaceObjectHeader, Vec<u8>), KernelError> {
    let parsed = parse_workspace_object(bytes)?;
    if parsed.header.workspace_id != expected_workspace_id {
        return Err(err(CODE, "对象 workspaceId 与期望不一致"));
    }
    if let Some(expected) = expected_key_epoch {
        if parsed.header.key_epoch != expected {
            return Err(err(
                "workspace.key-epoch",
                "对象 keyEpoch 与期望 epoch 不一致（拒绝跨 epoch 解密/旧 epoch 写入）",
            ));
        }
    }
    let key = derive_object_key(
        wk,
        &parsed.header.workspace_id,
        parsed.header.key_epoch,
        &parsed.header.object_type,
        &parsed.header.object_key,
    )?;
    let nonce_raw = decode_lower_hex_exact::<12>(&parsed.header.nonce, "nonce", CODE)?;
    let aad = object_aad(&parsed.header)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| err(CODE, "对象解密初始化失败"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: parsed.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            err(
                CODE,
                "对象解密失败（header AAD/tag/密钥不匹配或密文被篡改）",
            )
        })?;
    Ok((parsed.header, plaintext))
}
