//! 工作区可携带导出格式 `hivepost-workspace-export` schema 1（ADR 0110 §5.8 / D10）。
//!
//! - 外层 JSON：`{format:"hivepost-workspace-export", schema:1, kdf:{alg:"argon2id",m,t,p,salt},
//!   nonce, ciphertext}`；
//! - AAD = `UTF8("hivepost-workspace-export/v1\0") + canonical(外层去掉 ciphertext)`；
//! - AES-256-GCM 密文含 16B tag；KDF 参数不低于 keystore 默认下限；
//! - 明文载荷（规范 JSON，`hivepost-workspace-export-payload` schema 1）：导出时间、
//!   工作区公开 slug/name、来源溯源（workspaceId/directoryVersion/directorySha256/keyEpoch）
//!   与按 `objectKey` 升序排列的解密后对象（`plaintextBase64` 为原始字节）。
//!
//! 载荷**不包含** WK、设备/账号根私钥、恢复码/保管人码、套件、信封、目录原文、成员/邀请、
//! 审计/事实。本模块只做纯格式/密码学（native 与 wasm32 共用），不做文件/网络 I/O。

use super::canonical::*;
use crate::error::KernelError;
use crate::object::{validate_object_key, OBJECT_TYPES};
use crate::vault_defaults::{
    normalize_password, DEFAULT_ARGON2_M, DEFAULT_ARGON2_P, DEFAULT_ARGON2_T,
};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub const WORKSPACE_EXPORT_FORMAT: &str = "hivepost-workspace-export";
pub const WORKSPACE_EXPORT_PAYLOAD_FORMAT: &str = "hivepost-workspace-export-payload";
/// 单文件上限 256 MiB（超出提示分拆/后续流式扩展）。
pub const MAX_WORKSPACE_EXPORT_FILE_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_WORKSPACE_EXPORT_OBJECTS: usize = 50_000;
const MAX_EXPORT_METADATA_BYTES: usize = 8 * 1024;
const EXPORT_AAD_PREFIX: &[u8] = b"hivepost-workspace-export/v1\0";
const CODE: &str = "workspace.export";
const UNSEAL_CODE: &str = "workspace.export";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceExportKdf {
    pub alg: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealedWorkspaceExport {
    pub format: String,
    pub schema: u32,
    pub kdf: WorkspaceExportKdf,
    pub nonce: String,
    pub ciphertext: String,
}

impl fmt::Debug for SealedWorkspaceExport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedWorkspaceExport")
            .field("format", &self.format)
            .field("schema", &self.schema)
            .field("kdf", &self.kdf)
            .field("nonce", &self.nonce)
            .field("ciphertext", &"<sealed>")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceExportWorkspace {
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceExportSource {
    pub workspace_id: String,
    pub directory_version: u64,
    pub directory_sha256: String,
    pub key_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceExportObject {
    pub object_key: String,
    pub object_type: String,
    pub metadata: Value,
    pub plaintext_sha256: String,
    pub byte_length: u64,
    pub plaintext_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceExportPayload {
    pub format: String,
    pub schema: u32,
    pub exported_at_ms: u64,
    pub workspace: WorkspaceExportWorkspace,
    pub source: WorkspaceExportSource,
    pub objects: Vec<WorkspaceExportObject>,
}

#[derive(Debug, Clone)]
pub struct WorkspaceExportSealMaterial {
    pub kdf_salt_hex: String,
    pub nonce_hex: String,
}

impl SealedWorkspaceExport {
    pub fn validate_shape(&self) -> Result<(), KernelError> {
        if self.format != WORKSPACE_EXPORT_FORMAT {
            return Err(err(CODE, "导出包 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err(CODE, "导出包 schema 不受支持"));
        }
        if self.kdf.alg != "argon2id" {
            return Err(err(CODE, "导出包 kdf.alg 不受支持"));
        }
        validate_export_kdf_params(self.kdf.m, self.kdf.t, self.kdf.p)?;
        decode_lower_hex_exact::<16>(&self.kdf.salt, "kdf.salt", CODE)?;
        decode_lower_hex_exact::<12>(&self.nonce, "nonce", CODE)?;
        let ciphertext = decode_lower_hex_vec(&self.ciphertext, "ciphertext", CODE)?;
        if ciphertext.len() < 16 {
            return Err(err(CODE, "导出包 ciphertext 少于 16B tag"));
        }
        Ok(())
    }

    pub fn aad_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut value = serde_json::to_value(self)
            .map_err(|_| err("workspace.unsupported", "导出包无法序列化"))?;
        value = remove_key(value, "ciphertext");
        let canonical = canonicalize_value(&value)?;
        let mut out = Vec::with_capacity(EXPORT_AAD_PREFIX.len() + canonical.len());
        out.extend_from_slice(EXPORT_AAD_PREFIX);
        out.extend_from_slice(&canonical);
        Ok(out)
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }
}

impl WorkspaceExportObject {
    /// 解码并校验单个对象载荷：key/type/metadata/sha256/长度/base64 自洽。
    pub fn decode_plaintext(&self) -> Result<Vec<u8>, KernelError> {
        validate_object_key(&self.object_key)?;
        if !OBJECT_TYPES.contains(&self.object_type.as_str()) {
            return Err(err(CODE, "导出对象 objectType 不在白名单内"));
        }
        if !self.metadata.is_object() {
            return Err(err(CODE, "导出对象 metadata 必须是 JSON 对象"));
        }
        let metadata_bytes = serde_json::to_vec(&self.metadata)
            .map_err(|_| err(CODE, "导出对象 metadata 编码非法"))?;
        if metadata_bytes.len() > MAX_EXPORT_METADATA_BYTES {
            return Err(err(CODE, "导出对象 metadata 超过 8 KiB 上限"));
        }
        if !is_lower_hex_exact(&self.plaintext_sha256, 32) {
            return Err(err(CODE, "导出对象 plaintextSha256 非法"));
        }
        let plaintext = BASE64
            .decode(self.plaintext_base64.as_bytes())
            .map_err(|_| err(CODE, "导出对象 plaintextBase64 不是合法 base64"))?;
        if plaintext.len() as u64 != self.byte_length {
            return Err(err(CODE, "导出对象 byteLength 与实际长度不一致"));
        }
        if plaintext.len() > crate::object::MAX_OBJECT_FILE_BYTES {
            return Err(err(CODE, "导出对象超过单对象 16 MiB 上限"));
        }
        if sha256_hex(&plaintext) != self.plaintext_sha256 {
            return Err(err(CODE, "导出对象 plaintextSha256 与实际内容不一致"));
        }
        Ok(plaintext)
    }
}

impl WorkspaceExportPayload {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.format != WORKSPACE_EXPORT_PAYLOAD_FORMAT {
            return Err(err("workspace.unsupported", "导出载荷 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err("workspace.unsupported", "导出载荷 schema 不受支持"));
        }
        if self.exported_at_ms == 0 {
            return Err(err(CODE, "导出载荷 exportedAtMs 非法"));
        }
        if self.workspace.slug.is_empty()
            || self.workspace.slug.len() > 128
            || self.workspace.slug.contains('\0')
        {
            return Err(err(CODE, "导出载荷 workspace.slug 非法"));
        }
        if self.workspace.name.is_empty()
            || self.workspace.name.chars().count() > 200
            || self.workspace.name.contains('\0')
        {
            return Err(err(CODE, "导出载荷 workspace.name 非法"));
        }
        validate_workspace_id(&self.source.workspace_id, CODE)?;
        if self.source.directory_version == 0 {
            return Err(err(CODE, "导出载荷 source.directoryVersion 非法"));
        }
        if !is_lower_hex_exact(&self.source.directory_sha256, 32) {
            return Err(err(CODE, "导出载荷 source.directorySha256 非法"));
        }
        if self.source.key_epoch == 0 {
            return Err(err(CODE, "导出载荷 source.keyEpoch 非法"));
        }
        if self.objects.len() > MAX_WORKSPACE_EXPORT_OBJECTS {
            return Err(err(CODE, "导出载荷对象数量超过上限"));
        }
        let mut previous: Option<&str> = None;
        for object in &self.objects {
            if let Some(prev) = previous {
                if object.object_key.as_str() <= prev {
                    return Err(err(CODE, "导出载荷 objects 必须按 objectKey 严格升序"));
                }
            }
            previous = Some(object.object_key.as_str());
            let _ = object.decode_plaintext()?;
        }
        let canonical = self.canonical_json()?;
        if canonical.len() > MAX_WORKSPACE_EXPORT_FILE_BYTES {
            return Err(err(CODE, "导出载荷超过 256 MiB 单文件上限"));
        }
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }
}

fn validate_export_kdf_params(m: u32, t: u32, p: u32) -> Result<(), KernelError> {
    if m < DEFAULT_ARGON2_M || t < DEFAULT_ARGON2_T || p < DEFAULT_ARGON2_P {
        return Err(err(CODE, "导出包 Argon2id 参数不得低于默认值"));
    }
    if m > (1 << 20) || t > 64 || p > 16 || m < 8 * p {
        return Err(err(CODE, "导出包 Argon2id 参数超出范围"));
    }
    Ok(())
}

fn derive_export_kek(passphrase: &str, kdf: &WorkspaceExportKdf) -> Result<[u8; 32], KernelError> {
    if passphrase.is_empty() {
        return Err(err(UNSEAL_CODE, "导出包口令不能为空"));
    }
    let salt = decode_lower_hex_exact::<16>(&kdf.salt, "kdf.salt", UNSEAL_CODE)?;
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32))
        .map_err(|_| err(CODE, "导出包 Argon2id 参数非法"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let normalized = normalize_password(passphrase);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(normalized.as_bytes(), &salt, &mut out)
        .map_err(|_| err(UNSEAL_CODE, "导出包 Argon2id 派生失败"))?;
    Ok(out)
}

pub fn seal_workspace_export_with_material(
    passphrase: &str,
    payload: &WorkspaceExportPayload,
    material: &WorkspaceExportSealMaterial,
) -> Result<SealedWorkspaceExport, KernelError> {
    payload.validate()?;
    if passphrase.is_empty() {
        return Err(err(CODE, "导出包口令不能为空"));
    }
    decode_lower_hex_exact::<16>(&material.kdf_salt_hex, "kdf.salt", CODE)?;
    let nonce_raw = decode_lower_hex_exact::<12>(&material.nonce_hex, "nonce", CODE)?;
    let mut sealed = SealedWorkspaceExport {
        format: WORKSPACE_EXPORT_FORMAT.to_string(),
        schema: SCHEMA_V1,
        kdf: WorkspaceExportKdf {
            alg: "argon2id".to_string(),
            m: DEFAULT_ARGON2_M,
            t: DEFAULT_ARGON2_T,
            p: DEFAULT_ARGON2_P,
            salt: material.kdf_salt_hex.clone(),
        },
        nonce: material.nonce_hex.clone(),
        ciphertext: String::new(),
    };
    let key = derive_export_kek(passphrase, &sealed.kdf)?;
    let aad = sealed.aad_bytes()?;
    let plaintext = payload.canonical_json()?;
    if plaintext.len() > MAX_WORKSPACE_EXPORT_FILE_BYTES {
        return Err(err(CODE, "导出载荷超过 256 MiB 单文件上限"));
    }
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| err(CODE, "导出包加密初始化失败"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| err(CODE, "导出包加密失败"))?;
    sealed.ciphertext = hex::encode(ciphertext);
    sealed.validate_shape()?;
    let canonical = sealed.canonical_json()?;
    if canonical.len() > MAX_WORKSPACE_EXPORT_FILE_BYTES {
        return Err(err(CODE, "导出包超过 256 MiB 单文件上限"));
    }
    Ok(sealed)
}

pub fn seal_workspace_export(
    passphrase: &str,
    payload: &WorkspaceExportPayload,
) -> Result<SealedWorkspaceExport, KernelError> {
    let material = WorkspaceExportSealMaterial {
        kdf_salt_hex: hex::encode(random_bytes::<16>()),
        nonce_hex: hex::encode(random_bytes::<12>()),
    };
    seal_workspace_export_with_material(passphrase, payload, &material)
}

pub fn unseal_workspace_export(
    sealed: &SealedWorkspaceExport,
    passphrase: &str,
) -> Result<WorkspaceExportPayload, KernelError> {
    sealed.validate_shape()?;
    let key = derive_export_kek(passphrase, &sealed.kdf)
        .map_err(|_| err(UNSEAL_CODE, "导出包口令错误或文件被篡改"))?;
    let aad = sealed.aad_bytes()?;
    let nonce_raw = decode_lower_hex_exact::<12>(&sealed.nonce, "nonce", UNSEAL_CODE)?;
    let ciphertext = decode_lower_hex_vec(&sealed.ciphertext, "ciphertext", UNSEAL_CODE)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| err(UNSEAL_CODE, "导出包解密初始化失败"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: ciphertext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| err(UNSEAL_CODE, "导出包解封失败（口令错误或文件被篡改）"))?;
    let value: Value = serde_json::from_slice(&plaintext)
        .map_err(|_| err(UNSEAL_CODE, "导出包明文不是合法 JSON"))?;
    let payload: WorkspaceExportPayload = serde_json::from_value(value)
        .map_err(|_| err(UNSEAL_CODE, "导出包明文字段非法或含未知字段"))?;
    payload.validate()?;
    Ok(payload)
}

pub fn parse_sealed_workspace_export(bytes: &[u8]) -> Result<SealedWorkspaceExport, KernelError> {
    if bytes.is_empty() || bytes.len() > MAX_WORKSPACE_EXPORT_FILE_BYTES {
        return Err(err(CODE, "导出包为空或超过 256 MiB 单文件上限"));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| err(CODE, "导出包不是合法 JSON"))?;
    let sealed: SealedWorkspaceExport =
        serde_json::from_value(value).map_err(|_| err(CODE, "导出包字段非法或含未知字段"))?;
    sealed.validate_shape()?;
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_payload(keys: &[&str]) -> WorkspaceExportPayload {
        let objects = keys
            .iter()
            .map(|key| {
                let plaintext = format!("hello-{key}").into_bytes();
                WorkspaceExportObject {
                    object_key: (*key).to_string(),
                    object_type: "other".to_string(),
                    metadata: json!({ "title": "示例" }),
                    plaintext_sha256: sha256_hex(&plaintext),
                    byte_length: plaintext.len() as u64,
                    plaintext_base64: BASE64.encode(&plaintext),
                }
            })
            .collect();
        WorkspaceExportPayload {
            format: WORKSPACE_EXPORT_PAYLOAD_FORMAT.to_string(),
            schema: SCHEMA_V1,
            exported_at_ms: 1_700_000_000_000,
            workspace: WorkspaceExportWorkspace {
                slug: "default".to_string(),
                name: "示例工作区".to_string(),
            },
            source: WorkspaceExportSource {
                workspace_id: "ws_0123456789abcdef".to_string(),
                directory_version: 3,
                directory_sha256: "ab".repeat(32),
                key_epoch: 2,
            },
            objects,
        }
    }

    #[test]
    fn export_roundtrip_and_aad_shape() {
        let payload = sample_payload(&["other/b", "record/a"]);
        let sealed = seal_workspace_export("export-pass-1234", &payload).unwrap();
        let bytes = sealed.canonical_json().unwrap();
        let parsed = parse_sealed_workspace_export(&bytes).unwrap();
        assert_eq!(parsed, sealed);
        assert_eq!(parsed.kdf.m, DEFAULT_ARGON2_M);
        let aad = parsed.aad_bytes().unwrap();
        assert!(aad.starts_with(b"hivepost-workspace-export/v1\0"));
        let opened = unseal_workspace_export(&parsed, "export-pass-1234").unwrap();
        assert_eq!(opened, payload);
        // 外层 JSON 键为 camelCase 且不含任何明文/口令。
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains("\"format\":\"hivepost-workspace-export\""));
        assert!(!text.contains("plaintextBase64"));
        assert!(!text.contains("export-pass"));
        // 明文载荷按 objectKey 严格升序；乱序拒绝。
        let canonical = payload.canonical_json().unwrap();
        let value: Value = serde_json::from_slice(&canonical).unwrap();
        assert_eq!(value["objects"][0]["objectKey"], "other/b");
        let mut reversed = payload;
        reversed.objects.reverse();
        let err = seal_workspace_export("export-pass-1234", &reversed).unwrap_err();
        assert_eq!(err.code(), Some("workspace.export"));
        reversed.objects.reverse();
        assert!(reversed.validate().is_ok());
    }

    #[test]
    fn export_rejects_wrong_password_tamper_and_bad_shapes() {
        let payload = sample_payload(&["other/only"]);
        let sealed = seal_workspace_export("export-pass-1234", &payload).unwrap();
        let err = unseal_workspace_export(&sealed, "wrong-password").unwrap_err();
        assert_eq!(err.code(), Some("workspace.export"));
        let mut tampered = sealed.clone();
        tampered.nonce = "00".repeat(12);
        assert!(unseal_workspace_export(&tampered, "export-pass-1234").is_err());
        let mut bad_format = sealed.clone();
        bad_format.format = "hivepost-workspace-export-v9".to_string();
        assert_eq!(
            bad_format.validate_shape().unwrap_err().code(),
            Some("workspace.export")
        );
        let mut bad_schema = sealed.clone();
        bad_schema.schema = 2;
        assert!(bad_schema.validate_shape().is_err());
        let mut low_kdf = sealed.clone();
        low_kdf.kdf.m = DEFAULT_ARGON2_M - 1;
        assert!(low_kdf.validate_shape().is_err());

        // 明文校验：sha/长度/顺序/base64/未知字段。
        let mut bad_sha = payload.clone();
        bad_sha.objects[0].plaintext_sha256 = "cd".repeat(32);
        assert!(bad_sha.validate().is_err());
        let mut bad_len = payload.clone();
        bad_len.objects[0].byte_length += 1;
        assert!(bad_len.validate().is_err());
        let mut bad_b64 = payload.clone();
        bad_b64.objects[0].plaintext_base64 = "!!!".to_string();
        assert!(bad_b64.validate().is_err());
        let mut bad_type = payload.clone();
        bad_type.objects[0].object_type = "unknown".to_string();
        assert!(bad_type.validate().is_err());
        let mut bad_key = payload;
        bad_key.objects[0].object_key = "../escape".to_string();
        assert!(bad_key.validate().is_err());
        let value = json!({"format":"hivepost-workspace-export","schema":1,"extra":true});
        assert!(serde_json::from_value::<SealedWorkspaceExport>(value).is_err());
        assert!(parse_sealed_workspace_export(b"not json").is_err());
        assert!(
            parse_sealed_workspace_export(&vec![b' '; MAX_WORKSPACE_EXPORT_FILE_BYTES + 1])
                .is_err()
        );
    }
}
