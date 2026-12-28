//! 客户端本地设备密钥密封文件模型（ADR 0102 §8，S1 最小）。
//!
//! 文件 `data_dir/workspace-device-keys.sealed.json`：口令经 Argon2id 派生 KEK，
//! AES-256-GCM 密封本地设备私钥（含可选账号根私钥）；与用户登录口令分离。
//! 本切片只实现格式与加解密/原子写函数，不接 UI / OS keychain / 服务端备份。

use super::canonical::*;
use crate::error::KernelError;
use crate::vault_defaults::{
    normalize_password, DEFAULT_ARGON2_M, DEFAULT_ARGON2_P, DEFAULT_ARGON2_T,
};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

pub const KEYSTORE_FILE_NAME: &str = "workspace-device-keys.sealed.json";
pub const MAX_KEYSTORE_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_KEYSTORE_LABEL_CHARS: usize = 120;
const CODE: &str = "workspace.keystore";
const UNSEAL_CODE: &str = "workspace.keystore-unseal";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeystoreKdf {
    pub alg: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealedWorkspaceDeviceKeys {
    pub format: String,
    pub schema: u32,
    pub kdf: KeystoreKdf,
    pub nonce: String,
    pub ciphertext: String,
}

impl fmt::Debug for SealedWorkspaceDeviceKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedWorkspaceDeviceKeys")
            .field("format", &self.format)
            .field("schema", &self.schema)
            .field("kdf", &self.kdf)
            .field("nonce", &self.nonce)
            .field("ciphertext", &"<sealed>")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeystoreDeviceKey {
    pub device_id: String,
    pub sig_private_key: String,
    pub kex_private_key: String,
    pub label: String,
}

impl fmt::Debug for KeystoreDeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeystoreDeviceKey")
            .field("device_id", &self.device_id)
            .field("sig_private_key", &"<redacted>")
            .field("kex_private_key", &"<redacted>")
            .field("label", &self.label)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeystorePayload {
    pub format: String,
    pub schema: u32,
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_root_private_key: Option<String>,
    pub devices: Vec<KeystoreDeviceKey>,
}

impl fmt::Debug for KeystorePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeystorePayload")
            .field("format", &self.format)
            .field("schema", &self.schema)
            .field("account_id", &self.account_id)
            .field(
                "account_root_private_key",
                &self.account_root_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("devices", &self.devices)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct KeystoreSealMaterial {
    pub kdf_salt_hex: String,
    pub nonce_hex: String,
}

impl KeystorePayload {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.format != DEVICE_KEYS_PAYLOAD_FORMAT {
            return Err(err(
                "workspace.unsupported",
                "keystore 明文 format 不受支持",
            ));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err(
                "workspace.unsupported",
                "keystore 明文 schema 不受支持",
            ));
        }
        validate_account_id(&self.account_id, "accountId", CODE)?;
        if let Some(root) = &self.account_root_private_key {
            decode_lower_hex_exact::<32>(root, "accountRootPrivateKey", CODE)?;
        }
        if self.devices.is_empty() {
            return Err(err(CODE, "keystore 至少需要一个本地设备密钥"));
        }
        if self.devices.len() > 16 {
            return Err(err(CODE, "keystore 本地设备数超过 16 上限"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for device in &self.devices {
            validate_device_id(&device.device_id, "deviceId", CODE)?;
            decode_lower_hex_exact::<32>(&device.sig_private_key, "sigPrivateKey", CODE)?;
            decode_lower_hex_exact::<32>(&device.kex_private_key, "kexPrivateKey", CODE)?;
            if device.label.chars().count() > MAX_KEYSTORE_LABEL_CHARS
                || device.label.contains('\0')
            {
                return Err(err(CODE, "keystore 设备 label 非法"));
            }
            if !seen.insert(device.device_id.as_str()) {
                return Err(err(CODE, "keystore 中存在重复 deviceId"));
            }
        }
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }
}

impl SealedWorkspaceDeviceKeys {
    pub fn validate_shape(&self) -> Result<(), KernelError> {
        if self.format != DEVICE_KEYS_FORMAT {
            return Err(err("workspace.unsupported", "keystore format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err("workspace.unsupported", "keystore schema 不受支持"));
        }
        if self.kdf.alg != "argon2id" {
            return Err(err("workspace.unsupported", "keystore kdf.alg 不受支持"));
        }
        validate_keystore_params(self.kdf.m, self.kdf.t, self.kdf.p)?;
        decode_lower_hex_exact::<16>(&self.kdf.salt, "kdf.salt", CODE)?;
        decode_lower_hex_exact::<12>(&self.nonce, "nonce", CODE)?;
        let ciphertext = decode_lower_hex_vec(&self.ciphertext, "ciphertext", CODE)?;
        if ciphertext.len() < 16 {
            return Err(err(CODE, "keystore ciphertext 少于 16B tag"));
        }
        Ok(())
    }

    pub fn aad_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut value = serde_json::to_value(self)
            .map_err(|_| err("workspace.unsupported", "keystore 无法序列化"))?;
        value = remove_key(value, "ciphertext");
        let canonical = canonicalize_value(&value)?;
        let mut out = Vec::with_capacity(DOMAIN_WORKSPACE_DEVICE_KEYS.len() + 1 + canonical.len());
        out.extend_from_slice(DOMAIN_WORKSPACE_DEVICE_KEYS.as_bytes());
        out.push(0);
        out.extend_from_slice(&canonical);
        Ok(out)
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }
}

fn validate_keystore_params(m: u32, t: u32, p: u32) -> Result<(), KernelError> {
    if m < DEFAULT_ARGON2_M || t < DEFAULT_ARGON2_T || p < DEFAULT_ARGON2_P {
        return Err(err(CODE, "keystore Argon2id 参数不得低于默认值"));
    }
    if m > (1 << 20) || t > 64 || p > 16 || m < 8 * p {
        return Err(err(CODE, "keystore Argon2id 参数超出范围"));
    }
    Ok(())
}

fn derive_keystore_kek(passphrase: &str, kdf: &KeystoreKdf) -> Result<[u8; 32], KernelError> {
    if passphrase.is_empty() {
        return Err(err(UNSEAL_CODE, "keystore 口令不能为空"));
    }
    let salt = decode_lower_hex_exact::<16>(&kdf.salt, "kdf.salt", UNSEAL_CODE)?;
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32))
        .map_err(|_| err(CODE, "keystore Argon2id 参数非法"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let normalized = normalize_password(passphrase);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(normalized.as_bytes(), &salt, &mut out)
        .map_err(|_| err(UNSEAL_CODE, "keystore Argon2id 派生失败"))?;
    Ok(out)
}

pub fn seal_workspace_device_keys_with_material(
    passphrase: &str,
    payload: &KeystorePayload,
    material: &KeystoreSealMaterial,
) -> Result<SealedWorkspaceDeviceKeys, KernelError> {
    payload.validate()?;
    if passphrase.is_empty() {
        return Err(err(CODE, "keystore 口令不能为空"));
    }
    decode_lower_hex_exact::<16>(&material.kdf_salt_hex, "kdf.salt", CODE)?;
    let nonce_raw = decode_lower_hex_exact::<12>(&material.nonce_hex, "nonce", CODE)?;
    let mut sealed = SealedWorkspaceDeviceKeys {
        format: DEVICE_KEYS_FORMAT.to_string(),
        schema: SCHEMA_V1,
        kdf: KeystoreKdf {
            alg: "argon2id".to_string(),
            m: DEFAULT_ARGON2_M,
            t: DEFAULT_ARGON2_T,
            p: DEFAULT_ARGON2_P,
            salt: material.kdf_salt_hex.clone(),
        },
        nonce: material.nonce_hex.clone(),
        ciphertext: String::new(),
    };
    let key = derive_keystore_kek(passphrase, &sealed.kdf)?;
    let aad = sealed.aad_bytes()?;
    let plaintext = payload.canonical_json()?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| err(CODE, "keystore 加密初始化失败"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| err(CODE, "keystore 加密失败"))?;
    sealed.ciphertext = hex::encode(ciphertext);
    sealed.validate_shape()?;
    Ok(sealed)
}

pub fn seal_workspace_device_keys(
    passphrase: &str,
    payload: &KeystorePayload,
) -> Result<SealedWorkspaceDeviceKeys, KernelError> {
    let material = KeystoreSealMaterial {
        kdf_salt_hex: hex::encode(random_bytes::<16>()),
        nonce_hex: hex::encode(random_bytes::<12>()),
    };
    seal_workspace_device_keys_with_material(passphrase, payload, &material)
}

pub fn unseal_workspace_device_keys(
    sealed: &SealedWorkspaceDeviceKeys,
    passphrase: &str,
) -> Result<KeystorePayload, KernelError> {
    sealed.validate_shape()?;
    let key = derive_keystore_kek(passphrase, &sealed.kdf)
        .map_err(|_| err(UNSEAL_CODE, "keystore 口令或文件损坏"))?;
    let aad = sealed.aad_bytes()?;
    let nonce_raw = decode_lower_hex_exact::<12>(&sealed.nonce, "nonce", UNSEAL_CODE)?;
    let ciphertext = decode_lower_hex_vec(&sealed.ciphertext, "ciphertext", UNSEAL_CODE)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| err(UNSEAL_CODE, "keystore 解密初始化失败"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: ciphertext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| err(UNSEAL_CODE, "keystore 解封失败（口令错误或文件被篡改）"))?;
    let value: Value = serde_json::from_slice(&plaintext)
        .map_err(|_| err(UNSEAL_CODE, "keystore 明文不是合法 JSON"))?;
    let payload: KeystorePayload = serde_json::from_value(value)
        .map_err(|_| err(UNSEAL_CODE, "keystore 明文字段非法或含未知字段"))?;
    payload.validate()?;
    Ok(payload)
}

pub fn parse_sealed_workspace_device_keys(
    bytes: &[u8],
) -> Result<SealedWorkspaceDeviceKeys, KernelError> {
    if bytes.is_empty() || bytes.len() > MAX_KEYSTORE_FILE_BYTES {
        return Err(err(CODE, "keystore 文件为空或超过 1 MiB 上限"));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| err(CODE, "keystore 文件不是合法 JSON"))?;
    let sealed: SealedWorkspaceDeviceKeys =
        serde_json::from_value(value).map_err(|_| err(CODE, "keystore 字段非法或含未知字段"))?;
    sealed.validate_shape()?;
    Ok(sealed)
}

/// 原子写入 keystore 文件（临时文件 + rename；Unix 上 0600）。
#[cfg(not(target_arch = "wasm32"))]
pub fn save_workspace_keystore_file(
    path: &Path,
    sealed: &SealedWorkspaceDeviceKeys,
) -> Result<(), KernelError> {
    sealed.validate_shape()?;
    let bytes = sealed.canonical_json()?;
    let tmp = tmp_path_for(path);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn load_workspace_keystore_file(
    path: &Path,
    passphrase: &str,
) -> Result<KeystorePayload, KernelError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_KEYSTORE_FILE_BYTES as u64 {
        return Err(err(CODE, "keystore 文件超过 1 MiB 上限"));
    }
    let bytes = fs::read(path)?;
    let sealed = parse_sealed_workspace_device_keys(&bytes)?;
    unseal_workspace_device_keys(&sealed, passphrase)
}

#[cfg(not(target_arch = "wasm32"))]
fn tmp_path_for(path: &Path) -> std::path::PathBuf {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("workspace-device-keys");
    path.with_file_name(format!(
        ".{file_name}.{}.tmp",
        hex::encode(random_bytes::<8>())
    ))
}
