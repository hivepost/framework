//! 账号根恢复套件（ADR 0103 §3.1 / ADR 0104 §3.1，S1 恢复切片 A）。
//!
//! 客户端本地口令密封文件：Argon2id 派生 KEK，AES-256-GCM 密封账号根私钥；
//! AAD 绑定顶层公开元数据（含 `accountId`/`rootPublicKey`/`kdf`/`nonce`），
//! 域标签 `hivepost/account-root-recovery/v1`。不上传、不进服务端备份/事实/日志；
//! 文件 0600 原子写并拒绝覆盖既有文件。失败统一 `account.root-recovery`。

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

pub const MAX_ACCOUNT_ROOT_RECOVERY_KIT_BYTES: usize = 64 * 1024;
const CODE: &str = "account.root-recovery";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRootRecoveryKitKdf {
    pub alg: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRootRecoveryKit {
    pub format: String,
    pub schema: u32,
    pub account_id: String,
    pub root_public_key: String,
    pub kdf: AccountRootRecoveryKitKdf,
    pub nonce: String,
    pub ciphertext: String,
}

impl fmt::Debug for AccountRootRecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRootRecoveryKit")
            .field("format", &self.format)
            .field("schema", &self.schema)
            .field("account_id", &self.account_id)
            .field("root_public_key", &self.root_public_key)
            .field("kdf", &self.kdf)
            .field("nonce", &self.nonce)
            .field("ciphertext", &"<sealed>")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRootRecoveryPayload {
    pub format: String,
    pub schema: u32,
    pub account_id: String,
    pub root_public_key: String,
    pub root_private_key: String,
    pub created_at_ms: u64,
}

impl fmt::Debug for AccountRootRecoveryPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRootRecoveryPayload")
            .field("format", &self.format)
            .field("schema", &self.schema)
            .field("account_id", &self.account_id)
            .field("root_public_key", &self.root_public_key)
            .field("root_private_key", &"<redacted>")
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct AccountRootRecoveryKitMaterial {
    pub kdf_salt_hex: String,
    pub nonce_hex: String,
}

impl AccountRootRecoveryPayload {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.format != ACCOUNT_ROOT_RECOVERY_PAYLOAD_FORMAT {
            return Err(err(CODE, "账号根恢复套件明文 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err(CODE, "账号根恢复套件明文 schema 不受支持"));
        }
        validate_account_id(&self.account_id, "accountId", CODE)?;
        validate_ed25519_public_hex(&self.root_public_key, "rootPublicKey", CODE)?;
        decode_lower_hex_exact::<32>(&self.root_private_key, "rootPrivateKey", CODE)?;
        if self.created_at_ms == 0 {
            return Err(err(CODE, "账号根恢复套件 createdAtMs 必须大于 0"));
        }
        let root = crate::device::AccountRoot::from_secret_hex(&self.root_private_key)
            .map_err(|_| err(CODE, "账号根恢复套件 rootPrivateKey 非法"))?;
        if root.public_key_hex() != self.root_public_key {
            return Err(err(CODE, "账号根恢复套件公钥派生不符"));
        }
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }
}

impl AccountRootRecoveryKit {
    pub fn validate_shape(&self) -> Result<(), KernelError> {
        if self.format != ACCOUNT_ROOT_RECOVERY_FORMAT {
            return Err(err(CODE, "账号根恢复套件 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err(CODE, "账号根恢复套件 schema 不受支持"));
        }
        validate_account_id(&self.account_id, "accountId", CODE)?;
        validate_ed25519_public_hex(&self.root_public_key, "rootPublicKey", CODE)?;
        if self.kdf.alg != "argon2id" {
            return Err(err(CODE, "账号根恢复套件 kdf.alg 不受支持"));
        }
        validate_recovery_kdf_params(self.kdf.m, self.kdf.t, self.kdf.p)?;
        decode_lower_hex_exact::<16>(&self.kdf.salt, "kdf.salt", CODE)?;
        decode_lower_hex_exact::<12>(&self.nonce, "nonce", CODE)?;
        let ciphertext = decode_lower_hex_vec(&self.ciphertext, "ciphertext", CODE)?;
        if ciphertext.len() < 16 {
            return Err(err(CODE, "账号根恢复套件 ciphertext 少于 16B tag"));
        }
        if ciphertext.len() > MAX_ACCOUNT_ROOT_RECOVERY_KIT_BYTES {
            return Err(err(CODE, "账号根恢复套件密文超过 64 KiB 上限"));
        }
        Ok(())
    }

    pub fn aad_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut value =
            serde_json::to_value(self).map_err(|_| err(CODE, "账号根恢复套件无法序列化"))?;
        value = remove_key(value, "ciphertext");
        let canonical = canonicalize_value(&value)?;
        let mut out = Vec::with_capacity(DOMAIN_ACCOUNT_ROOT_RECOVERY.len() + 1 + canonical.len());
        out.extend_from_slice(DOMAIN_ACCOUNT_ROOT_RECOVERY.as_bytes());
        out.push(0);
        out.extend_from_slice(&canonical);
        Ok(out)
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }
}

fn validate_recovery_kdf_params(m: u32, t: u32, p: u32) -> Result<(), KernelError> {
    if m < DEFAULT_ARGON2_M || t < DEFAULT_ARGON2_T || p < DEFAULT_ARGON2_P {
        return Err(err(CODE, "账号根恢复套件 Argon2id 参数不得低于默认值"));
    }
    if m > (1 << 20) || t > 64 || p > 16 || m < 8 * p {
        return Err(err(CODE, "账号根恢复套件 Argon2id 参数超出范围"));
    }
    Ok(())
}

fn derive_recovery_kek(
    passphrase: &str,
    kdf: &AccountRootRecoveryKitKdf,
) -> Result<[u8; 32], KernelError> {
    if passphrase.is_empty() {
        return Err(err(CODE, "账号根恢复套件口令不能为空"));
    }
    let salt = decode_lower_hex_exact::<16>(&kdf.salt, "kdf.salt", CODE)?;
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32))
        .map_err(|_| err(CODE, "账号根恢复套件 Argon2id 参数非法"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let normalized = normalize_password(passphrase);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(normalized.as_bytes(), &salt, &mut out)
        .map_err(|_| err(CODE, "账号根恢复套件 Argon2id 派生失败"))?;
    Ok(out)
}

pub fn seal_account_root_recovery_kit_with_material(
    passphrase: &str,
    payload: &AccountRootRecoveryPayload,
    material: &AccountRootRecoveryKitMaterial,
) -> Result<AccountRootRecoveryKit, KernelError> {
    payload.validate()?;
    if passphrase.is_empty() {
        return Err(err(CODE, "账号根恢复套件口令不能为空"));
    }
    decode_lower_hex_exact::<16>(&material.kdf_salt_hex, "kdf.salt", CODE)?;
    let nonce_raw = decode_lower_hex_exact::<12>(&material.nonce_hex, "nonce", CODE)?;
    let mut kit = AccountRootRecoveryKit {
        format: ACCOUNT_ROOT_RECOVERY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: payload.account_id.clone(),
        root_public_key: payload.root_public_key.clone(),
        kdf: AccountRootRecoveryKitKdf {
            alg: "argon2id".to_string(),
            m: DEFAULT_ARGON2_M,
            t: DEFAULT_ARGON2_T,
            p: DEFAULT_ARGON2_P,
            salt: material.kdf_salt_hex.clone(),
        },
        nonce: material.nonce_hex.clone(),
        ciphertext: String::new(),
    };
    let key = derive_recovery_kek(passphrase, &kit.kdf)?;
    let aad = kit.aad_bytes()?;
    let plaintext = payload.canonical_json()?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| err(CODE, "账号根恢复套件加密初始化失败"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| err(CODE, "账号根恢复套件加密失败"))?;
    kit.ciphertext = hex::encode(ciphertext);
    kit.validate_shape()?;
    let bytes = kit.canonical_json()?;
    if bytes.len() > MAX_ACCOUNT_ROOT_RECOVERY_KIT_BYTES {
        return Err(err(CODE, "账号根恢复套件超过 64 KiB 上限"));
    }
    Ok(kit)
}

pub fn seal_account_root_recovery_kit(
    passphrase: &str,
    payload: &AccountRootRecoveryPayload,
) -> Result<AccountRootRecoveryKit, KernelError> {
    let material = AccountRootRecoveryKitMaterial {
        kdf_salt_hex: hex::encode(random_bytes::<16>()),
        nonce_hex: hex::encode(random_bytes::<12>()),
    };
    seal_account_root_recovery_kit_with_material(passphrase, payload, &material)
}

pub fn unseal_account_root_recovery_kit(
    kit: &AccountRootRecoveryKit,
    passphrase: &str,
) -> Result<AccountRootRecoveryPayload, KernelError> {
    kit.validate_shape()?;
    if passphrase.is_empty() {
        return Err(err(CODE, "账号根恢复套件口令或文件损坏"));
    }
    let key = derive_recovery_kek(passphrase, &kit.kdf)
        .map_err(|_| err(CODE, "账号根恢复套件口令或文件损坏"))?;
    let aad = kit.aad_bytes()?;
    let nonce_raw = decode_lower_hex_exact::<12>(&kit.nonce, "nonce", CODE)?;
    let ciphertext = decode_lower_hex_vec(&kit.ciphertext, "ciphertext", CODE)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| err(CODE, "账号根恢复套件解密初始化失败"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: ciphertext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| err(CODE, "账号根恢复套件解封失败（口令错误或文件被篡改）"))?;
    let value: Value = serde_json::from_slice(&plaintext)
        .map_err(|_| err(CODE, "账号根恢复套件明文不是合法 JSON"))?;
    let payload: AccountRootRecoveryPayload = serde_json::from_value(value)
        .map_err(|_| err(CODE, "账号根恢复套件明文字段非法或含未知字段"))?;
    payload.validate()?;
    if payload.account_id != kit.account_id || payload.root_public_key != kit.root_public_key {
        return Err(err(CODE, "账号根恢复套件顶层字段与明文不一致"));
    }
    Ok(payload)
}

pub fn parse_account_root_recovery_kit(
    bytes: &[u8],
) -> Result<AccountRootRecoveryKit, KernelError> {
    if bytes.is_empty() || bytes.len() > MAX_ACCOUNT_ROOT_RECOVERY_KIT_BYTES {
        return Err(err(CODE, "账号根恢复套件文件为空或超过 64 KiB 上限"));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| err(CODE, "账号根恢复套件文件不是合法 JSON"))?;
    let kit: AccountRootRecoveryKit = serde_json::from_value(value)
        .map_err(|_| err(CODE, "账号根恢复套件字段非法或含未知字段"))?;
    kit.validate_shape()?;
    Ok(kit)
}

/// 读取恢复套件文件（仅解析/形状校验，不涉及口令）。
#[cfg(not(target_arch = "wasm32"))]
pub fn read_account_root_recovery_kit_file(
    path: &Path,
) -> Result<AccountRootRecoveryKit, KernelError> {
    let metadata = fs::metadata(path).map_err(|_| err(CODE, "读取账号根恢复套件文件失败"))?;
    if metadata.len() as usize > MAX_ACCOUNT_ROOT_RECOVERY_KIT_BYTES {
        return Err(err(CODE, "账号根恢复套件超过 64 KiB 上限"));
    }
    let bytes = fs::read(path).map_err(|_| err(CODE, "读取账号根恢复套件文件失败"))?;
    parse_account_root_recovery_kit(&bytes)
}

/// 0600 原子写入恢复套件文件；拒绝覆盖既有文件。
#[cfg(not(target_arch = "wasm32"))]
pub fn save_account_root_recovery_kit_file(
    path: &Path,
    kit: &AccountRootRecoveryKit,
) -> Result<(), KernelError> {
    kit.validate_shape()?;
    if path.exists() {
        return Err(err(CODE, "目标文件已存在，拒绝覆盖"));
    }
    let bytes = kit.canonical_json()?;
    if bytes.len() > MAX_ACCOUNT_ROOT_RECOVERY_KIT_BYTES {
        return Err(err(CODE, "账号根恢复套件超过 64 KiB 上限"));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|_| err(CODE, "创建账号根恢复套件目录失败"))?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("account-root-recovery-kit");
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
    let mut file = options
        .open(&tmp)
        .map_err(|_| err(CODE, "创建账号根恢复套件文件失败"))?;
    if let Err(_error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(err(CODE, "写入账号根恢复套件文件失败"));
    }
    drop(file);
    if path.exists() {
        let _ = fs::remove_file(&tmp);
        return Err(err(CODE, "目标文件已存在，拒绝覆盖"));
    }
    if let Err(_error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err(CODE, "写入账号根恢复套件文件失败"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}
