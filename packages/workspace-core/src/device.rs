//! 账号根、设备凭证、设备密钥与安全指纹（ADR 0102 §3）。

use super::canonical::*;
use crate::error::KernelError;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

pub const MAX_LABEL_CHARS: usize = 120;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceCredential {
    pub format: String,
    pub schema: u32,
    pub account_id: String,
    pub device_id: String,
    pub sig_public_key: String,
    pub kex_public_key: String,
    pub label: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub account_root_signature: String,
}

impl fmt::Debug for DeviceCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCredential")
            .field("format", &self.format)
            .field("schema", &self.schema)
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("sig_public_key", &self.sig_public_key)
            .field("kex_public_key", &self.kex_public_key)
            .field("label", &self.label)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("account_root_signature", &"<signature>")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct DeviceCredentialParams {
    pub account_id: String,
    pub device_id: String,
    pub sig_public_key: String,
    pub kex_public_key: String,
    pub label: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: Option<u64>,
}

pub struct AccountRoot {
    secret: SigningKey,
}

impl fmt::Debug for AccountRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRoot")
            .field("public_key", &self.public_key_hex())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl AccountRoot {
    pub fn generate() -> Self {
        Self {
            secret: SigningKey::from_bytes(&random_bytes::<32>()),
        }
    }

    pub fn from_secret_hex(secret_hex: &str) -> Result<Self, KernelError> {
        let raw =
            decode_lower_hex_exact::<32>(secret_hex, "secret", "workspace.device-credential")?;
        Ok(Self {
            secret: SigningKey::from_bytes(&raw),
        })
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.secret.verifying_key().to_bytes())
    }

    /// 仅用于测试夹具/本地 keystore 夹持；不得上传或写入日志。
    pub fn secret_hex(&self) -> String {
        hex::encode(self.secret.to_bytes())
    }

    pub fn issue_credential(
        &self,
        params: &DeviceCredentialParams,
    ) -> Result<DeviceCredential, KernelError> {
        let mut credential = DeviceCredential {
            format: DEVICE_CREDENTIAL_FORMAT.to_string(),
            schema: SCHEMA_V1,
            account_id: params.account_id.clone(),
            device_id: params.device_id.clone(),
            sig_public_key: params.sig_public_key.clone(),
            kex_public_key: params.kex_public_key.clone(),
            label: params.label.clone(),
            issued_at_ms: params.issued_at_ms,
            expires_at_ms: params.expires_at_ms,
            account_root_signature: String::new(),
        };
        credential.validate_unsigned_shape()?;
        let unsigned = credential.unsigned_value();
        let canonical = canonicalize_value(&unsigned)?;
        let message = domain_separated_message(DOMAIN_DEVICE_CREDENTIAL, &canonical);
        credential.account_root_signature = sign_message_hex(&self.secret, &message);
        credential.validate_shape()?;
        credential.verify_signature(&self.public_key_hex())?;
        Ok(credential)
    }

    pub fn verify_credential(&self, credential: &DeviceCredential) -> Result<(), KernelError> {
        credential.verify_signature(&self.public_key_hex())
    }
}

pub struct DeviceKeys {
    sig_secret: SigningKey,
    kex_secret: StaticSecret,
}

impl fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeys")
            .field("sig_public_key", &self.sig_public_key_hex())
            .field("kex_public_key", &self.kex_public_key_hex())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl DeviceKeys {
    pub fn generate() -> Self {
        Self {
            sig_secret: SigningKey::from_bytes(&random_bytes::<32>()),
            kex_secret: StaticSecret::from(random_bytes::<32>()),
        }
    }

    pub fn from_secret_hex(
        sig_secret_hex: &str,
        kex_secret_hex: &str,
    ) -> Result<Self, KernelError> {
        let sig_raw = decode_lower_hex_exact::<32>(
            sig_secret_hex,
            "sigSecret",
            "workspace.device-credential",
        )?;
        let kex_raw = decode_lower_hex_exact::<32>(
            kex_secret_hex,
            "kexSecret",
            "workspace.device-credential",
        )?;
        Ok(Self {
            sig_secret: SigningKey::from_bytes(&sig_raw),
            kex_secret: StaticSecret::from(kex_raw),
        })
    }

    pub fn sig_public_key_hex(&self) -> String {
        hex::encode(self.sig_secret.verifying_key().to_bytes())
    }

    pub fn kex_public_key_hex(&self) -> String {
        hex::encode(X25519PublicKey::from(&self.kex_secret).to_bytes())
    }

    /// 仅用于本地测试夹具/keystore 夹持；不得上传或写入日志。
    pub fn sig_secret_hex(&self) -> String {
        hex::encode(self.sig_secret.to_bytes())
    }

    /// 仅用于本地测试夹具/keystore 夹持；不得上传或写入日志。
    pub fn kex_secret_hex(&self) -> String {
        hex::encode(self.kex_secret.to_bytes())
    }

    pub fn x25519_secret(&self) -> &StaticSecret {
        &self.kex_secret
    }

    pub fn sign_message_hex(&self, message: &[u8]) -> String {
        sign_message_hex(&self.sig_secret, message)
    }

    pub fn verify_message_hex(&self, message: &[u8], signature_hex: &str) -> bool {
        verify_message_signature_hex(
            &self.sig_public_key_hex(),
            message,
            signature_hex,
            "workspace.device-credential",
            "device",
        )
        .is_ok()
    }
}

pub fn new_device_id() -> String {
    format!("dv_{}", hex::encode(random_bytes::<16>()))
}

impl DeviceCredential {
    pub fn validate_shape(&self) -> Result<(), KernelError> {
        self.validate_unsigned_fields()?;
        decode_lower_hex_exact::<64>(
            &self.account_root_signature,
            "accountRootSignature",
            "workspace.device-credential",
        )?;
        Ok(())
    }

    fn validate_unsigned_shape(&self) -> Result<(), KernelError> {
        self.validate_unsigned_fields()
    }

    fn validate_unsigned_fields(&self) -> Result<(), KernelError> {
        const CODE: &str = "workspace.device-credential";
        if self.format != DEVICE_CREDENTIAL_FORMAT {
            return Err(err("workspace.unsupported", "设备凭证 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err("workspace.unsupported", "设备凭证 schema 不受支持"));
        }
        validate_account_id(&self.account_id, "accountId", CODE)?;
        validate_device_id(&self.device_id, "deviceId", CODE)?;
        validate_ed25519_public_hex(&self.sig_public_key, "sigPublicKey", CODE)?;
        validate_x25519_public_hex(&self.kex_public_key, "kexPublicKey", CODE)?;
        if self.label.chars().count() > MAX_LABEL_CHARS {
            return Err(err(CODE, "label 超过 120 字符上限"));
        }
        if self.label.contains('\0') {
            return Err(err(CODE, "label 不得包含 NUL"));
        }
        if self.issued_at_ms == 0 {
            return Err(err(CODE, "issuedAtMs 必须大于 0"));
        }
        if let Some(expires) = self.expires_at_ms {
            if expires <= self.issued_at_ms {
                return Err(err(CODE, "expiresAtMs 必须大于 issuedAtMs"));
            }
        }
        Ok(())
    }

    pub fn unsigned_value(&self) -> Value {
        remove_key(
            serde_json::to_value(self).unwrap_or(Value::Null),
            "accountRootSignature",
        )
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }

    pub fn credential_sha256(&self) -> Result<String, KernelError> {
        Ok(sha256_hex(&self.canonical_json()?))
    }

    pub fn verify_signature(&self, account_root_public_key_hex: &str) -> Result<(), KernelError> {
        self.validate_shape()?;
        verify_value_signature(
            account_root_public_key_hex,
            DOMAIN_DEVICE_CREDENTIAL,
            &self.unsigned_value(),
            &self.account_root_signature,
            "workspace.device-credential",
            "设备凭证",
        )
    }

    pub fn credential_core_value(&self) -> Result<Value, KernelError> {
        Ok(json!({
            "accountId": self.account_id,
            "deviceId": self.device_id,
            "sigPublicKey": self.sig_public_key,
            "kexPublicKey": self.kex_public_key,
            "credentialSha256": self.credential_sha256()?,
        }))
    }

    pub fn fingerprint_hex(&self) -> Result<String, KernelError> {
        let core = self.credential_core_value()?;
        let canonical_core = canonicalize_value(&core)?;
        Ok(domain_separated_hash_hex(
            DOMAIN_DEVICE_FINGERPRINT,
            &canonical_core,
        ))
    }

    pub fn safety_code(&self) -> Result<String, KernelError> {
        Ok(safety_code_from_fingerprint(&self.fingerprint_hex()?))
    }

    pub fn qr_payload(&self) -> Result<String, KernelError> {
        let value = json!({
            "format": DEVICE_QR_FORMAT,
            "schema": SCHEMA_V1,
            "fingerprint": self.fingerprint_hex()?,
            "accountId": self.account_id,
            "deviceId": self.device_id,
        });
        let bytes = canonicalize_value(&value)?;
        String::from_utf8(bytes)
            .map_err(|_| err("workspace.device-credential", "二维码载荷编码失败"))
    }
}

/// 安全码：取指纹前 40 个 hex 字符，按 4 位分组共 10 组。
pub fn safety_code_from_fingerprint(fingerprint_hex: &str) -> String {
    let prefix: String = fingerprint_hex.chars().take(40).collect();
    prefix
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn parse_device_credential(bytes: &[u8]) -> Result<DeviceCredential, KernelError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| err("workspace.device-credential", "设备凭证不是合法 JSON"))?;
    let credential: DeviceCredential = serde_json::from_value(value).map_err(|_| {
        err(
            "workspace.device-credential",
            "设备凭证字段非法或含未知字段",
        )
    })?;
    credential.validate_shape()?;
    Ok(credential)
}
