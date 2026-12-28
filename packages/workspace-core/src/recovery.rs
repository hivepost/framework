//! 工作区阈值恢复包 `WorkspaceRecoveryPackage`（schema 1，ADR 0102 §7）。
//!
//! 设计：
//! - 随机 32B `recoveryKey` 用 Shamir（GF(256)）按 `threshold` 拆分为 `sharesTotal` 份；
//! - 份额因子当前支持 `recovery-code` / `keeper-code`（Argon2id+AES-256-GCM）与
//!   `platform-hsm`（X25519+HKDF-SHA256+AES-256-GCM，至多 1 份、单份永不足阈值）；
//! - 顶层 `kdf` 以 `recoveryKey` **原始 32 字节**为输入，`Argon2id(m,t,p,顶层 salt)` 得到
//!   `keyringKEK`，仅用于解顶层 `ciphertext`（keyring JSON）；
//! - 所有 AES-GCM（顶层与份额）使用统一 AAD：
//!   `UTF8("hivepost/workspace-recovery/v1\0") + canonical(去掉全部 ciphertext/signature 字段的对象)`；
//! - 签名域 `hivepost/workspace-recovery/v1\n` + canonical(去掉 signature 的完整恢复包)；
//! - 客户端验签顺序固定：验签 → 格式/上限 → 份额解密/合并 → 顶层解密/keyring 校验。

use super::canonical::*;
use crate::error::KernelError;
use crate::vault_defaults::{DEFAULT_ARGON2_M, DEFAULT_ARGON2_P, DEFAULT_ARGON2_T};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use unicode_normalization::UnicodeNormalization;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

pub const MAX_RECOVERY_PACKAGE_BYTES: usize = 256 * 1024;
pub const FACTOR_RECOVERY: &str = "recovery-code";
pub const FACTOR_KEEPER: &str = "keeper-code";
pub const FACTOR_HSM: &str = "platform-hsm";
pub const RECOVERY_FACTORS: [&str; 3] = [FACTOR_RECOVERY, FACTOR_KEEPER, FACTOR_HSM];
pub const RECOVERY_SHARE_CIPHERTEXT_BYTES: usize = 32 + 16;

const CODE: &str = "workspace.recovery";
const SHARES_CODE: &str = "workspace.recovery-shares";
const UNSEAL_CODE: &str = "workspace.recovery-unseal";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryKdf {
    pub alg: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryShare {
    pub factor: String,
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral_public_key: Option<String>,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceRecoveryPackage {
    pub format: String,
    pub schema: u32,
    pub workspace_id: String,
    pub recovery_version: u64,
    pub threshold: u8,
    pub shares_total: u8,
    pub key_epochs: Vec<u64>,
    pub kdf: RecoveryKdf,
    pub nonce: String,
    pub ciphertext: String,
    pub shares: Vec<RecoveryShare>,
    pub created_at_ms: u64,
    pub updated_by_device_id: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceKeyringEntry {
    pub key_epoch: u64,
    pub wk: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceKeyringDocument {
    pub format: String,
    pub schema: u32,
    pub workspace_id: String,
    pub keys: Vec<WorkspaceKeyringEntry>,
}

#[derive(Debug, Clone)]
pub struct RecoverySharePlan {
    pub factor: String,
    pub code: Option<String>,
    pub hsm_public_key_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RecoverySealMaterial {
    pub kdf_salt_hex: String,
    pub nonce_hex: String,
    /// 与 `share_plans` 等长；HSM 份额位置可为空字符串（不使用）。
    pub share_salts_hex: Vec<String>,
    /// 与 `share_plans` 等长。
    pub share_nonces_hex: Vec<String>,
    pub hsm_ephemeral_secret_hex: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RecoveryUnlockInputs<'a> {
    pub recovery_code: Option<&'a str>,
    pub keeper_code: Option<&'a str>,
    pub hsm_secret_key_hex: Option<&'a str>,
}

impl RecoverySealMaterial {
    pub fn random(share_plans: &[RecoverySharePlan]) -> Self {
        let mut share_salts_hex = Vec::with_capacity(share_plans.len());
        let mut share_nonces_hex = Vec::with_capacity(share_plans.len());
        let mut has_hsm = false;
        for plan in share_plans {
            if plan.factor == FACTOR_HSM {
                share_salts_hex.push(String::new());
                has_hsm = true;
            } else {
                share_salts_hex.push(hex::encode(random_bytes::<16>()));
            }
            share_nonces_hex.push(hex::encode(random_bytes::<12>()));
        }
        Self {
            kdf_salt_hex: hex::encode(random_bytes::<16>()),
            nonce_hex: hex::encode(random_bytes::<12>()),
            share_salts_hex,
            share_nonces_hex,
            hsm_ephemeral_secret_hex: has_hsm.then(|| hex::encode(random_bytes::<32>())),
        }
    }
}

impl WorkspaceKeyringEntry {
    pub fn wk_bytes(&self) -> Result<[u8; 32], KernelError> {
        decode_lower_hex_exact::<32>(&self.wk, "keyring.wk", UNSEAL_CODE)
    }
}

impl WorkspaceKeyringDocument {
    pub fn key_for_epoch(&self, key_epoch: u64) -> Option<Result<[u8; 32], KernelError>> {
        self.keys
            .iter()
            .find(|entry| entry.key_epoch == key_epoch)
            .map(WorkspaceKeyringEntry::wk_bytes)
    }

    fn validate(&self, expected_workspace_id: &str) -> Result<(), KernelError> {
        if self.format != KEYRING_FORMAT {
            return Err(err("workspace.unsupported", "keyring format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err("workspace.unsupported", "keyring schema 不受支持"));
        }
        if self.workspace_id != expected_workspace_id {
            return Err(err(UNSEAL_CODE, "keyring workspaceId 与恢复包不一致"));
        }
        if self.keys.is_empty() {
            return Err(err(UNSEAL_CODE, "keyring 不能为空"));
        }
        let mut previous = 0u64;
        for entry in &self.keys {
            if entry.key_epoch == 0 || entry.key_epoch <= previous {
                return Err(err(UNSEAL_CODE, "keyring keyEpoch 必须严格递增且 >=1"));
            }
            previous = entry.key_epoch;
            entry.wk_bytes()?;
        }
        Ok(())
    }
}

fn strip_ciphertext_and_signature(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("ciphertext");
            map.remove("signature");
            for child in map.values_mut() {
                strip_ciphertext_and_signature(child);
            }
        }
        Value::Array(items) => {
            for child in items.iter_mut() {
                strip_ciphertext_and_signature(child);
            }
        }
        _ => {}
    }
}

/// 统一 AAD：`UTF8("hivepost/workspace-recovery/v1\0") + canonical(去掉全部 ciphertext/signature 的对象)`。
pub fn recovery_aad_bytes(package: &WorkspaceRecoveryPackage) -> Result<Vec<u8>, KernelError> {
    let mut value = serde_json::to_value(package)
        .map_err(|_| err("workspace.unsupported", "恢复包无法序列化"))?;
    strip_ciphertext_and_signature(&mut value);
    let canonical = canonicalize_value(&value)?;
    let mut out = Vec::with_capacity(DOMAIN_WORKSPACE_RECOVERY.len() + 1 + canonical.len());
    out.extend_from_slice(DOMAIN_WORKSPACE_RECOVERY.as_bytes());
    out.push(0);
    out.extend_from_slice(&canonical);
    Ok(out)
}

pub fn normalize_factor_code(code: &str) -> String {
    code.nfkc()
        .collect::<String>()
        .chars()
        .filter(|ch| *ch != '-' && !ch.is_whitespace())
        .map(|ch| ch.to_ascii_uppercase())
        .collect()
}

impl WorkspaceRecoveryPackage {
    pub fn unsigned_value(&self) -> Value {
        remove_key(
            serde_json::to_value(self).unwrap_or(Value::Null),
            "signature",
        )
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        canonicalize_serializable(self)
    }

    pub fn validate_shape(&self) -> Result<(), KernelError> {
        if self.format != RECOVERY_PACKAGE_FORMAT {
            return Err(err("workspace.unsupported", "恢复包 format 不受支持"));
        }
        if self.schema != SCHEMA_V1 {
            return Err(err("workspace.unsupported", "恢复包 schema 不受支持"));
        }
        if self.kdf.alg != "argon2id" {
            return Err(err("workspace.unsupported", "恢复包 kdf.alg 不受支持"));
        }
        validate_workspace_id(&self.workspace_id, CODE)?;
        if self.recovery_version == 0 {
            return Err(err(CODE, "recoveryVersion 必须 >= 1"));
        }
        if self.created_at_ms == 0 {
            return Err(err(CODE, "createdAtMs 必须大于 0"));
        }
        validate_device_id(&self.updated_by_device_id, "updatedByDeviceId", CODE)?;
        if self.key_epochs.is_empty() {
            return Err(err(CODE, "keyEpochs 不能为空"));
        }
        let mut previous = 0u64;
        for epoch in &self.key_epochs {
            if *epoch == 0 || *epoch <= previous {
                return Err(err(CODE, "keyEpochs 必须严格递增且 >=1"));
            }
            previous = *epoch;
        }
        validate_argon2_params(self.kdf.m, self.kdf.t, self.kdf.p)?;
        decode_lower_hex_exact::<16>(&self.kdf.salt, "kdf.salt", CODE)?;
        decode_lower_hex_exact::<12>(&self.nonce, "nonce", CODE)?;
        let top_ciphertext = decode_lower_hex_vec(&self.ciphertext, "ciphertext", CODE)?;
        if top_ciphertext.len() < 16 {
            return Err(err(CODE, "顶层 ciphertext 少于 16B tag"));
        }
        decode_lower_hex_exact::<64>(&self.signature, "signature", CODE)?;
        if self.threshold < 2 {
            return Err(err(CODE, "threshold 必须 >= 2"));
        }
        if self.shares_total < self.threshold {
            return Err(err(CODE, "sharesTotal 必须 >= threshold"));
        }
        if self.shares.len() != self.shares_total as usize {
            return Err(err(CODE, "shares 数量必须等于 sharesTotal"));
        }
        if self.shares.is_empty() || self.shares.len() > RECOVERY_FACTORS.len() {
            return Err(err(CODE, "份额因子数量超出支持范围"));
        }
        let mut factors = BTreeSet::new();
        let mut hsm_count = 0usize;
        for share in &self.shares {
            if !RECOVERY_FACTORS.contains(&share.factor.as_str()) {
                return Err(err(CODE, "未知恢复份额因子"));
            }
            if !factors.insert(share.factor.as_str()) {
                return Err(err(CODE, "恢复份额因子重复"));
            }
            match (share.factor.as_str(), share.alg.as_str()) {
                (FACTOR_HSM, SUITE_ENVELOPE_V1) => {
                    hsm_count += 1;
                    if share.salt.is_some() {
                        return Err(err(CODE, "platform-hsm 份额不得带 salt"));
                    }
                    let ephemeral = share
                        .ephemeral_public_key
                        .as_deref()
                        .ok_or_else(|| err(CODE, "platform-hsm 份额缺少 ephemeralPublicKey"))?;
                    validate_x25519_public_hex(ephemeral, "shares.ephemeralPublicKey", CODE)?;
                }
                (FACTOR_RECOVERY | FACTOR_KEEPER, SUITE_RECOVERY_ARGON2_AES) => {
                    if share.ephemeral_public_key.is_some() {
                        return Err(err(CODE, "口令份额不得带 ephemeralPublicKey"));
                    }
                    let salt = share
                        .salt
                        .as_deref()
                        .ok_or_else(|| err(CODE, "口令份额缺少 salt"))?;
                    decode_lower_hex_exact::<16>(salt, "shares.salt", CODE)?;
                }
                (_, alg) if alg != SUITE_ENVELOPE_V1 && alg != SUITE_RECOVERY_ARGON2_AES => {
                    return Err(err("workspace.unsupported", "恢复份额 alg 不受支持"));
                }
                _ => return Err(err(CODE, "份额因子与 alg 不匹配")),
            }
            decode_lower_hex_exact::<12>(&share.nonce, "shares.nonce", CODE)?;
            let share_ciphertext =
                decode_lower_hex_vec(&share.ciphertext, "shares.ciphertext", CODE)?;
            if share_ciphertext.len() != RECOVERY_SHARE_CIPHERTEXT_BYTES {
                return Err(err(
                    CODE,
                    "份额密文长度必须为 48 字节（32B 份额 + 16B tag）",
                ));
            }
        }
        if hsm_count > 1 {
            return Err(err(CODE, "平台 HSM 份额至多 1 份"));
        }
        if hsm_count >= self.threshold as usize {
            return Err(err(
                CODE,
                "平台 HSM 单份永不足阈值（HSM 至多占 1 份且 threshold>=2）",
            ));
        }
        Ok(())
    }

    pub fn verify_signature(&self, signer_public_key_hex: &str) -> Result<(), KernelError> {
        verify_value_signature(
            signer_public_key_hex,
            DOMAIN_WORKSPACE_RECOVERY,
            &self.unsigned_value(),
            &self.signature,
            CODE,
            "工作区恢复包",
        )
    }

    pub fn package_sha256(&self) -> Result<String, KernelError> {
        Ok(sha256_hex(&self.canonical_json()?))
    }
}

fn validate_argon2_params(m: u32, t: u32, p: u32) -> Result<(), KernelError> {
    if m < DEFAULT_ARGON2_M || t < DEFAULT_ARGON2_T || p < DEFAULT_ARGON2_P {
        return Err(err(
            CODE,
            "Argon2id 参数不得低于 DEFAULT_ARGON2_M/T/P（参数不得被降级）",
        ));
    }
    if m > (1 << 20) || t > 64 || p > 16 || m < 8 * p {
        return Err(err(CODE, "Argon2id 参数超出范围"));
    }
    Ok(())
}

fn argon2_derive_bytes(
    input: &[u8],
    salt_hex: &str,
    m: u32,
    t: u32,
    p: u32,
) -> Result<[u8; 32], KernelError> {
    let salt = decode_lower_hex_exact::<16>(salt_hex, "kdf.salt", UNSEAL_CODE)?;
    let params = Params::new(m, t, p, Some(32)).map_err(|_| err(CODE, "Argon2id 参数非法"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(input, &salt, &mut out)
        .map_err(|_| err(UNSEAL_CODE, "Argon2id 派生失败"))?;
    Ok(out)
}

fn factor_x(factor: &str) -> Result<u8, KernelError> {
    match factor {
        FACTOR_RECOVERY => Ok(1),
        FACTOR_KEEPER => Ok(2),
        FACTOR_HSM => Ok(3),
        _ => Err(err(CODE, "未知恢复份额因子")),
    }
}

// ───────────── Shamir over GF(256), AES polynomial 0x11b ─────────────

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            result ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    result
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut result = 1u8;
    while exp > 0 {
        if exp & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    gf_pow(a, 254)
}

fn gf_div(a: u8, b: u8) -> u8 {
    gf_mul(a, gf_inv(b))
}

fn eval_poly(secret: &[u8; 32], coeffs: &[[u8; 32]], x: u8) -> [u8; 32] {
    let mut acc = [0u8; 32];
    let mut started = false;
    for coeff in coeffs.iter().rev() {
        if !started {
            acc = *coeff;
            started = true;
        } else {
            for i in 0..32 {
                acc[i] = gf_mul(acc[i], x) ^ coeff[i];
            }
        }
    }
    if !started {
        return *secret;
    }
    for i in 0..32 {
        acc[i] = gf_mul(acc[i], x) ^ secret[i];
    }
    acc
}

fn interpolate_at_zero(points: &[(u8, [u8; 32])]) -> Result<[u8; 32], KernelError> {
    if points.is_empty() {
        return Err(err(SHARES_CODE, "没有可用份额"));
    }
    let mut seen = BTreeSet::new();
    for (x, _) in points {
        if *x == 0 || !seen.insert(*x) {
            return Err(err(SHARES_CODE, "份额 x 坐标非法或重复"));
        }
    }
    let mut out = [0u8; 32];
    for i in 0..points.len() {
        let (xi, yi) = &points[i];
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, (xj, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf_mul(num, *xj);
            den = gf_mul(den, *xj ^ *xi);
        }
        let coeff = gf_div(num, den);
        for b in 0..32 {
            out[b] ^= gf_mul(yi[b], coeff);
        }
    }
    Ok(out)
}

fn derive_hsm_key(
    workspace_id: &str,
    recovery_version: u64,
    shared: &[u8; 32],
) -> Result<[u8; 32], KernelError> {
    let mut hasher = Sha256::new();
    hasher.update(b"hivepost/workspace-recovery/v1|hsm-salt|");
    hasher.update(workspace_id.as_bytes());
    hasher.update(b"|");
    hasher.update(recovery_version.to_string().as_bytes());
    let salt: [u8; 32] = hasher.finalize().into();
    let info = format!("hivepost/workspace-recovery/v1|hsm|{workspace_id}|{recovery_version}");
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut key = [0u8; 32];
    hk.expand(info.as_bytes(), &mut key)
        .map_err(|_| err(UNSEAL_CODE, "HSM 份额 HKDF 派生失败"))?;
    Ok(key)
}

fn aes_encrypt_hex(
    key: &[u8; 32],
    nonce_hex: &str,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<String, KernelError> {
    let nonce_raw = decode_lower_hex_exact::<12>(nonce_hex, "nonce", CODE)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| err(CODE, "AES-GCM 初始化失败"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| err(CODE, "AES-GCM 加密失败"))?;
    Ok(hex::encode(ciphertext))
}

fn aes_decrypt_hex(
    key: &[u8; 32],
    nonce_hex: &str,
    ciphertext_hex: &str,
    aad: &[u8],
) -> Result<Vec<u8>, KernelError> {
    let nonce_raw = decode_lower_hex_exact::<12>(nonce_hex, "nonce", UNSEAL_CODE)?;
    let ciphertext = decode_lower_hex_vec(ciphertext_hex, "ciphertext", UNSEAL_CODE)?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| err(UNSEAL_CODE, "AES-GCM 初始化失败"))?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_raw),
            Payload {
                msg: ciphertext.as_slice(),
                aad,
            },
        )
        .map_err(|_| {
            err(
                UNSEAL_CODE,
                "恢复包解密失败（口令/份额/AAD 不匹配或密文被篡改）",
            )
        })
}

/// 生成并签名恢复包。`keyring` 必须按 epoch 严格递增。
pub fn seal_workspace_recovery_package(
    workspace_id: &str,
    recovery_version: u64,
    threshold: u8,
    created_at_ms: u64,
    updated_by_device_id: &str,
    keyring: &[WorkspaceKeyringEntry],
    recovery_key: &[u8; 32],
    share_plans: &[RecoverySharePlan],
    signer_secret_hex: &str,
    material: Option<&RecoverySealMaterial>,
) -> Result<WorkspaceRecoveryPackage, KernelError> {
    validate_workspace_id(workspace_id, CODE)?;
    validate_device_id(updated_by_device_id, "updatedByDeviceId", CODE)?;
    if recovery_version == 0 {
        return Err(err(CODE, "recoveryVersion 必须 >= 1"));
    }
    if created_at_ms == 0 {
        return Err(err(CODE, "createdAtMs 必须大于 0"));
    }
    if threshold < 2 || threshold as usize > share_plans.len() {
        return Err(err(CODE, "threshold 必须 >=2 且 <= sharesTotal"));
    }
    if share_plans.is_empty() || share_plans.len() > RECOVERY_FACTORS.len() {
        return Err(err(CODE, "份额数量超出支持范围"));
    }
    let mut plans_by_factor = std::collections::BTreeMap::new();
    for plan in share_plans {
        if !RECOVERY_FACTORS.contains(&plan.factor.as_str()) {
            return Err(err(CODE, "未知恢复份额因子"));
        }
        if plans_by_factor.insert(plan.factor.as_str(), plan).is_some() {
            return Err(err(CODE, "恢复份额因子重复"));
        }
        match plan.factor.as_str() {
            FACTOR_HSM => {
                let hsm_pub = plan
                    .hsm_public_key_hex
                    .as_deref()
                    .ok_or_else(|| err(CODE, "platform-hsm 计划缺少 hsmPublicKey"))?;
                validate_x25519_public_hex(hsm_pub, "hsmPublicKey", CODE)?;
            }
            _ => {
                let code = plan
                    .code
                    .as_deref()
                    .ok_or_else(|| err(CODE, "口令份额计划缺少 code"))?;
                if normalize_factor_code(code).is_empty() {
                    return Err(err(CODE, "因子口令规范化后不能为空"));
                }
                if code.len() > 512 {
                    return Err(err(CODE, "因子口令过长"));
                }
            }
        }
    }
    if keyring.is_empty() {
        return Err(err(CODE, "keyring 不能为空"));
    }
    let mut key_epochs = Vec::with_capacity(keyring.len());
    let mut previous = 0u64;
    for entry in keyring {
        if entry.key_epoch == 0 || entry.key_epoch <= previous {
            return Err(err(CODE, "keyring 必须按 keyEpoch 严格递增且 >=1"));
        }
        previous = entry.key_epoch;
        entry.wk_bytes()?;
        key_epochs.push(entry.key_epoch);
    }
    let keyring_document = WorkspaceKeyringDocument {
        format: KEYRING_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: workspace_id.to_string(),
        keys: keyring.to_vec(),
    };
    keyring_document.validate(workspace_id)?;
    let keyring_plaintext = canonicalize_serializable(&keyring_document)?;

    let generated_material;
    let material = match material {
        Some(material) => material,
        None => {
            generated_material = RecoverySealMaterial::random(share_plans);
            &generated_material
        }
    };
    if material.share_salts_hex.len() != share_plans.len()
        || material.share_nonces_hex.len() != share_plans.len()
    {
        return Err(err(CODE, "确定性材料与份额计划长度不一致"));
    }
    decode_lower_hex_exact::<16>(&material.kdf_salt_hex, "kdf.salt", CODE)?;
    decode_lower_hex_exact::<12>(&material.nonce_hex, "nonce", CODE)?;

    let coeff_count = (threshold - 1) as usize;
    let mut coeffs = Vec::with_capacity(coeff_count);
    for _ in 0..coeff_count {
        coeffs.push(random_bytes::<32>());
    }

    let mut shares: Vec<RecoveryShare> = Vec::with_capacity(share_plans.len());
    let mut ephemeral_secret_for_hsm: Option<StaticSecret> = None;
    for (index, plan) in share_plans.iter().enumerate() {
        let share_nonce = material.share_nonces_hex[index].clone();
        decode_lower_hex_exact::<12>(&share_nonce, "shares.nonce", CODE)?;
        match plan.factor.as_str() {
            FACTOR_HSM => {
                let ephemeral_hex = material
                    .hsm_ephemeral_secret_hex
                    .clone()
                    .ok_or_else(|| err(CODE, "缺少 HSM 临时私钥材料"))?;
                let ephemeral_raw =
                    decode_lower_hex_exact::<32>(&ephemeral_hex, "hsmEphemeralSecret", CODE)?;
                let ephemeral_secret = StaticSecret::from(ephemeral_raw);
                let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
                ephemeral_secret_for_hsm = Some(ephemeral_secret);
                shares.push(RecoveryShare {
                    factor: FACTOR_HSM.to_string(),
                    alg: SUITE_ENVELOPE_V1.to_string(),
                    salt: None,
                    ephemeral_public_key: Some(hex::encode(ephemeral_public.to_bytes())),
                    nonce: share_nonce,
                    ciphertext: String::new(),
                });
            }
            _ => {
                let salt = material.share_salts_hex[index].clone();
                decode_lower_hex_exact::<16>(&salt, "shares.salt", CODE)?;
                shares.push(RecoveryShare {
                    factor: plan.factor.clone(),
                    alg: SUITE_RECOVERY_ARGON2_AES.to_string(),
                    salt: Some(salt),
                    ephemeral_public_key: None,
                    nonce: share_nonce,
                    ciphertext: String::new(),
                });
            }
        }
    }

    let mut package = WorkspaceRecoveryPackage {
        format: RECOVERY_PACKAGE_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: workspace_id.to_string(),
        recovery_version,
        threshold,
        shares_total: share_plans.len() as u8,
        key_epochs,
        kdf: RecoveryKdf {
            alg: "argon2id".to_string(),
            m: DEFAULT_ARGON2_M,
            t: DEFAULT_ARGON2_T,
            p: DEFAULT_ARGON2_P,
            salt: material.kdf_salt_hex.clone(),
        },
        nonce: material.nonce_hex.clone(),
        ciphertext: String::new(),
        shares,
        created_at_ms,
        updated_by_device_id: updated_by_device_id.to_string(),
        signature: String::new(),
    };
    let aad = recovery_aad_bytes(&package)?;

    // 封装各份额（Shamir 坐标按因子固定）。
    for plan in share_plans {
        let x = factor_x(&plan.factor)?;
        let share_bytes = eval_poly(recovery_key, &coeffs, x);
        let share = package
            .shares
            .iter_mut()
            .find(|share| share.factor == plan.factor)
            .ok_or_else(|| err(CODE, "份额计划与份额列表不一致"))?;
        let wrapped = match plan.factor.as_str() {
            FACTOR_HSM => {
                let hsm_pub_hex = plan
                    .hsm_public_key_hex
                    .as_deref()
                    .ok_or_else(|| err(CODE, "platform-hsm 计划缺少 hsmPublicKey"))?;
                let hsm_pub_raw = decode_lower_hex_exact::<32>(hsm_pub_hex, "hsmPublicKey", CODE)?;
                let hsm_pub = X25519PublicKey::from(hsm_pub_raw);
                let ephemeral_secret = ephemeral_secret_for_hsm
                    .as_ref()
                    .ok_or_else(|| err(CODE, "缺少 HSM 临时密钥"))?;
                let shared = ephemeral_secret.diffie_hellman(&hsm_pub);
                if !shared.was_contributory() {
                    return Err(err(CODE, "HSM X25519 协商失败（低阶/全零共享值）"));
                }
                let shared_bytes: [u8; 32] = shared.to_bytes();
                let key = derive_hsm_key(workspace_id, recovery_version, &shared_bytes)?;
                aes_encrypt_hex(&key, &share.nonce, &share_bytes, &aad)?
            }
            _ => {
                let code = plan
                    .code
                    .as_deref()
                    .ok_or_else(|| err(CODE, "口令份额计划缺少 code"))?;
                let normalized = normalize_factor_code(code);
                let salt_hex = share
                    .salt
                    .as_deref()
                    .ok_or_else(|| err(CODE, "口令份额缺少 salt"))?;
                let key = argon2_derive_bytes(
                    normalized.as_bytes(),
                    salt_hex,
                    package.kdf.m,
                    package.kdf.t,
                    package.kdf.p,
                )?;
                aes_encrypt_hex(&key, &share.nonce, &share_bytes, &aad)?
            }
        };
        share.ciphertext = wrapped;
    }

    let keyring_key = argon2_derive_bytes(
        recovery_key,
        &package.kdf.salt,
        package.kdf.m,
        package.kdf.t,
        package.kdf.p,
    )?;
    package.ciphertext = aes_encrypt_hex(&keyring_key, &package.nonce, &keyring_plaintext, &aad)?;

    let secret = ed25519_secret_from_hex(signer_secret_hex, CODE)?;
    let canonical = canonicalize_value(&package.unsigned_value())?;
    let message = domain_separated_message(DOMAIN_WORKSPACE_RECOVERY, &canonical);
    package.signature = sign_message_hex(&secret, &message);
    package.validate_shape()?;
    Ok(package)
}

/// 按固定顺序验签 → 格式/上限 → 份额解密/合并 → 顶层解密/keyring 校验。
pub fn open_workspace_recovery_package(
    package: &WorkspaceRecoveryPackage,
    signer_public_key_hex: &str,
    inputs: &RecoveryUnlockInputs<'_>,
) -> Result<WorkspaceKeyringDocument, KernelError> {
    package.verify_signature(signer_public_key_hex)?;
    package.validate_shape()?;

    let aad = recovery_aad_bytes(package)?;
    let mut points: Vec<(u8, [u8; 32])> = Vec::new();
    for share in &package.shares {
        let share_bytes = match share.factor.as_str() {
            FACTOR_RECOVERY => match inputs.recovery_code {
                Some(code) => {
                    let normalized = normalize_factor_code(code);
                    let salt_hex = share
                        .salt
                        .as_deref()
                        .ok_or_else(|| err(CODE, "口令份额缺少 salt"))?;
                    let key = argon2_derive_bytes(
                        normalized.as_bytes(),
                        salt_hex,
                        package.kdf.m,
                        package.kdf.t,
                        package.kdf.p,
                    )?;
                    Some(aes_decrypt_hex(
                        &key,
                        &share.nonce,
                        &share.ciphertext,
                        &aad,
                    )?)
                }
                None => None,
            },
            FACTOR_KEEPER => match inputs.keeper_code {
                Some(code) => {
                    let normalized = normalize_factor_code(code);
                    let salt_hex = share
                        .salt
                        .as_deref()
                        .ok_or_else(|| err(CODE, "口令份额缺少 salt"))?;
                    let key = argon2_derive_bytes(
                        normalized.as_bytes(),
                        salt_hex,
                        package.kdf.m,
                        package.kdf.t,
                        package.kdf.p,
                    )?;
                    Some(aes_decrypt_hex(
                        &key,
                        &share.nonce,
                        &share.ciphertext,
                        &aad,
                    )?)
                }
                None => None,
            },
            FACTOR_HSM => match inputs.hsm_secret_key_hex {
                Some(secret_hex) => {
                    let secret_raw =
                        decode_lower_hex_exact::<32>(secret_hex, "hsmSecretKey", UNSEAL_CODE)?;
                    let secret = StaticSecret::from(secret_raw);
                    let ephemeral_hex = share
                        .ephemeral_public_key
                        .as_deref()
                        .ok_or_else(|| err(CODE, "platform-hsm 份额缺少 ephemeralPublicKey"))?;
                    let ephemeral_raw =
                        decode_lower_hex_exact::<32>(ephemeral_hex, "ephemeralPublicKey", CODE)?;
                    let ephemeral_public = X25519PublicKey::from(ephemeral_raw);
                    let shared = secret.diffie_hellman(&ephemeral_public);
                    if !shared.was_contributory() {
                        return Err(err(UNSEAL_CODE, "HSM X25519 协商失败（低阶/全零共享值）"));
                    }
                    let shared_bytes: [u8; 32] = shared.to_bytes();
                    let key = derive_hsm_key(
                        &package.workspace_id,
                        package.recovery_version,
                        &shared_bytes,
                    )?;
                    Some(aes_decrypt_hex(
                        &key,
                        &share.nonce,
                        &share.ciphertext,
                        &aad,
                    )?)
                }
                None => None,
            },
            _ => return Err(err(CODE, "未知恢复份额因子")),
        };
        if let Some(bytes) = share_bytes {
            if bytes.len() != 32 {
                return Err(err(UNSEAL_CODE, "份额明文长度异常"));
            }
            let mut share_value = [0u8; 32];
            share_value.copy_from_slice(&bytes);
            points.push((factor_x(&share.factor)?, share_value));
        }
    }
    if points.len() < package.threshold as usize {
        return Err(err(SHARES_CODE, "可用份额数量不足 threshold"));
    }
    let recovery_key = interpolate_at_zero(&points)?;
    let keyring_key = argon2_derive_bytes(
        &recovery_key,
        &package.kdf.salt,
        package.kdf.m,
        package.kdf.t,
        package.kdf.p,
    )?;
    let plaintext = aes_decrypt_hex(&keyring_key, &package.nonce, &package.ciphertext, &aad)
        .map_err(|_| {
            err(
                UNSEAL_CODE,
                "顶层 keyring 解密失败（份额错误或恢复包被篡改）",
            )
        })?;
    let value: Value = serde_json::from_slice(&plaintext)
        .map_err(|_| err(UNSEAL_CODE, "keyring 明文不是合法 JSON"))?;
    let keyring: WorkspaceKeyringDocument = serde_json::from_value(value)
        .map_err(|_| err(UNSEAL_CODE, "keyring 字段非法或含未知字段"))?;
    keyring.validate(&package.workspace_id)?;
    let epochs: Vec<u64> = keyring.keys.iter().map(|entry| entry.key_epoch).collect();
    if epochs != package.key_epochs {
        return Err(err(
            UNSEAL_CODE,
            "keyring epoch 列表与恢复包 keyEpochs 不一致",
        ));
    }
    Ok(keyring)
}

pub fn parse_workspace_recovery_package(
    bytes: &[u8],
) -> Result<WorkspaceRecoveryPackage, KernelError> {
    if bytes.is_empty() || bytes.len() > MAX_RECOVERY_PACKAGE_BYTES {
        return Err(err(CODE, "恢复包为空或超过 256 KiB 上限"));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| err(CODE, "恢复包不是合法 JSON"))?;
    let package: WorkspaceRecoveryPackage =
        serde_json::from_value(value).map_err(|_| err(CODE, "恢复包字段非法或含未知字段"))?;
    Ok(package)
}
