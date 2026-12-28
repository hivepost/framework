use crate::error::KernelError;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::path::Path;
use unicode_normalization::UnicodeNormalization;

pub const VAULT_SCHEMA: u32 = 1;
pub const ESCROW_FORMAT: &str = "hivepost-cloud-escrow";
pub const ESCROW_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_THRESHOLD: u8 = 2;
pub const DEFAULT_ARGON2_M: u32 = 65536;
pub const DEFAULT_ARGON2_T: u32 = 3;
pub const DEFAULT_ARGON2_P: u32 = 1;
pub const PLATFORM_HSM_KEY_ID: &str = "platform-hsm";
pub const KEEPER_STALE_MONTHS: u64 = 12;

pub const FACTOR_PASSWORD: &str = "vault-password";
pub const FACTOR_RECOVERY: &str = "recovery-code";
pub const FACTOR_KEEPER: &str = "keeper-code";
pub const FACTOR_HSM: &str = "platform-hsm";

const SHARE_INDEX_PASSWORD: u8 = 1;
const SHARE_INDEX_RECOVERY: u8 = 2;
const SHARE_INDEX_KEEPER: u8 = 3;
const SHARE_INDEX_HSM: u8 = 4;

const RECOVERY_CODE_INFO: &str = "hivepost/escrow-share/recovery-code/v1";
const KEEPER_CODE_INFO: &str = "hivepost/escrow-share/keeper-code/v1";
const VMK_WRAP_INFO: &str = "hivepost/escrow-vmk/v1";
const ESCROW_SECRET_INFO: &str = "hivepost/escrow-secret/v1";
const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const MONTH_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Argon2idParams {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for Argon2idParams {
    fn default() -> Self {
        Self {
            m: DEFAULT_ARGON2_M,
            t: DEFAULT_ARGON2_T,
            p: DEFAULT_ARGON2_P,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind")]
pub enum FactorSpec {
    #[serde(rename = "argon2id")]
    Argon2id {
        m: u32,
        t: u32,
        p: u32,
        salt: String,
    },
    #[serde(rename = "hkdf-sha256")]
    HkdfSha256 { salt: String, info: String },
    #[serde(rename = "platform-hsm")]
    PlatformHsm {
        #[serde(rename = "hsmKeyId")]
        hsm_key_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WrappedKey {
    pub ciphertext: String,
    pub nonce: String,
    pub tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyAnchor {
    pub kdf: FactorSpec,
    pub wrapped: WrappedKey,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EscrowPolicyShare {
    pub share_id: String,
    pub factor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EscrowPolicy {
    pub threshold: u8,
    pub shares: Vec<EscrowPolicyShare>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SealedShare {
    pub share_id: String,
    pub share_index: u8,
    pub factor: FactorSpec,
    pub sealed: WrappedKey,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CloudEscrowBundle {
    pub format: String,
    pub schema_version: u32,
    pub version: u64,
    pub policy: EscrowPolicy,
    pub vmk_wrap: WrappedKey,
    pub sealed_shares: Vec<SealedShare>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeeperMeta {
    pub name: String,
    pub set_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at_ms: Option<u64>,
    #[serde(default)]
    pub confirmations: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultFile {
    pub schema: u32,
    pub password: KeyAnchor,
    pub escrow_secret: WrappedKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keeper: Option<KeeperMeta>,
}

#[derive(Debug, Clone, Default)]
pub struct RecoveryInputs<'a> {
    pub password: Option<&'a str>,
    pub recovery_code: Option<&'a str>,
    pub keeper_code: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockedVault {
    #[serde(skip_serializing)]
    pub vmk: [u8; 32],
    pub via: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryHealth {
    pub initialized: bool,
    pub escrow_version: Option<u64>,
    pub threshold: Option<u8>,
    pub shares: Vec<String>,
    pub cloud_recovery: bool,
    pub keeper_set: bool,
    pub keeper_name: Option<String>,
    pub keeper_set_at_ms: Option<u64>,
    pub keeper_confirmed_at_ms: Option<u64>,
    pub months_since_keeper_confirmed: Option<u64>,
    pub keeper_stale: bool,
    pub full_forget_recoverable: bool,
    pub missing_for_full_forget: Vec<String>,
    pub warnings: Vec<String>,
}

impl RecoveryHealth {
    fn empty(cloud_recovery: bool) -> Self {
        Self {
            initialized: false,
            escrow_version: None,
            threshold: None,
            shares: Vec::new(),
            cloud_recovery,
            keeper_set: false,
            keeper_name: None,
            keeper_set_at_ms: None,
            keeper_confirmed_at_ms: None,
            months_since_keeper_confirmed: None,
            keeper_stale: false,
            full_forget_recoverable: false,
            missing_for_full_forget: vec![FACTOR_KEEPER.to_string(), FACTOR_HSM.to_string()],
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VaultCreation {
    pub vault: VaultFile,
    pub escrow: CloudEscrowBundle,
    pub recovery_code: String,
    pub vmk: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct KeeperSetup {
    pub escrow: CloudEscrowBundle,
    pub keeper_code: String,
}

fn shape(message: impl Into<String>) -> KernelError {
    KernelError::coded("escrow.shape", message)
}

fn policy_err(message: impl Into<String>) -> KernelError {
    KernelError::coded("escrow.policy", message)
}

fn unseal_err() -> KernelError {
    KernelError::coded("escrow.unseal", "份额或密钥解封失败")
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn random_hex_16() -> String {
    hex::encode(random_bytes::<16>())
}

pub fn normalize_password(password: &str) -> String {
    password.nfkc().collect()
}

pub fn normalize_code(code: &str) -> String {
    code.trim()
        .chars()
        .filter(|c| *c != '-')
        .collect::<String>()
        .to_ascii_lowercase()
}

pub fn generate_recovery_code() -> String {
    generate_code()
}

pub fn generate_keeper_code() -> String {
    generate_code()
}

fn generate_code() -> String {
    let bytes = random_bytes::<15>();
    let mut chars = String::with_capacity(27);
    for i in 0..24usize {
        let byte_index = (i * 5) / 8;
        let bit_offset = (i * 5) % 8;
        let byte = bytes[byte_index] as u16;
        let next = if byte_index + 1 < bytes.len() {
            bytes[byte_index + 1] as u16
        } else {
            0
        };
        let value = (((byte << 8) | next) >> (11 - bit_offset)) & 0x1f;
        chars.push(CROCKFORD[value as usize] as char);
        if (i + 1) % 6 == 0 && i < 23 {
            chars.push('-');
        }
    }
    chars
}

fn hex_to_fixed<const N: usize>(value: &str, field: &str) -> Result<[u8; N], KernelError> {
    let bytes = hex::decode(value).map_err(|_| shape(format!("{field} 不是合法 hex")))?;
    bytes
        .try_into()
        .map_err(|_| shape(format!("{field} 长度不符")))
}

fn validate_wrapped(wrapped: &WrappedKey, field: &str) -> Result<(), KernelError> {
    let _nonce = hex_to_fixed::<12>(&wrapped.nonce, &format!("{field}.nonce"))?;
    let _tag = hex_to_fixed::<16>(&wrapped.tag, &format!("{field}.tag"))?;
    if wrapped.ciphertext.is_empty() || hex::decode(&wrapped.ciphertext).is_err() {
        return Err(shape(format!("{field}.ciphertext 不是合法 hex")));
    }
    Ok(())
}

fn validate_factor(factor: &FactorSpec, field: &str) -> Result<(), KernelError> {
    match factor {
        FactorSpec::Argon2id { m, t, p, salt } => {
            let _salt = hex_to_fixed::<16>(salt, &format!("{field}.salt"))?;
            if *m < 8 || *m > (1 << 20) || *p < 1 || *p > 16 || *t < 1 || *t > 64 || *m < 8 * *p {
                return Err(shape(format!("{field} 的 Argon2id 参数超出范围")));
            }
        }
        FactorSpec::HkdfSha256 { salt, info } => {
            let _salt = hex_to_fixed::<16>(salt, &format!("{field}.salt"))?;
            if info.is_empty() || info.len() > 128 {
                return Err(shape(format!("{field}.info 不合法")));
            }
        }
        FactorSpec::PlatformHsm { hsm_key_id } => {
            if hsm_key_id.trim().is_empty() {
                return Err(shape(format!("{field}.hsmKeyId 不能为空")));
            }
        }
    }
    Ok(())
}

fn factor_matches_kind(kind: &str, spec: &FactorSpec) -> bool {
    match (kind, spec) {
        (FACTOR_PASSWORD, FactorSpec::Argon2id { .. }) => true,
        (FACTOR_RECOVERY, FactorSpec::HkdfSha256 { info, .. }) => info == RECOVERY_CODE_INFO,
        (FACTOR_KEEPER, FactorSpec::HkdfSha256 { info, .. }) => info == KEEPER_CODE_INFO,
        (FACTOR_HSM, FactorSpec::PlatformHsm { hsm_key_id }) => hsm_key_id == PLATFORM_HSM_KEY_ID,
        _ => false,
    }
}

pub fn validate_escrow(escrow: &CloudEscrowBundle) -> Result<(), KernelError> {
    if escrow.format != ESCROW_FORMAT {
        return Err(shape("escrow.format 不受支持"));
    }
    if escrow.schema_version != ESCROW_SCHEMA_VERSION {
        return Err(KernelError::coded(
            "escrow.version",
            format!("escrow schemaVersion 不受支持：{}", escrow.schema_version),
        ));
    }
    if escrow.version == 0 {
        return Err(shape("escrow.version 必须从 1 开始"));
    }
    validate_wrapped(&escrow.vmk_wrap, "vmkWrap")?;
    let n = escrow.policy.shares.len();
    if n == 0 || n > 255 {
        return Err(policy_err("policy.shares 数量非法"));
    }
    if escrow.policy.threshold == 0 || escrow.policy.threshold as usize > n {
        return Err(policy_err("threshold 必须满足 1 ≤ k ≤ n"));
    }
    if escrow.sealed_shares.len() != n {
        return Err(shape("sealedShares 数量与 policy.shares 不一致"));
    }
    let mut ids = std::collections::HashSet::new();
    let mut indices = std::collections::HashSet::new();
    for share in &escrow.policy.shares {
        if share.share_id.trim().is_empty() || !ids.insert(share.share_id.as_str()) {
            return Err(policy_err("policy.shares 的 shareId 为空或重复"));
        }
        if ![FACTOR_PASSWORD, FACTOR_RECOVERY, FACTOR_KEEPER, FACTOR_HSM]
            .contains(&share.factor.as_str())
        {
            return Err(policy_err(format!("未知份额因子：{}", share.factor)));
        }
    }
    for sealed in &escrow.sealed_shares {
        let policy_share = escrow
            .policy
            .shares
            .iter()
            .find(|s| s.share_id == sealed.share_id)
            .ok_or_else(|| shape("sealedShares 含 policy 未声明的 shareId"))?;
        if sealed.share_index == 0 || !indices.insert(sealed.share_index) {
            return Err(policy_err("份额 x 坐标必须在 1..255 且不重复"));
        }
        validate_factor(&sealed.factor, "sealedShare.factor")?;
        if !factor_matches_kind(&policy_share.factor, &sealed.factor) {
            return Err(shape("sealedShare 的因子描述与 policy 不一致"));
        }
        validate_wrapped(&sealed.sealed, "sealedShare.sealed")?;
    }
    Ok(())
}

fn argon2_derive(
    password: &str,
    salt_hex: &str,
    m: u32,
    t: u32,
    p: u32,
) -> Result<[u8; 32], KernelError> {
    let salt = hex_to_fixed::<16>(salt_hex, "kdf.salt")?;
    let params = Params::new(m, t, p, Some(32)).map_err(|_| shape("Argon2id 参数非法"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let normalized = normalize_password(password);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(normalized.as_bytes(), &salt, &mut out)
        .map_err(|_| shape("Argon2id 派生失败"))?;
    Ok(out)
}

fn hkdf_derive(ikm: &[u8], salt_hex: &str, info: &str) -> Result<[u8; 32], KernelError> {
    let salt = hex_to_fixed::<16>(salt_hex, "kdf.salt")?;
    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info.as_bytes(), &mut out)
        .map_err(|_| shape("HKDF 派生失败"))?;
    Ok(out)
}

fn derive_factor_kek(
    factor: &FactorSpec,
    secret: &str,
    hsm_key: Option<&[u8; 32]>,
) -> Result<[u8; 32], KernelError> {
    match factor {
        FactorSpec::Argon2id { m, t, p, salt } => argon2_derive(secret, salt, *m, *t, *p),
        FactorSpec::HkdfSha256 { salt, info } => {
            let normalized = normalize_code(secret);
            hkdf_derive(normalized.as_bytes(), salt, info)
        }
        FactorSpec::PlatformHsm { hsm_key_id } => {
            if hsm_key_id != PLATFORM_HSM_KEY_ID {
                return Err(shape("未知 hsmKeyId"));
            }
            let key = hsm_key.ok_or_else(unseal_err)?;
            Ok(*key)
        }
    }
}

fn seal_bytes(key: &[u8; 32], plaintext: &[u8]) -> Result<WrappedKey, KernelError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| shape("密钥长度非法"))?;
    let nonce_bytes = random_bytes::<12>();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut combined = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| shape("AES-256-GCM 封装失败"))?;
    if combined.len() < 16 {
        return Err(shape("AES-256-GCM 输出过短"));
    }
    let tag = combined.split_off(combined.len() - 16);
    Ok(WrappedKey {
        ciphertext: hex::encode(combined),
        nonce: hex::encode(nonce_bytes),
        tag: hex::encode(tag),
    })
}

fn open_bytes(key: &[u8; 32], wrapped: &WrappedKey) -> Option<Vec<u8>> {
    let nonce_bytes = hex::decode(&wrapped.nonce).ok()?;
    if nonce_bytes.len() != 12 {
        return None;
    }
    let tag = hex::decode(&wrapped.tag).ok()?;
    if tag.len() != 16 {
        return None;
    }
    let mut combined = hex::decode(&wrapped.ciphertext).ok()?;
    combined.extend_from_slice(&tag);
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), combined.as_slice())
        .ok()
}

fn hkdf_key(ikm: &[u8; 32], info: &str) -> [u8; 32] {
    let salt = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info.as_bytes(), &mut out)
        .expect("32-byte HKDF output is always valid");
    out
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

/// f(x) = secret + coeffs[0]·x + coeffs[1]·x² + … (逐字节在 GF(256) 上求值)。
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
        return Err(KernelError::coded("escrow.shares", "没有可用份额"));
    }
    let mut seen = std::collections::HashSet::new();
    for (x, _) in points {
        if *x == 0 || !seen.insert(*x) {
            return Err(policy_err("份额 x 坐标非法或重复"));
        }
    }
    let mut out = [0u8; 32];
    for i in 0..points.len() {
        let (xi, yi) = &points[i];
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..points.len() {
            if i == j {
                continue;
            }
            let xj = points[j].0;
            num = gf_mul(num, xj);
            den = gf_mul(den, xj ^ *xi);
        }
        let coeff = gf_div(num, den);
        for b in 0..32 {
            out[b] ^= gf_mul(yi[b], coeff);
        }
    }
    Ok(out)
}

fn factor_rank(factor: &str) -> u8 {
    match factor {
        FACTOR_PASSWORD => 1,
        FACTOR_RECOVERY => 2,
        FACTOR_KEEPER => 3,
        FACTOR_HSM => 4,
        _ => 9,
    }
}

fn share_id_for_factor(factor: &str) -> String {
    format!("share-{factor}")
}

fn seal_share_with_factor(
    factor: &FactorSpec,
    secret: &str,
    hsm_key: Option<&[u8; 32]>,
    share_bytes: &[u8; 32],
) -> Result<WrappedKey, KernelError> {
    let kek = derive_factor_kek(factor, secret, hsm_key)?;
    seal_bytes(&kek, share_bytes)
}

pub fn create_vault(
    password: &str,
    params: Argon2idParams,
    host_cloud_key: Option<&[u8; 32]>,
) -> Result<VaultCreation, KernelError> {
    if password.is_empty() {
        return Err(KernelError::Validation("保险柜口令不能为空".into()));
    }
    let vmk = random_bytes::<32>();
    create_vault_inner(vmk, password, params, host_cloud_key)
}

/// 用已有 VMK 为新设备创建保险柜信封（ADR 0010 D5：VMK 经包封下发一次，
/// 新设备以本地口令重新封装自己的口令锚点与恢复份额，不改变 VMK 本身）。
pub fn create_vault_with_vmk(
    vmk: &[u8; 32],
    password: &str,
    params: Argon2idParams,
    host_cloud_key: Option<&[u8; 32]>,
) -> Result<VaultCreation, KernelError> {
    if password.is_empty() {
        return Err(KernelError::Validation("保险柜口令不能为空".into()));
    }
    create_vault_inner(*vmk, password, params, host_cloud_key)
}

fn create_vault_inner(
    vmk: [u8; 32],
    password: &str,
    params: Argon2idParams,
    host_cloud_key: Option<&[u8; 32]>,
) -> Result<VaultCreation, KernelError> {
    let anchor_kdf = FactorSpec::Argon2id {
        m: params.m,
        t: params.t,
        p: params.p,
        salt: random_hex_16(),
    };
    let anchor_kek = derive_factor_kek(&anchor_kdf, password, None)?;
    let anchor_wrapped = seal_bytes(&anchor_kek, &vmk)?;

    let er = random_bytes::<32>();
    let coeff_count = (DEFAULT_THRESHOLD - 1) as usize;
    let mut coeffs = Vec::with_capacity(coeff_count);
    for _ in 0..coeff_count {
        coeffs.push(random_bytes::<32>());
    }

    let vmk_key = hkdf_key(&er, VMK_WRAP_INFO);
    let vmk_wrap = seal_bytes(&vmk_key, &vmk)?;

    let mut policy_shares: Vec<EscrowPolicyShare> = Vec::new();
    let mut sealed_shares: Vec<SealedShare> = Vec::new();

    let pw_factor = FactorSpec::Argon2id {
        m: params.m,
        t: params.t,
        p: params.p,
        salt: random_hex_16(),
    };
    let pw_share = eval_poly(&er, &coeffs, SHARE_INDEX_PASSWORD);
    let pw_sealed = seal_share_with_factor(&pw_factor, password, None, &pw_share)?;
    policy_shares.push(EscrowPolicyShare {
        share_id: share_id_for_factor(FACTOR_PASSWORD),
        factor: FACTOR_PASSWORD.into(),
    });
    sealed_shares.push(SealedShare {
        share_id: share_id_for_factor(FACTOR_PASSWORD),
        share_index: SHARE_INDEX_PASSWORD,
        factor: pw_factor,
        sealed: pw_sealed,
    });

    let recovery_code = generate_recovery_code();
    let recovery_factor = FactorSpec::HkdfSha256 {
        salt: random_hex_16(),
        info: RECOVERY_CODE_INFO.into(),
    };
    let recovery_share = eval_poly(&er, &coeffs, SHARE_INDEX_RECOVERY);
    let recovery_sealed =
        seal_share_with_factor(&recovery_factor, &recovery_code, None, &recovery_share)?;
    policy_shares.push(EscrowPolicyShare {
        share_id: share_id_for_factor(FACTOR_RECOVERY),
        factor: FACTOR_RECOVERY.into(),
    });
    sealed_shares.push(SealedShare {
        share_id: share_id_for_factor(FACTOR_RECOVERY),
        share_index: SHARE_INDEX_RECOVERY,
        factor: recovery_factor,
        sealed: recovery_sealed,
    });

    if let Some(hsm_key) = host_cloud_key {
        let hsm_factor = FactorSpec::PlatformHsm {
            hsm_key_id: PLATFORM_HSM_KEY_ID.into(),
        };
        let hsm_share = eval_poly(&er, &coeffs, SHARE_INDEX_HSM);
        let hsm_sealed = seal_share_with_factor(&hsm_factor, "", Some(hsm_key), &hsm_share)?;
        policy_shares.push(EscrowPolicyShare {
            share_id: share_id_for_factor(FACTOR_HSM),
            factor: FACTOR_HSM.into(),
        });
        sealed_shares.push(SealedShare {
            share_id: share_id_for_factor(FACTOR_HSM),
            share_index: SHARE_INDEX_HSM,
            factor: hsm_factor,
            sealed: hsm_sealed,
        });
    }

    let escrow = CloudEscrowBundle {
        format: ESCROW_FORMAT.into(),
        schema_version: ESCROW_SCHEMA_VERSION,
        version: 1,
        policy: EscrowPolicy {
            threshold: DEFAULT_THRESHOLD,
            shares: policy_shares,
        },
        vmk_wrap,
        sealed_shares,
    };
    validate_escrow(&escrow)?;

    let mut secret_plain = Vec::with_capacity(32 * (1 + coeff_count));
    secret_plain.extend_from_slice(&er);
    for coeff in &coeffs {
        secret_plain.extend_from_slice(coeff);
    }
    let secret_key = hkdf_key(&vmk, ESCROW_SECRET_INFO);
    let escrow_secret = seal_bytes(&secret_key, &secret_plain)?;

    let vault = VaultFile {
        schema: VAULT_SCHEMA,
        password: KeyAnchor {
            kdf: anchor_kdf,
            wrapped: anchor_wrapped,
        },
        escrow_secret,
        keeper: None,
    };
    Ok(VaultCreation {
        vault,
        escrow,
        recovery_code,
        vmk,
    })
}

fn unlock_vmk(vault: &VaultFile, password: &str) -> Result<[u8; 32], KernelError> {
    if vault.schema != VAULT_SCHEMA {
        return Err(KernelError::coded(
            "vault.version",
            format!("vault schema 不受支持：{}", vault.schema),
        ));
    }
    validate_factor(&vault.password.kdf, "vault.password.kdf")?;
    let kek = derive_factor_kek(&vault.password.kdf, password, None)?;
    let plain = open_bytes(&kek, &vault.password.wrapped)
        .ok_or_else(|| KernelError::coded("vault.unseal", "口令无法解封保险柜"))?;
    plain
        .as_slice()
        .try_into()
        .map_err(|_| KernelError::coded("vault.unseal", "解封结果长度异常"))
}

pub fn unlock_by_password(vault: &VaultFile, password: &str) -> Result<[u8; 32], KernelError> {
    unlock_vmk(vault, password)
}

/// L1 重包裹（ADR 0096）：用已持有的 VMK 与新口令生成全新的 Argon2id 口令锚点（默认参数 + 新随机盐），
/// 只替换 `vault.password`；`escrow_secret`、`keeper` meta 与其余字段原样保留。
pub fn rewrap_password(
    vault: &VaultFile,
    vmk: &[u8; 32],
    new_password: &str,
    params: Argon2idParams,
) -> Result<VaultFile, KernelError> {
    if new_password.is_empty() {
        return Err(KernelError::coded("vault.rewrap", "新口令不能为空"));
    }
    if vault.schema != VAULT_SCHEMA {
        return Err(KernelError::coded(
            "vault.version",
            format!("vault schema 不受支持：{}", vault.schema),
        ));
    }
    let kdf = FactorSpec::Argon2id {
        m: params.m,
        t: params.t,
        p: params.p,
        salt: random_hex_16(),
    };
    let kek = derive_factor_kek(&kdf, new_password, None)
        .map_err(|e| KernelError::coded("vault.rewrap", format!("派生新口令密钥失败：{e}")))?;
    let wrapped = seal_bytes(&kek, vmk)
        .map_err(|e| KernelError::coded("vault.rewrap", format!("封装保险柜密钥失败：{e}")))?;
    let mut next = vault.clone();
    next.password = KeyAnchor { kdf, wrapped };
    Ok(next)
}

pub fn add_keeper(
    vault: &VaultFile,
    escrow: &CloudEscrowBundle,
    password: &str,
) -> Result<KeeperSetup, KernelError> {
    validate_escrow(escrow)?;
    let vmk = unlock_vmk(vault, password)
        .map_err(|_| KernelError::coded("escrow.unseal", "无法解封保险柜以设置保管人"))?;
    let secret_key = hkdf_key(&vmk, ESCROW_SECRET_INFO);
    let secret_plain = open_bytes(&secret_key, &vault.escrow_secret)
        .ok_or_else(|| shape("escrow_secret 无法解封"))?;
    let threshold = escrow.policy.threshold as usize;
    if secret_plain.len() != 32 * threshold {
        return Err(shape("escrow_secret 长度与阈值不符"));
    }
    let mut er = [0u8; 32];
    er.copy_from_slice(&secret_plain[..32]);
    let mut coeffs = Vec::with_capacity(threshold.saturating_sub(1));
    for i in 1..threshold {
        let mut coeff = [0u8; 32];
        coeff.copy_from_slice(&secret_plain[i * 32..(i + 1) * 32]);
        coeffs.push(coeff);
    }

    let keeper_share = eval_poly(&er, &coeffs, SHARE_INDEX_KEEPER);
    let keeper_code = generate_keeper_code();
    let keeper_factor = FactorSpec::HkdfSha256 {
        salt: random_hex_16(),
        info: KEEPER_CODE_INFO.into(),
    };
    let keeper_sealed = seal_share_with_factor(&keeper_factor, &keeper_code, None, &keeper_share)?;

    let share_id = share_id_for_factor(FACTOR_KEEPER);
    let mut next = escrow.clone();
    if let Some(existing) = next
        .policy
        .shares
        .iter_mut()
        .find(|s| s.factor == FACTOR_KEEPER)
    {
        existing.share_id = share_id.clone();
    } else {
        next.policy.shares.push(EscrowPolicyShare {
            share_id: share_id.clone(),
            factor: FACTOR_KEEPER.into(),
        });
    }
    if let Some(existing) = next
        .sealed_shares
        .iter_mut()
        .find(|s| s.share_id == share_id)
    {
        existing.share_index = SHARE_INDEX_KEEPER;
        existing.factor = keeper_factor;
        existing.sealed = keeper_sealed;
    } else {
        next.sealed_shares.push(SealedShare {
            share_id: share_id.clone(),
            share_index: SHARE_INDEX_KEEPER,
            factor: keeper_factor,
            sealed: keeper_sealed,
        });
    }
    next.policy.shares.sort_by_key(|s| factor_rank(&s.factor));
    next.sealed_shares.sort_by_key(|s| s.share_index);
    next.version += 1;
    validate_escrow(&next)?;
    Ok(KeeperSetup {
        escrow: next,
        keeper_code,
    })
}

pub fn recover_vault(
    escrow: &CloudEscrowBundle,
    host_cloud_key: Option<&[u8; 32]>,
    inputs: &RecoveryInputs,
) -> Result<UnlockedVault, KernelError> {
    validate_escrow(escrow)?;
    let threshold = escrow.policy.threshold as usize;
    let mut collected: Vec<(u8, [u8; 32], String)> = Vec::new();

    for policy_share in &escrow.policy.shares {
        let sealed = escrow
            .sealed_shares
            .iter()
            .find(|s| s.share_id == policy_share.share_id)
            .ok_or_else(|| shape("policy 里有份额缺少密封件"))?;
        let opened = match policy_share.factor.as_str() {
            FACTOR_PASSWORD => match inputs.password {
                Some(password) => {
                    let kek = derive_factor_kek(&sealed.factor, password, None)?;
                    let bytes = open_bytes(&kek, &sealed.sealed).ok_or_else(unseal_err)?;
                    Some(bytes)
                }
                None => None,
            },
            FACTOR_RECOVERY => match inputs.recovery_code {
                Some(code) => {
                    let kek = derive_factor_kek(&sealed.factor, code, None)?;
                    let bytes = open_bytes(&kek, &sealed.sealed).ok_or_else(unseal_err)?;
                    Some(bytes)
                }
                None => None,
            },
            FACTOR_KEEPER => match inputs.keeper_code {
                Some(code) => {
                    let kek = derive_factor_kek(&sealed.factor, code, None)?;
                    let bytes = open_bytes(&kek, &sealed.sealed).ok_or_else(unseal_err)?;
                    Some(bytes)
                }
                None => None,
            },
            FACTOR_HSM => match host_cloud_key {
                Some(key) => {
                    let kek = derive_factor_kek(&sealed.factor, "", Some(key))?;
                    let bytes = open_bytes(&kek, &sealed.sealed).ok_or_else(unseal_err)?;
                    Some(bytes)
                }
                None => None,
            },
            other => return Err(policy_err(format!("未知份额因子：{other}"))),
        };
        if let Some(bytes) = opened {
            if bytes.len() != 32 {
                return Err(unseal_err());
            }
            let mut share = [0u8; 32];
            share.copy_from_slice(&bytes);
            collected.push((sealed.share_index, share, policy_share.factor.clone()));
        }
    }

    if collected.len() < threshold {
        return Err(KernelError::coded(
            "escrow.shares",
            format!("可用份额 {} 份，少于阈值 {}", collected.len(), threshold),
        ));
    }

    collected.sort_by_key(|(index, _, _)| *index);
    let points: Vec<(u8, [u8; 32])> = collected
        .iter()
        .take(threshold)
        .map(|(index, share, _)| (*index, *share))
        .collect();
    let er = interpolate_at_zero(&points)?;
    let vmk_key = hkdf_key(&er, VMK_WRAP_INFO);
    let vmk_plain = open_bytes(&vmk_key, &escrow.vmk_wrap).ok_or_else(unseal_err)?;
    let vmk: [u8; 32] = vmk_plain.as_slice().try_into().map_err(|_| unseal_err())?;
    Ok(UnlockedVault {
        vmk,
        via: collected.into_iter().map(|(_, _, factor)| factor).collect(),
    })
}

pub fn compute_recovery_health(
    vault: Option<&VaultFile>,
    escrow: Option<&CloudEscrowBundle>,
    cloud_capability: bool,
    now_ms: u64,
) -> RecoveryHealth {
    let (Some(vault), Some(escrow)) = (vault, escrow) else {
        return RecoveryHealth::empty(cloud_capability);
    };
    let shares: Vec<String> = escrow
        .policy
        .shares
        .iter()
        .map(|s| s.factor.clone())
        .collect();
    let has_hsm = shares.iter().any(|f| f == FACTOR_HSM);
    let has_keeper_share = shares.iter().any(|f| f == FACTOR_KEEPER);
    let cloud_recovery = cloud_capability && has_hsm;
    let keeper_set = vault.keeper.is_some() && has_keeper_share;
    let (keeper_name, keeper_set_at_ms, keeper_confirmed_at_ms) = match &vault.keeper {
        Some(meta) => (
            Some(meta.name.clone()),
            Some(meta.set_at_ms),
            meta.confirmed_at_ms,
        ),
        None => (None, None, None),
    };
    let months_since = vault.keeper.as_ref().map(|meta| {
        let anchor = meta.confirmed_at_ms.unwrap_or(meta.set_at_ms);
        now_ms.saturating_sub(anchor) / MONTH_MS
    });
    let keeper_stale = months_since
        .map(|months| months > KEEPER_STALE_MONTHS)
        .unwrap_or(false);
    let mut missing = Vec::new();
    if !keeper_set {
        missing.push(FACTOR_KEEPER.to_string());
    }
    if !cloud_recovery {
        missing.push(FACTOR_HSM.to_string());
    }
    let mut warnings = Vec::new();
    if !keeper_set {
        warnings.push("keeper-missing".to_string());
    }
    if keeper_stale {
        warnings.push("keeper-stale".to_string());
    }
    if !cloud_recovery {
        warnings.push("cloud-recovery-unavailable".to_string());
    }
    RecoveryHealth {
        initialized: true,
        escrow_version: Some(escrow.version),
        threshold: Some(escrow.policy.threshold),
        shares,
        cloud_recovery,
        keeper_set,
        keeper_name,
        keeper_set_at_ms,
        keeper_confirmed_at_ms,
        months_since_keeper_confirmed: months_since,
        keeper_stale,
        full_forget_recoverable: missing.is_empty(),
        missing_for_full_forget: missing,
        warnings,
    }
}

pub fn months_since(previous_ms: u64, now_ms: u64) -> u64 {
    now_ms.saturating_sub(previous_ms) / MONTH_MS
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), KernelError> {
    let tmp_path = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(value)?;
    {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let mut content = bytes;
            content.push(b'\n');
            fs::write(&tmp_path, content)?;
        }
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> Argon2idParams {
        Argon2idParams {
            m: 1024,
            t: 1,
            p: 1,
        }
    }

    const HSM_KEY: [u8; 32] = [7u8; 32];

    #[test]
    fn gf_mul_matches_aes_field() {
        assert_eq!(gf_mul(0x57, 0x83), 0xc1);
        for a in 1u8..=255 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1, "inverse failed for {a}");
        }
    }

    #[test]
    fn shamir_any_two_of_four_reconstructs_secret() {
        let er = random_bytes::<32>();
        let coeff = random_bytes::<32>();
        let coeffs = vec![coeff];
        let shares: Vec<(u8, [u8; 32])> =
            (1..=4).map(|x| (x, eval_poly(&er, &coeffs, x))).collect();
        for i in 0..shares.len() {
            assert_ne!(shares[i].1, er);
            for j in (i + 1)..shares.len() {
                let points = vec![shares[i], shares[j]];
                assert_eq!(interpolate_at_zero(&points).unwrap(), er);
            }
        }
    }

    #[test]
    fn recovery_code_has_24_crockford_chars_in_4_groups() {
        let code = generate_recovery_code();
        assert_eq!(code.len(), 27);
        assert_eq!(code.matches('-').count(), 3);
        let stripped = normalize_code(&code);
        assert_eq!(stripped.len(), 24);
        assert!(stripped.chars().all(|c| CROCKFORD.contains(&(c as u8))));
    }

    #[test]
    fn create_and_unlock_by_password_roundtrip() {
        let created = create_vault("correct horse", fast(), None).unwrap();
        let vmk = unlock_by_password(&created.vault, "correct horse").unwrap();
        let direct = open_bytes(
            &derive_factor_kek(&created.vault.password.kdf, "correct horse", None).unwrap(),
            &created.vault.password.wrapped,
        )
        .unwrap();
        assert_eq!(vmk.as_slice(), direct.as_slice());
        let err = unlock_by_password(&created.vault, "wrong").unwrap_err();
        assert_eq!(err.code(), Some("vault.unseal"));
        assert_eq!(created.escrow.policy.shares.len(), 2);
        assert_eq!(created.escrow.policy.threshold, 2);
    }

    #[test]
    fn two_of_four_all_pairs_and_singles() {
        let created = create_vault("pw-2of4", fast(), Some(&HSM_KEY)).unwrap();
        let setup = add_keeper(&created.vault, &created.escrow, "pw-2of4").unwrap();
        let escrow = setup.escrow;
        assert_eq!(escrow.policy.shares.len(), 4);
        assert_eq!(escrow.policy.threshold, 2);
        assert_eq!(escrow.version, 2);
        let vmk_expected = unlock_by_password(&created.vault, "pw-2of4").unwrap();
        let rc = created.recovery_code.as_str();
        let kc = setup.keeper_code.as_str();

        let cases: Vec<(Option<&str>, Option<&str>, Option<&str>, Option<&[u8; 32]>)> = vec![
            (Some("pw-2of4"), Some(rc), None, None),
            (Some("pw-2of4"), None, Some(kc), None),
            (Some("pw-2of4"), None, None, Some(&HSM_KEY)),
            (None, Some(rc), Some(kc), None),
            (None, Some(rc), None, Some(&HSM_KEY)),
            (None, None, Some(kc), Some(&HSM_KEY)),
        ];
        for (password, recovery, keeper, hsm) in cases {
            let unlocked = recover_vault(
                &escrow,
                hsm,
                &RecoveryInputs {
                    password,
                    recovery_code: recovery,
                    keeper_code: keeper,
                },
            )
            .unwrap();
            assert_eq!(unlocked.vmk, vmk_expected);
        }

        // 任意单份都不足阈值 2。
        let single_cases: Vec<(Option<&str>, Option<&str>, Option<&str>, Option<&[u8; 32]>)> = vec![
            (Some("pw-2of4"), None, None, None),
            (None, Some(rc), None, None),
            (None, None, Some(kc), None),
            (None, None, None, Some(&HSM_KEY)),
        ];
        for (password, recovery, keeper, hsm) in single_cases {
            let err = recover_vault(
                &escrow,
                hsm,
                &RecoveryInputs {
                    password,
                    recovery_code: recovery,
                    keeper_code: keeper,
                },
            )
            .unwrap_err();
            assert_eq!(err.code(), Some("escrow.shares"));
        }
    }

    #[test]
    fn tampered_share_fails_unseal() {
        let created = create_vault("pw-tamper", fast(), Some(&HSM_KEY)).unwrap();
        let mut escrow = created.escrow.clone();
        let share = escrow
            .sealed_shares
            .iter_mut()
            .find(|s| s.share_id.ends_with(FACTOR_RECOVERY))
            .unwrap();
        let mut bytes = hex::decode(&share.sealed.ciphertext).unwrap();
        bytes[0] ^= 0xff;
        share.sealed.ciphertext = hex::encode(bytes);
        let err = recover_vault(
            &escrow,
            None,
            &RecoveryInputs {
                password: Some("pw-tamper"),
                recovery_code: Some(&created.recovery_code),
                keeper_code: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), Some("escrow.unseal"));
    }

    #[test]
    fn legacy_n3_escrow_and_skip_keeper_path() {
        let created = create_vault("pw-skip", fast(), Some(&HSM_KEY)).unwrap();
        assert_eq!(created.escrow.policy.shares.len(), 3);
        assert_eq!(created.escrow.policy.threshold, 2);
        // 老包 n=3 口径：口令 + 恢复码仍可重建。
        let ok = recover_vault(
            &created.escrow,
            None,
            &RecoveryInputs {
                password: Some("pw-skip"),
                recovery_code: Some(&created.recovery_code),
                keeper_code: None,
            },
        )
        .unwrap();
        assert!(ok.via.contains(&FACTOR_PASSWORD.to_string()));
        assert!(ok.via.contains(&FACTOR_RECOVERY.to_string()));
        // 不设保管人 + 全忘：只剩平台份额 1 份 < 阈值。
        let err =
            recover_vault(&created.escrow, Some(&HSM_KEY), &RecoveryInputs::default()).unwrap_err();
        assert_eq!(err.code(), Some("escrow.shares"));
    }

    #[test]
    fn unsupported_schema_and_policy_errors_are_coded() {
        let created = create_vault("pw-shape", fast(), None).unwrap();
        let mut future = created.escrow.clone();
        future.schema_version = 2;
        let err = recover_vault(&future, None, &RecoveryInputs::default()).unwrap_err();
        assert_eq!(err.code(), Some("escrow.version"));

        let mut bad_policy = created.escrow.clone();
        bad_policy.policy.threshold = 3;
        let err = recover_vault(&bad_policy, None, &RecoveryInputs::default()).unwrap_err();
        assert_eq!(err.code(), Some("escrow.policy"));
    }

    #[test]
    fn recovery_health_warns_missing_keeper_and_stale_confirmation() {
        let created = create_vault("pw-health", fast(), Some(&HSM_KEY)).unwrap();
        let now = 1_800_000_000_000u64;
        let health =
            compute_recovery_health(Some(&created.vault), Some(&created.escrow), true, now);
        assert!(health.initialized);
        assert!(!health.keeper_set);
        assert!(!health.full_forget_recoverable);
        assert!(health.warnings.contains(&"keeper-missing".to_string()));
        assert!(!health
            .warnings
            .contains(&"cloud-recovery-unavailable".to_string()));

        let setup = add_keeper(&created.vault, &created.escrow, "pw-health").unwrap();
        let mut vault = created.vault.clone();
        vault.keeper = Some(KeeperMeta {
            name: "保管人甲".into(),
            set_at_ms: now,
            confirmed_at_ms: None,
            confirmations: 0,
        });
        let health = compute_recovery_health(Some(&vault), Some(&setup.escrow), true, now);
        assert!(health.keeper_set);
        assert!(health.full_forget_recoverable);
        assert!(health.warnings.is_empty());

        let later = now + (KEEPER_STALE_MONTHS + 1) * MONTH_MS;
        let stale = compute_recovery_health(Some(&vault), Some(&setup.escrow), true, later);
        assert!(stale.keeper_stale);
        assert!(stale.warnings.contains(&"keeper-stale".to_string()));
    }

    #[test]
    fn add_keeper_rejects_wrong_password() {
        let created = create_vault("pw-wrong", fast(), None).unwrap();
        let err = add_keeper(&created.vault, &created.escrow, "nope").unwrap_err();
        assert_eq!(err.code(), Some("escrow.unseal"));
    }
}
