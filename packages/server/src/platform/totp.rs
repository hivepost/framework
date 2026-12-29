//! TOTP（RFC 6238）与恢复码辅助（ADR 0110 §5.5 / D8）。
//!
//! - RFC 6238 SHA-1 / 6 位 / 30 秒步长 / 允许 ±1 步；
//! - 密钥经平台 HSM 密钥 `HKDF-SHA256(salt="hivepost-totp-seal/v1", info="totp-secret")`
//!   派生 32B AEAD 密钥，AES-256-GCM 密封（AAD 绑定 accountId 与 version）；
//! - 10 个一次性恢复码仅存 HMAC-SHA256 哈希（域 `hivepost/totp-recovery-code/v1`）；
//! - 不打印/不记录密钥、恢复码或验证码。

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;

pub const TOTP_PERIOD_SECS: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;
pub const TOTP_ALLOWED_STEP_DRIFT: i64 = 1;
pub const TOTP_SECRET_BYTES: usize = 20;
pub const TOTP_RECOVERY_CODE_COUNT: usize = 10;
pub const TOTP_ISSUER: &str = "HivePost";

const SEAL_SALT: &[u8] = b"hivepost-totp-seal/v1";
const SEAL_INFO: &[u8] = b"totp-secret";
const SEAL_AAD_PREFIX: &[u8] = b"hivepost/totp-seal/v1\0";
const RECOVERY_DOMAIN: &[u8] = b"hivepost/totp-recovery-code/v1\0";
const RECOVERY_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

type HmacSha256 = Hmac<Sha256>;

/// 最小 SHA-1 实现（仅用于 RFC 6238 TOTP 的 HMAC-SHA1；不新增外部依赖）。
#[derive(Clone)]
pub struct Sha1Digest {
    state: [u32; 5],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha1Digest {
    pub fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 5], block: &[u8]) {
        let mut w = [0u32; 80];
        for (i, chunk) in block.chunks_exact(4).take(16).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                Self::compress(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            Self::compress(&mut self.state, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut pad = Vec::with_capacity(72);
        pad.push(0x80u8);
        while (self.total_len + pad.len() as u64) % 64 != 56 {
            pad.push(0);
        }
        pad.extend_from_slice(&bit_len.to_be_bytes());
        self.update(&pad);
        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Default for Sha1Digest {
    fn default() -> Self {
        Self::new()
    }
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1Digest::new();
    hasher.update(data);
    hasher.finalize()
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut normalized = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1(key);
        normalized[..20].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= normalized[i];
        opad[i] ^= normalized[i];
    }
    let mut inner = Sha1Digest::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha1Digest::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// 生成 20 字节随机 TOTP 密钥。
pub fn generate_totp_secret() -> [u8; TOTP_SECRET_BYTES] {
    let mut bytes = [0u8; TOTP_SECRET_BYTES];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// 计算给定时间步的 6 位 TOTP 验证码（RFC 6238 / RFC 4226 动态截断）。
pub fn totp_code_at_step(secret: &[u8], step: u64) -> String {
    let digest = hmac_sha1(secret, &step.to_be_bytes());
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    format!("{:06}", binary % 1_000_000)
}

fn step_at(now_ms: u64) -> i64 {
    (now_ms / 1000) as i64 / TOTP_PERIOD_SECS as i64
}

/// 校验验证码（允许 ±1 步）；成功返回命中的时间步（用于单调防重放）。
pub fn verify_totp_code(secret: &[u8], code: &str, now_ms: u64) -> Option<u64> {
    let trimmed = code.trim();
    if trimmed.len() != TOTP_DIGITS as usize || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = step_at(now_ms);
    for drift in -TOTP_ALLOWED_STEP_DRIFT..=TOTP_ALLOWED_STEP_DRIFT {
        let step = current + drift;
        if step < 0 {
            continue;
        }
        let candidate = totp_code_at_step(secret, step as u64);
        if constant_time_eq_bytes(candidate.as_bytes(), trimmed.as_bytes()) {
            return Some(step as u64);
        }
    }
    None
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in data {
        buffer = (buffer << 8) | *byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// 标准 base32 解码（RFC 4648，无填充；供测试/运维由 `otpauth` 密钥计算验证码）。
pub fn base32_decode(raw: &str) -> Option<Vec<u8>> {
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for ch in raw.chars().filter(|c| *c != '=' && !c.is_whitespace()) {
        let value = match ch.to_ascii_uppercase() {
            'A'..='Z' => ch.to_ascii_uppercase() as u8 - b'A',
            '2'..='7' => ch.to_ascii_uppercase() as u8 - b'2' + 26,
            _ => return None,
        } as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// 生成 `otpauth://` URI（默认 issuer `HivePost`、SHA1/6 位/30 秒）。
pub fn otpauth_uri(username: &str, secret: &[u8]) -> String {
    otpauth_uri_with_issuer(TOTP_ISSUER, username, secret)
}

/// 生成带自定义 issuer 的 `otpauth://` URI（站点模式传入站点名，认证器条目显示站点身份）。
/// issuer 为空时回退默认 `TOTP_ISSUER`；标签与查询串按 RFC 3986 百分号编码。
pub fn otpauth_uri_with_issuer(issuer: &str, username: &str, secret: &[u8]) -> String {
    let issuer = issuer.trim();
    let issuer = if issuer.is_empty() {
        TOTP_ISSUER
    } else {
        issuer
    };
    let encoded_issuer = percent_encode_component(issuer);
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={digits}&period={period}",
        issuer = encoded_issuer,
        account = percent_encode_component(username),
        secret = base32_encode(secret),
        digits = TOTP_DIGITS,
        period = TOTP_PERIOD_SECS,
    )
}

/// 把 `otpauth://` URI 渲染为 SVG 二维码（本地生成、不联网，仅输出图形，不含明文 URI）。
/// URI 非法或超出 QR 容量时返回 `None`。
pub fn otpauth_qr_svg(uri: &str) -> Option<String> {
    let code = qrcode::QrCode::new(uri.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(200, 200)
            .dark_color(qrcode::render::svg::Color("#111827"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .quiet_zone(true)
            .build(),
    )
}

/// 由平台 HSM 密钥派生 TOTP 密封/恢复码 HMAC 密钥（32B）。
pub fn derive_totp_key(platform_hsm_key: &[u8; 32]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(SEAL_SALT), platform_hsm_key);
    let mut out = [0u8; 32];
    let _ = hkdf.expand(SEAL_INFO, &mut out);
    out
}

fn seal_aad(account_id: &str) -> Vec<u8> {
    let account_json = serde_json::to_string(account_id).unwrap_or_else(|_| "\"\"".to_string());
    let canonical = format!("{{\"accountId\":{account_json},\"version\":1}}");
    let mut out = Vec::with_capacity(SEAL_AAD_PREFIX.len() + canonical.len());
    out.extend_from_slice(SEAL_AAD_PREFIX);
    out.extend_from_slice(canonical.as_bytes());
    out
}

/// 密封 TOTP 密钥（AES-256-GCM，AAD 绑定 accountId）；返回 (ciphertextHex, nonceHex)。
pub fn seal_totp_secret(
    key: &[u8; 32],
    account_id: &str,
    secret: &[u8; TOTP_SECRET_BYTES],
) -> Result<(String, String), String> {
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "TOTP 加密初始化失败".to_string())?;
    let aad = seal_aad(account_id);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: secret.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "TOTP 密钥密封失败".to_string())?;
    Ok((hex::encode(ciphertext), hex::encode(nonce_bytes)))
}

/// 解封 TOTP 密钥。
pub fn open_totp_secret(
    key: &[u8; 32],
    account_id: &str,
    ciphertext_hex: &str,
    nonce_hex: &str,
) -> Result<[u8; TOTP_SECRET_BYTES], String> {
    let nonce = hex::decode(nonce_hex).map_err(|_| "TOTP nonce 非法".to_string())?;
    if nonce.len() != 12 {
        return Err("TOTP nonce 非法".to_string());
    }
    let ciphertext = hex::decode(ciphertext_hex).map_err(|_| "TOTP 密文非法".to_string())?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "TOTP 解密初始化失败".to_string())?;
    let aad = seal_aad(account_id);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "TOTP 密钥解封失败".to_string())?;
    if plaintext.len() != TOTP_SECRET_BYTES {
        return Err("TOTP 密钥长度非法".to_string());
    }
    let mut out = [0u8; TOTP_SECRET_BYTES];
    out.copy_from_slice(&plaintext);
    Ok(out)
}

/// 规范化恢复码（大写，去除非字母数字字符）。
pub fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_uppercase())
        .collect()
}

/// 生成 10 个一次性恢复码（`XXXXX-XXXXX`，Crockford 风格字母表）。
pub fn generate_recovery_codes() -> Vec<String> {
    let mut codes = Vec::with_capacity(TOTP_RECOVERY_CODE_COUNT);
    for _ in 0..TOTP_RECOVERY_CODE_COUNT {
        let mut bytes = [0u8; 10];
        OsRng.fill_bytes(&mut bytes);
        let chars: String = bytes
            .iter()
            .map(|byte| RECOVERY_ALPHABET[(*byte as usize) & 0x1f] as char)
            .collect();
        codes.push(format!("{}-{}", &chars[..5], &chars[5..]));
    }
    codes
}

/// 恢复码 HMAC-SHA256 哈希（域 `hivepost/totp-recovery-code/v1`）。
pub fn recovery_code_hash(key: &[u8; 32], code: &str) -> String {
    let normalized = normalize_recovery_code(code);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(RECOVERY_DOMAIN);
    mac.update(normalized.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn hash_recovery_codes(key: &[u8; 32], codes: &[String]) -> Vec<String> {
    codes
        .iter()
        .map(|code| recovery_code_hash(key, code))
        .collect()
}

/// 在哈希数组中匹配恢复码并返回索引（常量时间逐项比较）。
pub fn match_recovery_code(key: &[u8; 32], hashes: &[String], code: &str) -> Option<usize> {
    let normalized = normalize_recovery_code(code);
    if normalized.is_empty() {
        return None;
    }
    let candidate = recovery_code_hash(key, &normalized);
    let mut found: Option<usize> = None;
    for (index, stored) in hashes.iter().enumerate() {
        if constant_time_eq_bytes(candidate.as_bytes(), stored.as_bytes()) && found.is_none() {
            found = Some(index);
        }
    }
    found
}

/// 校验 TOTP 码或恢复码的通用结果（登录/停用/重绑）。
pub enum TotpVerification {
    Totp { step: u64 },
    Recovery { index: usize },
}

/// 校验验证码：先尝试 6 位 TOTP（要求 step 单调大于 last_used_step），否则按恢复码匹配。
pub fn verify_totp_or_recovery(
    secret: &[u8],
    last_used_step: Option<u64>,
    recovery_hashes: &[String],
    key: &[u8; 32],
    code: &str,
    now_ms: u64,
) -> Option<TotpVerification> {
    if let Some(step) = verify_totp_code(secret, code, now_ms) {
        if last_used_step.is_none_or(|last| step > last) {
            return Some(TotpVerification::Totp { step });
        }
        // 同一时间步已使用：拒绝重放，继续尝试恢复码（恢复码不含 6 位纯数字）。
        return match_recovery_code(key, recovery_hashes, code)
            .map(|index| TotpVerification::Recovery { index });
    }
    match_recovery_code(key, recovery_hashes, code)
        .map(|index| TotpVerification::Recovery { index })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_hmac_match_known_vectors() {
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(hmac_sha1(
                b"key",
                b"The quick brown fox jumps over the lazy dog"
            )),
            "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"
        );
    }

    #[test]
    fn totp_matches_rfc6238_vector_and_allows_one_step_drift() {
        // RFC 6238 测试密钥 "12345678901234567890"（ASCII），T=59s → 287082。
        let secret = b"12345678901234567890";
        assert_eq!(totp_code_at_step(secret, 1), "287082");
        assert_eq!(totp_code_at_step(secret, 0), "755224");
        assert_eq!(verify_totp_code(secret, "287082", 59_000), Some(1));
        assert_eq!(verify_totp_code(secret, "287082", 89_000), Some(1));
        assert_eq!(verify_totp_code(secret, "287082", 90_000), None);
        assert_eq!(verify_totp_code(secret, "000000", 59_000), None);
        assert_eq!(verify_totp_code(secret, "28708", 59_000), None);
        let uri = otpauth_uri("alice", secret);
        assert!(uri.starts_with(
            "otpauth://totp/HivePost:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=HivePost"
        ));
        assert!(uri.contains("algorithm=SHA1&digits=6&period=30"));
        let custom = otpauth_uri_with_issuer("我的站点 A", "alice", secret);
        assert!(
            custom.starts_with(
                "otpauth://totp/%E6%88%91%E7%9A%84%E7%AB%99%E7%82%B9%20A:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=%E6%88%91%E7%9A%84%E7%AB%99%E7%82%B9%20A"
            ),
            "{custom}"
        );
        assert_eq!(otpauth_uri_with_issuer("  ", "alice", secret), uri);
    }

    #[test]
    fn otpauth_qr_svg_is_local_svg_without_uri_text_or_scripts() {
        let uri = otpauth_uri_with_issuer("我的站点", "owner", &[7u8; TOTP_SECRET_BYTES]);
        let svg = otpauth_qr_svg(&uri).expect("应生成 SVG 二维码");
        assert!(svg.contains("<svg"), "{:.200}", svg);
        assert!(svg.contains("viewBox"), "{:.200}", svg);
        assert!(svg.contains("width=\""), "{:.200}", svg);
        assert!(
            svg.trim_end().ends_with("</svg>"),
            "{}",
            &svg[svg.len().saturating_sub(80)..]
        );
        assert!(!svg.contains("<script"));
        assert!(!svg.contains("<image"));
        assert!(!svg.contains("otpauth"));
        assert!(!svg.contains("owner"));
        assert!(!svg.contains("secret="));
        // 超出 QR 容量的输入不 panic，返回 None。
        assert!(otpauth_qr_svg(&"x".repeat(5000)).is_none());
    }

    #[test]
    fn seal_is_bound_to_account_and_recovery_codes_are_one_time() {
        let hsm = [7u8; 32];
        let key = derive_totp_key(&hsm);
        let secret = generate_totp_secret();
        let (ct, nonce) = seal_totp_secret(&key, "acc_abc", &secret).unwrap();
        assert_eq!(
            open_totp_secret(&key, "acc_abc", &ct, &nonce).unwrap(),
            secret
        );
        assert!(open_totp_secret(&key, "acc_other", &ct, &nonce).is_err());
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), 10);
        let hashes = hash_recovery_codes(&key, &codes);
        assert_eq!(match_recovery_code(&key, &hashes, &codes[3]), Some(3));
        assert_eq!(
            match_recovery_code(&key, &hashes, &codes[3].to_lowercase()),
            Some(3)
        );
        assert_eq!(match_recovery_code(&key, &hashes, "AAAAA-AAAAA"), None);
        // 单调防重放：同一时间步第二次拒绝。
        let step = step_at(1_700_000_000_000) as u64;
        let code = totp_code_at_step(&secret, step);
        assert!(matches!(
            verify_totp_or_recovery(&secret, None, &hashes, &key, &code, 1_700_000_000_000),
            Some(TotpVerification::Totp { step: matched }) if matched == step
        ));
        assert!(verify_totp_or_recovery(
            &secret,
            Some(step),
            &hashes,
            &key,
            &code,
            1_700_000_000_000
        )
        .is_none());
        assert!(matches!(
            verify_totp_or_recovery(
                &secret,
                Some(step),
                &hashes,
                &key,
                &codes[0],
                1_700_000_000_000
            ),
            Some(TotpVerification::Recovery { index: 0 })
        ));
    }
}
