//! 口令策略 v1（ADR 0110 §5.5 / D8）。
//!
//! 校验顺序：长度（实例管理员 12–128 字符、普通账号 8–128 字符）→ 不得包含用户名/
//! 显示名（忽略大小写，主体长度 ≥3 时检查）→ 规范化（trim + 小写）不在静态黑名单 →
//! 拒绝纯重复/连续序列/重复块等弱模式。失败统一 400 `auth.password-policy`，不泄露命中规则；
//! 口令不写日志/审计/响应。Argon2id 参数不变。
//!
//! 黑名单来源与许可证：`PASSWORD_DENYLIST` 为按公开常见弱口令思路（SecLists / OWASP
//! 常见口令研究中最常出现的口令类别，如纯数字序列、键盘序列、`password`/`qwerty`
//! 变体与简单英文词）手工整理的去重词表，词条本身属事实性数据（公共领域 / CC0），
//! 随仓库内嵌，体积有界，不联网查询。

use super::auth::AuthError;
use axum::http::StatusCode;

/// 当前口令策略版本（写入 `accounts.password_policy_version`）。
pub const PASSWORD_POLICY_VERSION: i32 = 1;
pub const ADMIN_MIN_CHARS: usize = 12;
pub const NORMAL_MIN_CHARS: usize = 8;
pub const MAX_CHARS: usize = 128;

/// 内嵌静态常见口令黑名单（小写、已去重、体积有界；来源见模块注释）。
pub const PASSWORD_DENYLIST: &[&str] = &[
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "123456789012",
    "1234567890123",
    "111111",
    "11111111",
    "111111111111",
    "000000",
    "00000000",
    "123123",
    "123123123123",
    "123321",
    "654321",
    "666666",
    "66666666",
    "888888",
    "88888888",
    "abc123",
    "abc123456",
    "abcd1234",
    "abcdef",
    "abcdefg",
    "abcdefgh",
    "abcdefghij",
    "abcdefghijkl",
    "qwerty",
    "qwertyui",
    "qwertyuiop",
    "qwerty123",
    "asdfgh",
    "asdfghjk",
    "asdfghjkl",
    "zxcvbnm",
    "1q2w3e4r",
    "1qaz2wsx",
    "zaq12wsx",
    "password",
    "password1",
    "password12",
    "password123",
    "password1234",
    "password12345",
    "passw0rd",
    "p@ssword",
    "p@ssw0rd",
    "pa55word",
    "passwd",
    "admin",
    "admin123",
    "admin1234",
    "admin123456",
    "administrator",
    "root",
    "root123456",
    "toor",
    "welcome",
    "welcome1",
    "welcome123",
    "letmein",
    "changeme",
    "changeme123",
    "iloveyou",
    "monkey",
    "dragon",
    "sunshine",
    "princess",
    "football",
    "baseball",
    "superman",
    "trustno1",
    "master",
    "shadow",
    "michael",
    "jennifer",
    "jordan",
    "harley",
    "ranger",
    "buster",
    "soccer",
    "hockey",
    "killer",
    "george",
    "robert",
    "thomas",
    "charlie",
    "andrew",
    "daniel",
    "joshua",
    "pepper",
    "magic",
    "secret",
    "freedom",
    "whatever",
    "hello123",
    "hello1234",
    "qazwsx",
    "qazwsxedc",
    "qweasd",
    "qweasdzxc",
    "1q2w3e",
    "1q2w3e4r5t",
    "1qaz2wsx3edc",
    "aa123456",
    "a1234567",
    "a123456789",
    "test1234",
    "test12345",
    "test123456",
    "guest123",
    "user1234",
    "login123",
    "default",
    "default123",
    "system",
    "system123",
    "hivepost",
    "hivepost123",
    "hivepost2024",
    "hivepost2025",
    "hivepost2026",
    "qwerty1234",
    "qwertyuiop123",
    "woaini1314",
    "5201314",
    "1314520",
    "7758521",
    "a1b2c3d4",
    "abc12345",
    "abcd123456",
    "abcd12345",
    "1abcdefg",
    "mima1234",
    "mima123456",
    "password!",
    "password!@#",
    "passw0rd!",
    "p@ssw0rd!",
    "welcome@123",
    "admin@123",
    "admin@1234",
    "root@123456",
    "security123",
    "sec123456",
    "server123",
    "vps123456",
    "cloud123456",
    "ubuntu123456",
    "linux123456",
];

/// 口令主体信息（用于长度分级与“不得包含用户名/显示名”检查）。
#[derive(Clone, Copy, Debug)]
pub struct PasswordSubject<'a> {
    pub username: &'a str,
    pub display_name: &'a str,
    pub is_admin: bool,
}

impl<'a> PasswordSubject<'a> {
    pub fn new(username: &'a str, display_name: &'a str, is_admin: bool) -> Self {
        Self {
            username,
            display_name,
            is_admin,
        }
    }
}

fn policy_error() -> AuthError {
    AuthError::new(
        StatusCode::BAD_REQUEST,
        "auth.password-policy",
        "密码不符合安全策略：请使用更长且不含账号信息、不在常见弱密码中的密码",
    )
}

/// 规范化口令（trim + 小写）用于黑名单/弱模式比较。
pub fn normalize_for_policy(raw: &str) -> String {
    raw.trim().to_lowercase()
}

pub fn is_denylisted(raw: &str) -> bool {
    let normalized = normalize_for_policy(raw);
    PASSWORD_DENYLIST.contains(&normalized.as_str())
}

/// 弱模式：纯单字符重复、连续递增/递减序列（数字或字母）、整串重复块。
pub fn is_weak_pattern(raw: &str) -> bool {
    let normalized = normalize_for_policy(raw);
    let chars: Vec<char> = normalized.chars().collect();
    let len = chars.len();
    if len < 2 {
        return true;
    }
    // 单个字符重复（如 aaaaaaaaaaaa / 111111111111）。
    if chars.iter().all(|ch| *ch == chars[0]) {
        return true;
    }
    // 连续递增/递减序列（数字或 ASCII 字母，如 123456789012 / abcdefghijkl）。
    let all_digits = chars.iter().all(|ch| ch.is_ascii_digit());
    let all_letters = chars.iter().all(|ch| ch.is_ascii_lowercase());
    if all_digits || all_letters {
        let mut ascending = true;
        let mut descending = true;
        for pair in chars.windows(2) {
            let prev = pair[0] as i32;
            let next = pair[1] as i32;
            if next - prev != 1 {
                ascending = false;
            }
            if prev - next != 1 {
                descending = false;
            }
        }
        if ascending || descending {
            return true;
        }
    }
    // 整串由更短块重复构成（如 abcabcabcabc、12 12 12 12）。
    for block in 1..=len / 2 {
        if len.is_multiple_of(block) && chars.chunks(block).all(|chunk| chunk == &chars[..block]) {
            return true;
        }
    }
    false
}

fn contains_subject(password_lower: &str, subject: &str) -> bool {
    let needle = subject.trim().to_lowercase();
    if needle.chars().count() < 3 {
        return false;
    }
    password_lower.contains(&needle)
}

/// 校验口令是否满足策略 v1；失败统一 `auth.password-policy`（不泄露命中规则）。
pub fn validate_password_v1(password: &str, subject: PasswordSubject<'_>) -> Result<(), AuthError> {
    let char_count = password.chars().count();
    let min_chars = if subject.is_admin {
        ADMIN_MIN_CHARS
    } else {
        NORMAL_MIN_CHARS
    };
    if char_count < min_chars || char_count > MAX_CHARS {
        return Err(policy_error());
    }
    let lowered = password.to_lowercase();
    if contains_subject(&lowered, subject.username)
        || contains_subject(&lowered, subject.display_name)
    {
        return Err(policy_error());
    }
    if is_denylisted(password) {
        return Err(policy_error());
    }
    if is_weak_pattern(password) {
        return Err(policy_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normal(username: &str) -> PasswordSubject<'_> {
        PasswordSubject::new(username, username, false)
    }

    fn admin(username: &str) -> PasswordSubject<'_> {
        PasswordSubject::new(username, username, true)
    }

    #[test]
    fn admin_requires_twelve_and_normal_eight() {
        assert!(validate_password_v1("Tq7#vLm9Rt2x", admin("alice")).is_ok());
        assert_eq!(
            validate_password_v1("Tq7#vLm9Rt", admin("alice"))
                .unwrap_err()
                .code,
            "auth.password-policy"
        );
        assert!(validate_password_v1("Tq7#vLm9", normal("alice")).is_ok());
        assert!(validate_password_v1("Tq7#vLm", normal("alice")).is_err());
        let long = format!("Tq7#{}", "x".repeat(125));
        assert!(validate_password_v1(&long, admin("alice")).is_err());
    }

    #[test]
    fn rejects_subject_denylist_and_weak_patterns() {
        assert!(validate_password_v1("alice-Strong-9x", normal("alice")).is_err());
        assert!(validate_password_v1("ALICE-Strong-9x", normal("alice")).is_err());
        // 显示名长度 >=3 时检查。
        assert!(validate_password_v1(
            "my-Showing-Name-9x",
            PasswordSubject::new("bob", "Showing", false)
        )
        .is_err());
        // 主体长度 <3 不检查。
        assert!(validate_password_v1("Tq7#vLm9ab", normal("ab")).is_ok());
        for denied in [
            "password123",
            "PASSWORD123",
            "  Password123  ",
            "123456789012",
            "qwertyuiop",
            "hivepost2026",
        ] {
            assert!(
                validate_password_v1(denied, normal("alice")).is_err(),
                "应拒绝黑名单口令 {denied}"
            );
        }
        for weak in [
            "aaaaaaaaaaaa",
            "111111111111",
            "abcdefghijkl",
            "zyxwvutsrqpo",
            "abababababab",
            "ZxZxZxZxZxZx",
        ] {
            assert!(is_weak_pattern(weak), "应识别弱模式 {weak}");
            assert!(validate_password_v1(weak, normal("alice")).is_err());
        }
        assert!(!is_weak_pattern("Tq7#vLm9Rt2x"));
        assert!(!is_denylisted("Tq7#vLm9Rt2x"));
    }
}
