//! 与内核 `vault.rs` 一致的 Argon2id 默认参数与口令规范化（仅纯函数，无宿主依赖）。

use unicode_normalization::UnicodeNormalization;

pub const DEFAULT_ARGON2_M: u32 = 65536;
pub const DEFAULT_ARGON2_T: u32 = 3;
pub const DEFAULT_ARGON2_P: u32 = 1;

pub fn normalize_password(password: &str) -> String {
    password.nfkc().collect()
}
