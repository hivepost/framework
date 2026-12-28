use crate::error::KernelError;
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use unicode_normalization::UnicodeNormalization;

pub const SESSION_COOKIE: &str = "hivepost_session";
pub const SESSION_TTL_SECS: u64 = 12 * 60 * 60;
pub const SESSION_TTL_MS: u64 = SESSION_TTL_SECS * 1000;

/// 登录失败限速（ADR 0079）：按「用户名 + 来源」连续失败达到阈值后短时锁定，
/// 后续每轮锁定指数退避，最多 15 分钟；检查发生在任何口令派生（Argon2）之前。
pub const LOGIN_MAX_FAILURES: u32 = 5;
pub const LOGIN_LOCK_BASE_MS: u64 = 30 * 1000;
pub const LOGIN_LOCK_MAX_MS: u64 = 15 * 60 * 1000;

pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_OPERATOR: &str = "operator";
pub const ROLE_VIEWER: &str = "viewer";

/// 能力词表：读/写分档。`view_*` 只读查看，`manage_*` 才允许修改；
/// `run_plugins` 运行引擎/应用/打开普通插件面板；控制台槽位面板打开只需 `view_console`。
pub const ALL_CAPABILITIES: &[&str] = &[
    "view_console",
    "view_plugins",
    "view_profiles",
    "view_vault",
    "view_facts",
    "view_users",
    "run_plugins",
    "manage_plugins",
    "manage_profiles",
    "manage_vault",
    "manage_users",
];
const VIEW_CAPABILITIES: &[&str] = &[
    "view_console",
    "view_plugins",
    "view_profiles",
    "view_vault",
    "view_facts",
    "view_users",
];
const OPERATOR_CAPABILITIES: &[&str] = &[
    "view_console",
    "view_plugins",
    "view_profiles",
    "view_vault",
    "view_facts",
    "view_users",
    "run_plugins",
    "manage_plugins",
    "manage_profiles",
];
const VIEWER_CAPABILITIES: &[&str] = VIEW_CAPABILITIES;

pub fn role_label(role: &str) -> &'static str {
    match role {
        ROLE_ADMIN => "管理员",
        ROLE_OPERATOR => "运维操作员",
        ROLE_VIEWER => "只读访客",
        _ => "未知角色",
    }
}

pub fn valid_role(role: &str) -> bool {
    matches!(role, ROLE_ADMIN | ROLE_OPERATOR | ROLE_VIEWER)
}

/// 调试构建专用的登录页开发账号提示（发布构建永远返回 None，不暴露默认账号）。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DevAccountView {
    pub username: String,
    pub password: String,
}

/// 仅调试构建（`debug_assertions`）提供开发账号：
/// 默认 `admin` / `admin12345`，可用 `HIVEPOST_DEV_USERNAME` / `HIVEPOST_DEV_PASSWORD` 覆盖。
pub fn dev_account_view() -> Option<DevAccountView> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let username = std::env::var("HIVEPOST_DEV_USERNAME")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "admin".to_string());
    let password = std::env::var("HIVEPOST_DEV_PASSWORD")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "admin12345".to_string());
    Some(DevAccountView { username, password })
}

pub fn role_capabilities(role: &str) -> BTreeSet<String> {
    let list: &[&str] = match role {
        ROLE_ADMIN => ALL_CAPABILITIES,
        ROLE_OPERATOR => OPERATOR_CAPABILITIES,
        ROLE_VIEWER => VIEWER_CAPABILITIES,
        _ => &[],
    };
    list.iter().map(|c| c.to_string()).collect()
}

pub fn valid_username(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 3 || bytes.len() > 32 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    first_ok
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

pub fn validate_password(password: &str) -> Result<(), String> {
    let count = password.chars().count();
    if !(8..=128).contains(&count) {
        return Err("口令长度需在 8–128 个字符".into());
    }
    if password.trim().is_empty() {
        return Err("口令不能为空".into());
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordRecord {
    m: u32,
    t: u32,
    p: u32,
    salt: String,
    hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserRecord {
    pub username: String,
    pub role: String,
    #[serde(default)]
    pub disabled: bool,
    pub created_at_ms: u64,
    password: PasswordRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsersFile {
    schema: u32,
    users: Vec<UserRecord>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserView {
    pub username: String,
    pub role: String,
    pub role_label: String,
    pub disabled: bool,
    pub capabilities: Vec<String>,
    pub created_at_ms: u64,
}

impl UserRecord {
    pub fn view(&self) -> UserView {
        UserView {
            username: self.username.clone(),
            role: self.role.clone(),
            role_label: role_label(&self.role).to_string(),
            disabled: self.disabled,
            capabilities: role_capabilities(&self.role).into_iter().collect(),
            created_at_ms: self.created_at_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleView {
    pub id: String,
    pub label: String,
    pub capabilities: Vec<String>,
}

pub fn roles_view() -> Vec<RoleView> {
    [ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER]
        .into_iter()
        .map(|role| RoleView {
            id: role.to_string(),
            label: role_label(role).to_string(),
            capabilities: role_capabilities(role).into_iter().collect(),
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub username: String,
    pub role: String,
    pub capabilities: BTreeSet<String>,
    pub csrf_token: String,
}

impl AuthContext {
    pub fn has_cap(&self, capability: &str) -> bool {
        self.capabilities.contains(capability)
    }

    pub fn session_view(&self) -> AuthSessionView {
        AuthSessionView {
            user: UserView {
                username: self.username.clone(),
                role: self.role.clone(),
                role_label: role_label(&self.role).to_string(),
                disabled: false,
                capabilities: self.capabilities.iter().cloned().collect(),
                created_at_ms: 0,
            },
            csrf_token: self.csrf_token.clone(),
            expires_at_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthSessionView {
    pub user: UserView,
    pub csrf_token: String,
    pub expires_at_ms: u64,
}

struct SessionRecord {
    username: String,
    csrf_token: String,
    expires_at_ms: u64,
}

impl Clone for SessionRecord {
    fn clone(&self) -> Self {
        Self {
            username: self.username.clone(),
            csrf_token: self.csrf_token.clone(),
            expires_at_ms: self.expires_at_ms,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct LoginThrottleEntry {
    failures: u32,
    lock_round: u32,
    locked_until_ms: u64,
    last_failure_ms: u64,
}

struct AuthState {
    users: Vec<UserRecord>,
    sessions: std::collections::HashMap<String, SessionRecord>,
    throttle: std::collections::HashMap<String, LoginThrottleEntry>,
}

pub struct ServerAuth {
    users_path: PathBuf,
    state: Mutex<AuthState>,
}

fn derive_password(
    password: &str,
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<[u8; 32], KernelError> {
    let normalized: String = password.nfc().collect();
    let params = Params::new(m, t, p, Some(32))
        .map_err(|_| KernelError::Validation("Argon2id 参数非法".into()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(normalized.as_bytes(), salt, &mut out)
        .map_err(|_| KernelError::Validation("Argon2id 口令派生失败".into()))?;
    Ok(out)
}

fn make_password_record(password: &str) -> Result<PasswordRecord, KernelError> {
    let salt = random_hex(16);
    let m = crate::vault::DEFAULT_ARGON2_M;
    let t = crate::vault::DEFAULT_ARGON2_T;
    let p = crate::vault::DEFAULT_ARGON2_P;
    let salt_bytes =
        hex::decode(&salt).map_err(|_| KernelError::Validation("盐值生成失败".into()))?;
    let hash = derive_password(password, &salt_bytes, m, t, p)?;
    Ok(PasswordRecord {
        m,
        t,
        p,
        salt,
        hash: hex::encode(hash),
    })
}

fn verify_password(record: &PasswordRecord, password: &str) -> bool {
    let Ok(salt_bytes) = hex::decode(&record.salt) else {
        return false;
    };
    let Ok(expected) = hex::decode(&record.hash) else {
        return false;
    };
    let Ok(actual) = derive_password(password, &salt_bytes, record.m, record.t, record.p) else {
        return false;
    };
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn write_users_file(path: &Path, users: &[UserRecord]) -> Result<(), KernelError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let payload = UsersFile {
        schema: 1,
        users: users.to_vec(),
    };
    let text = serde_json::to_string_pretty(&payload)? + "\n";
    let tmp = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, text.as_bytes())?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

impl ServerAuth {
    pub fn load(data_dir: &Path) -> Result<Self, KernelError> {
        let users_path = data_dir.join("host").join("users.json");
        let users = if users_path.is_file() {
            let raw = fs::read_to_string(&users_path)?;
            let file: UsersFile = serde_json::from_str(&raw)
                .map_err(|e| KernelError::Validation(format!("users.json 不是合法 JSON：{e}")))?;
            if file.schema != 1 {
                return Err(KernelError::Validation(format!(
                    "users.json 只支持 schema 1，收到 {}",
                    file.schema
                )));
            }
            for user in &file.users {
                if !valid_username(&user.username) || !valid_role(&user.role) {
                    return Err(KernelError::Validation(
                        "users.json 含非法用户或角色".into(),
                    ));
                }
            }
            file.users
        } else {
            Vec::new()
        };
        Ok(Self {
            users_path,
            state: Mutex::new(AuthState {
                users,
                sessions: std::collections::HashMap::new(),
                throttle: std::collections::HashMap::new(),
            }),
        })
    }

    pub fn setup_required(&self) -> bool {
        let state = self.state.lock().expect("auth mutex poisoned");
        state.users.is_empty()
    }

    fn throttle_key(username: &str, source: &str) -> String {
        format!(
            "{}\u{0}{}",
            username.trim().to_ascii_lowercase(),
            source.trim().to_ascii_lowercase()
        )
    }

    fn lock_duration_ms(round: u32) -> u64 {
        let shift = round.saturating_sub(1).min(6);
        LOGIN_LOCK_BASE_MS
            .saturating_mul(1u64 << shift)
            .min(LOGIN_LOCK_MAX_MS)
    }

    fn ensure_not_throttled(state: &AuthState, key: &str, now: u64) -> Result<(), KernelError> {
        if let Some(entry) = state.throttle.get(key) {
            if entry.locked_until_ms > now {
                let retry_secs = (entry.locked_until_ms - now).div_ceil(1000);
                return Err(KernelError::coded(
                    "auth.rate-limited",
                    format!("登录失败次数过多，请约 {retry_secs} 秒后重试"),
                ));
            }
        }
        Ok(())
    }

    fn record_login_failure(
        throttle: &mut std::collections::HashMap<String, LoginThrottleEntry>,
        key: &str,
        now: u64,
    ) {
        if throttle.len() > 512 {
            throttle.retain(|_, entry| {
                entry.locked_until_ms > now
                    || now.saturating_sub(entry.last_failure_ms) < LOGIN_LOCK_MAX_MS
            });
        }
        let entry = throttle.entry(key.to_string()).or_default();
        entry.last_failure_ms = now;
        if entry.locked_until_ms <= now {
            entry.failures = entry.failures.saturating_add(1);
            if entry.failures >= LOGIN_MAX_FAILURES {
                entry.failures = 0;
                entry.lock_round = entry.lock_round.saturating_add(1);
                entry.locked_until_ms =
                    now.saturating_add(Self::lock_duration_ms(entry.lock_round));
            }
        }
    }

    fn create_session_locked(state: &mut AuthState, username: &str) -> (String, String, u64) {
        let token = random_hex(32);
        let csrf = random_hex(16);
        let expires = now_ms() + SESSION_TTL_MS;
        state.sessions.insert(
            token.clone(),
            SessionRecord {
                username: username.to_string(),
                csrf_token: csrf.clone(),
                expires_at_ms: expires,
            },
        );
        (token, csrf, expires)
    }

    pub fn setup(
        &self,
        username: &str,
        password: &str,
    ) -> Result<(String, AuthSessionView), KernelError> {
        if !valid_username(username) {
            return Err(KernelError::Validation(
                "用户名需为 3–32 位小写字母、数字、- 或 _，且以字母或数字开头".into(),
            ));
        }
        validate_password(password).map_err(KernelError::Validation)?;
        let password_record = make_password_record(password)?;
        let mut state = self.state.lock().expect("auth mutex poisoned");
        if !state.users.is_empty() {
            return Err(KernelError::Conflict("服务器已经初始化管理员账号".into()));
        }
        let user = UserRecord {
            username: username.to_string(),
            role: ROLE_ADMIN.to_string(),
            disabled: false,
            created_at_ms: now_ms(),
            password: password_record,
        };
        state.users.push(user.clone());
        write_users_file(&self.users_path, &state.users)?;
        let (token, csrf, expires) = Self::create_session_locked(&mut state, username);
        let view = AuthSessionView {
            user: user.view(),
            csrf_token: csrf,
            expires_at_ms: expires,
        };
        Ok((token, view))
    }

    /// 兼容旧调用方：来源记为 `local`（不区分远端来源的场景）。
    pub fn login(
        &self,
        username: &str,
        password: &str,
    ) -> Result<(String, AuthSessionView), KernelError> {
        self.login_with_source(username, password, "local")
    }

    /// 带来源的登录：按「用户名 + 来源」限速，先检查锁定再执行 Argon2 校验。
    pub fn login_with_source(
        &self,
        username: &str,
        password: &str,
        source: &str,
    ) -> Result<(String, AuthSessionView), KernelError> {
        self.login_at(username, password, source, now_ms())
    }

    fn login_at(
        &self,
        username: &str,
        password: &str,
        source: &str,
        now: u64,
    ) -> Result<(String, AuthSessionView), KernelError> {
        let key = Self::throttle_key(username, source);
        {
            let state = self.state.lock().expect("auth mutex poisoned");
            Self::ensure_not_throttled(&state, &key, now)?;
        }
        let record = {
            let state = self.state.lock().expect("auth mutex poisoned");
            state.users.iter().find(|u| u.username == username).cloned()
        };
        let Some(record) = record else {
            let mut state = self.state.lock().expect("auth mutex poisoned");
            Self::record_login_failure(&mut state.throttle, &key, now);
            return Err(KernelError::Unauthenticated("用户名或口令不正确".into()));
        };
        if !verify_password(&record.password, password) {
            let mut state = self.state.lock().expect("auth mutex poisoned");
            Self::record_login_failure(&mut state.throttle, &key, now);
            return Err(KernelError::Unauthenticated("用户名或口令不正确".into()));
        }
        if record.disabled {
            return Err(KernelError::Unauthenticated(
                "账号已停用，请联系管理员".into(),
            ));
        }
        let mut state = self.state.lock().expect("auth mutex poisoned");
        // 校验口令期间可能被并发失败请求锁定：发会话前再检查一次并保持锁定语义。
        Self::ensure_not_throttled(&state, &key, now)?;
        state.throttle.remove(&key);
        let (token, csrf, expires) = Self::create_session_locked(&mut state, &record.username);
        let view = AuthSessionView {
            user: record.view(),
            csrf_token: csrf,
            expires_at_ms: expires,
        };
        Ok((token, view))
    }

    fn prune_expired(sessions: &mut std::collections::HashMap<String, SessionRecord>) {
        let now = now_ms();
        sessions.retain(|_, s| s.expires_at_ms > now);
    }

    pub fn authenticate(&self, token: &str) -> Option<AuthContext> {
        if token.is_empty() {
            return None;
        }
        let mut state = self.state.lock().expect("auth mutex poisoned");
        Self::prune_expired(&mut state.sessions);
        let session = state.sessions.get(token)?.clone();
        let user = state
            .users
            .iter()
            .find(|u| u.username == session.username)?;
        if user.disabled {
            return None;
        }
        Some(AuthContext {
            username: user.username.clone(),
            role: user.role.clone(),
            capabilities: role_capabilities(&user.role),
            csrf_token: session.csrf_token,
        })
    }

    pub fn token_for_session_view(&self, token: &str) -> Option<AuthSessionView> {
        let state = self.state.lock().expect("auth mutex poisoned");
        let session = state.sessions.get(token)?;
        let user = state
            .users
            .iter()
            .find(|u| u.username == session.username)?;
        if user.disabled {
            return None;
        }
        Some(AuthSessionView {
            user: user.view(),
            csrf_token: session.csrf_token.clone(),
            expires_at_ms: session.expires_at_ms,
        })
    }

    pub fn logout(&self, token: &str) {
        let mut state = self.state.lock().expect("auth mutex poisoned");
        state.sessions.remove(token);
    }

    pub fn list_users(&self) -> Vec<UserView> {
        let state = self.state.lock().expect("auth mutex poisoned");
        state.users.iter().map(|u| u.view()).collect()
    }

    pub fn create_user(
        &self,
        username: &str,
        password: &str,
        role: &str,
    ) -> Result<UserView, KernelError> {
        if !valid_username(username) {
            return Err(KernelError::Validation(
                "用户名需为 3–32 位小写字母、数字、- 或 _，且以字母或数字开头".into(),
            ));
        }
        if !valid_role(role) {
            return Err(KernelError::Validation(format!("未知角色：{role}")));
        }
        validate_password(password).map_err(KernelError::Validation)?;
        let password_record = make_password_record(password)?;
        let mut state = self.state.lock().expect("auth mutex poisoned");
        if state.users.iter().any(|u| u.username == username) {
            return Err(KernelError::Conflict(format!("用户已存在：{username}")));
        }
        let user = UserRecord {
            username: username.to_string(),
            role: role.to_string(),
            disabled: false,
            created_at_ms: now_ms(),
            password: password_record,
        };
        state.users.push(user);
        write_users_file(&self.users_path, &state.users)?;
        Ok(state.users.last().expect("just pushed").view())
    }

    fn enabled_admin_count(users: &[UserRecord]) -> usize {
        users
            .iter()
            .filter(|u| u.role == ROLE_ADMIN && !u.disabled)
            .count()
    }

    pub fn set_user_role(&self, username: &str, role: &str) -> Result<UserView, KernelError> {
        if !valid_role(role) {
            return Err(KernelError::Validation(format!("未知角色：{role}")));
        }
        let mut state = self.state.lock().expect("auth mutex poisoned");
        let admin_count = Self::enabled_admin_count(&state.users);
        let Some(user) = state.users.iter_mut().find(|u| u.username == username) else {
            return Err(KernelError::NotFound(format!("用户不存在：{username}")));
        };
        if !user.disabled && user.role == ROLE_ADMIN && role != ROLE_ADMIN && admin_count <= 1 {
            return Err(KernelError::Validation("至少保留一个管理员账号".into()));
        }
        user.role = role.to_string();
        let view = user.view();
        write_users_file(&self.users_path, &state.users)?;
        Ok(view)
    }

    /// 管理员重置口令：立即失效该账号全部现存会话（包括操作者自己）。
    pub fn set_user_password(
        &self,
        username: &str,
        password: &str,
    ) -> Result<UserView, KernelError> {
        validate_password(password).map_err(KernelError::Validation)?;
        let password_record = make_password_record(password)?;
        let mut state = self.state.lock().expect("auth mutex poisoned");
        let Some(user) = state.users.iter_mut().find(|u| u.username == username) else {
            return Err(KernelError::NotFound(format!("用户不存在：{username}")));
        };
        user.password = password_record;
        let view = user.view();
        write_users_file(&self.users_path, &state.users)?;
        state
            .sessions
            .retain(|_, session| session.username != username);
        Ok(view)
    }

    /// 禁用/启用账号；不能禁用自己，也不能禁用最后一个可用管理员。
    pub fn set_user_disabled(
        &self,
        actor: &str,
        username: &str,
        disabled: bool,
    ) -> Result<UserView, KernelError> {
        let mut state = self.state.lock().expect("auth mutex poisoned");
        if disabled && actor == username {
            return Err(KernelError::Validation("不能禁用当前登录账号".into()));
        }
        let admin_count = Self::enabled_admin_count(&state.users);
        let Some(user) = state.users.iter_mut().find(|u| u.username == username) else {
            return Err(KernelError::NotFound(format!("用户不存在：{username}")));
        };
        if disabled && !user.disabled && user.role == ROLE_ADMIN && admin_count <= 1 {
            return Err(KernelError::Validation("至少保留一个管理员账号".into()));
        }
        user.disabled = disabled;
        let view = user.view();
        write_users_file(&self.users_path, &state.users)?;
        if disabled {
            state
                .sessions
                .retain(|_, session| session.username != username);
        }
        Ok(view)
    }

    /// 删除账号；不能删除自己，也不能删除最后一个可用管理员。
    pub fn delete_user(&self, actor: &str, username: &str) -> Result<UserView, KernelError> {
        let mut state = self.state.lock().expect("auth mutex poisoned");
        if actor == username {
            return Err(KernelError::Validation("不能删除当前登录账号".into()));
        }
        let admin_count = Self::enabled_admin_count(&state.users);
        let Some(index) = state.users.iter().position(|u| u.username == username) else {
            return Err(KernelError::NotFound(format!("用户不存在：{username}")));
        };
        let target = &state.users[index];
        if !target.disabled && target.role == ROLE_ADMIN && admin_count <= 1 {
            return Err(KernelError::Validation("至少保留一个管理员账号".into()));
        }
        let removed = state.users.remove(index);
        write_users_file(&self.users_path, &state.users)?;
        state
            .sessions
            .retain(|_, session| session.username != username);
        Ok(removed.view())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn roles_map_to_capabilities() {
        let admin = role_capabilities(ROLE_ADMIN);
        assert!(admin.contains("manage_users"));
        assert!(admin.contains("manage_vault"));
        assert!(admin.contains("view_facts"));
        let operator = role_capabilities(ROLE_OPERATOR);
        assert!(operator.contains("manage_plugins"));
        assert!(operator.contains("view_plugins"));
        assert!(operator.contains("view_facts"));
        assert!(!operator.contains("manage_vault"));
        assert!(!operator.contains("manage_users"));
        let viewer = role_capabilities(ROLE_VIEWER);
        assert_eq!(viewer.len(), VIEW_CAPABILITIES.len());
        for cap in VIEW_CAPABILITIES {
            assert!(viewer.contains(*cap), "viewer should read {cap}");
        }
        assert!(!viewer.contains("run_plugins"));
        assert!(!viewer.contains("manage_plugins"));
        assert!(!viewer.contains("manage_profiles"));
        assert!(!viewer.contains("manage_vault"));
        assert!(!viewer.contains("manage_users"));
    }

    #[test]
    fn setup_login_sessions_and_user_roles_persist() {
        let tmp = tempdir().unwrap();
        let auth = ServerAuth::load(tmp.path()).unwrap();
        assert!(auth.setup_required());
        let (token, session) = auth.setup("admin", "admin-pass-1234").unwrap();
        assert_eq!(session.user.role, ROLE_ADMIN);
        assert!(!auth.setup_required());
        assert!(auth.setup("other", "other-pass-1234").is_err());

        let ctx = auth.authenticate(&token).unwrap();
        assert!(ctx.has_cap("manage_users"));
        assert!(constant_time_eq(&ctx.csrf_token, &session.csrf_token));

        assert!(matches!(
            auth.login("admin", "wrong-password"),
            Err(KernelError::Unauthenticated(_))
        ));
        let (login_token, login_session) = auth.login("admin", "admin-pass-1234").unwrap();
        assert_ne!(login_token, token);
        assert_eq!(login_session.user.username, "admin");

        auth.logout(&login_token);
        assert!(auth.authenticate(&login_token).is_none());
        assert!(auth.authenticate(&token).is_some());

        let viewer = auth
            .create_user("viewer", "viewer-pass-1234", ROLE_VIEWER)
            .unwrap();
        assert_eq!(viewer.role, ROLE_VIEWER);
        let (viewer_token, _) = auth.login("viewer", "viewer-pass-1234").unwrap();
        let viewer_ctx = auth.authenticate(&viewer_token).unwrap();
        assert!(viewer_ctx.has_cap("view_console"));
        assert!(!viewer_ctx.has_cap("manage_plugins"));

        // 最后一个管理员不能被降级。
        assert!(auth.set_user_role("admin", ROLE_VIEWER).is_err());
        auth.create_user("second-admin", "second-pass-1234", ROLE_ADMIN)
            .unwrap();
        auth.set_user_role("second-admin", ROLE_OPERATOR).unwrap();

        let reloaded = ServerAuth::load(tmp.path()).unwrap();
        let users = reloaded.list_users();
        assert_eq!(users.len(), 3);
        let names: Vec<_> = users.iter().map(|u| u.username.as_str()).collect();
        assert!(names.contains(&"admin"));
        assert!(names.contains(&"viewer"));
        assert!(names.contains(&"second-admin"));
        // 重启后会话不持久化，用户文件仍可登录。
        assert!(reloaded.login("viewer", "viewer-pass-1234").is_ok());
    }

    #[test]
    fn password_reset_disable_delete_and_self_protection() {
        let tmp = tempdir().unwrap();
        let auth = ServerAuth::load(tmp.path()).unwrap();
        auth.setup("admin", "admin-pass-1234").unwrap();
        let (admin_token, _) = auth.login("admin", "admin-pass-1234").unwrap();
        auth.create_user("alice", "alice-pass-1234", ROLE_OPERATOR)
            .unwrap();
        let (alice_token, _) = auth.login("alice", "alice-pass-1234").unwrap();
        assert!(auth.authenticate(&alice_token).is_some());

        // 重置口令：旧会话立即失效、旧口令不能再登录、新口令可登录。
        let updated = auth
            .set_user_password("alice", "alice-new-pass-5678")
            .unwrap();
        assert_eq!(updated.username, "alice");
        assert!(auth.authenticate(&alice_token).is_none());
        assert!(auth.authenticate(&admin_token).is_some());
        assert!(auth.login("alice", "alice-pass-1234").is_err());
        let (alice_token2, _) = auth.login("alice", "alice-new-pass-5678").unwrap();

        // 自己不能禁用/删除自己；管理员不能禁用/删除最后一个管理员。
        assert!(auth.set_user_disabled("admin", "admin", true).is_err());
        assert!(auth.delete_user("admin", "admin").is_err());
        assert!(auth.set_user_disabled("admin", "alice", true).is_ok());
        assert!(auth.authenticate(&alice_token2).is_none());
        assert!(matches!(
            auth.login("alice", "alice-new-pass-5678"),
            Err(KernelError::Unauthenticated(msg)) if msg.contains("停用")
        ));
        let users = auth.list_users();
        let alice = users.iter().find(|u| u.username == "alice").unwrap();
        assert!(alice.disabled);

        // 被禁用账号不能再被当作“可用管理员”兜底：管理员降级与删除仍被拦住。
        auth.set_user_role("alice", ROLE_ADMIN).unwrap();
        assert!(auth.set_user_role("admin", ROLE_VIEWER).is_err());
        assert!(auth.delete_user("other", "admin").is_err());

        // 重新启用后可登录，之后可被管理员删除。
        assert!(
            !auth
                .set_user_disabled("admin", "alice", false)
                .unwrap()
                .disabled
        );
        let (alice_token3, _) = auth.login("alice", "alice-new-pass-5678").unwrap();
        let deleted = auth.delete_user("admin", "alice").unwrap();
        assert_eq!(deleted.username, "alice");
        assert!(auth.authenticate(&alice_token3).is_none());
        assert!(auth.login("alice", "alice-new-pass-5678").is_err());

        // 持久化后不复活。
        let reloaded = ServerAuth::load(tmp.path()).unwrap();
        let names: Vec<_> = reloaded
            .list_users()
            .into_iter()
            .map(|u| u.username)
            .collect();
        assert_eq!(names, vec!["admin"]);
    }
    #[test]
    fn login_throttle_locks_per_username_and_source_with_exponential_backoff() {
        let tmp = tempdir().unwrap();
        let auth = ServerAuth::load(tmp.path()).unwrap();
        auth.setup("admin", "admin-pass-1234").unwrap();
        let base = now_ms();
        // 连续 5 次失败（同一用户名+来源）→ 锁定，先于 Argon2 直接拒绝。
        for i in 0..LOGIN_MAX_FAILURES as u64 {
            let err = auth
                .login_at("admin", "wrong-password", "10.0.0.1", base + i)
                .unwrap_err();
            assert!(matches!(err, KernelError::Unauthenticated(_)), "{err}");
        }
        let err = auth
            .login_at("admin", "admin-pass-1234", "10.0.0.1", base + 10)
            .unwrap_err();
        assert_eq!(err.code(), Some("auth.rate-limited"));
        assert!(err.to_string().contains("秒后重试"));
        // 其他来源不受同一 key 影响；未知用户名同样按来源计数。
        assert!(auth
            .login_at("admin", "admin-pass-1234", "10.0.0.2", base + 10)
            .is_ok());
        for i in 0..LOGIN_MAX_FAILURES as u64 {
            let _ = auth.login_at("nobody", "x", "10.0.0.3", base + i);
        }
        assert_eq!(
            auth.login_at("nobody", "x", "10.0.0.3", base + 20)
                .unwrap_err()
                .code(),
            Some("auth.rate-limited")
        );

        // 第一轮锁定 30 秒过期后可尝试；未成功前再连续失败 5 次 → 第二轮锁定 60 秒（指数退避）。
        let t = base + LOGIN_LOCK_BASE_MS + 100;
        for i in 0..LOGIN_MAX_FAILURES as u64 {
            let err = auth
                .login_at("admin", "wrong-password", "10.0.0.1", t + i)
                .unwrap_err();
            assert!(matches!(err, KernelError::Unauthenticated(_)), "{err}");
        }
        let locked_at = t + 4;
        assert_eq!(ServerAuth::lock_duration_ms(1), LOGIN_LOCK_BASE_MS);
        assert_eq!(ServerAuth::lock_duration_ms(2), LOGIN_LOCK_BASE_MS * 2);
        assert_eq!(
            auth.login_at("admin", "admin-pass-1234", "10.0.0.1", locked_at + 10)
                .unwrap_err()
                .code(),
            Some("auth.rate-limited")
        );
        assert_eq!(
            auth.login_at(
                "admin",
                "admin-pass-1234",
                "10.0.0.1",
                locked_at + LOGIN_LOCK_BASE_MS + 10
            )
            .unwrap_err()
            .code(),
            Some("auth.rate-limited")
        );
        let (token, view) = auth
            .login_at(
                "admin",
                "admin-pass-1234",
                "10.0.0.1",
                locked_at + LOGIN_LOCK_BASE_MS * 2 + 10,
            )
            .unwrap();
        assert_eq!(view.user.username, "admin");
        assert!(auth.authenticate(&token).is_some());
    }
}
