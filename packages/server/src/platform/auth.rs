use super::db::{begin_scoped_tx, DbScope, PlatformDb};
use super::instance::InstallProfile;
use super::metrics::Metrics;
use super::password_policy::{validate_password_v1, PasswordSubject, PASSWORD_POLICY_VERSION};
use super::totp::{
    generate_recovery_codes, generate_totp_secret, hash_recovery_codes, open_totp_secret,
    otpauth_qr_svg, otpauth_uri_with_issuer, seal_totp_secret, verify_totp_code,
    verify_totp_or_recovery, TotpVerification, TOTP_ISSUER,
};
use super::workspace_e2ee::{
    DEFAULT_QUOTA_MAX_BYTES, DEFAULT_QUOTA_MAX_MEMBERS, DEFAULT_QUOTA_MAX_OBJECTS,
    DEFAULT_QUOTA_MAX_PLUGINS,
};
use super::PlatformError;
use argon2::{Algorithm, Argon2, Params, Version};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_postgres::{Client, GenericClient};
use unicode_normalization::UnicodeNormalization;

/// 会话 Cookie 无效/轮换后的保留时长（秒），与既有服务器登录保持一致。
pub const SESSION_TTL_SECS: u64 = 12 * 60 * 60;
pub const LOGIN_MAX_FAILURES: u32 = 5;
pub const LOGIN_LOCK_BASE_MS: u64 = 30 * 1000;
pub const LOGIN_LOCK_MAX_MS: u64 = 15 * 60 * 1000;
/// MFA 登录挑战 TTL（秒）与最大尝试次数。
pub const TOTP_CHALLENGE_TTL_SECS: u64 = 300;
pub const TOTP_CHALLENGE_MAX_ATTEMPTS: i32 = 5;
/// 未确认 TOTP 绑定超时（毫秒），超时可覆盖重来。
pub const TOTP_PENDING_TTL_MS: i64 = 10 * 60 * 1000;

/// 主机间登录交接一次性 code 的生存期（秒，60–120）。
pub const HANDOFF_CODE_TTL_SECS: u64 = 90;

const SETUP_LOCK_KEY: i64 = 0x544C_5030_0002;
const PASSWORD_SCHEME: &str = "argon2id";
const DUMMY_PASSWORD: &str = "hivepost-dummy-password-for-timing";

#[derive(Debug, Clone)]
pub struct AuthError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl AuthError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "auth.validation", message)
    }

    pub fn invalid_credentials() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "auth.invalid-credentials",
            "用户名或密码不正确",
        )
    }

    pub fn rate_limited(retry_secs: u64) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "auth.rate-limited",
            format!("登录失败次数过多，请约 {retry_secs} 秒后重试"),
        )
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "auth.forbidden", message)
    }

    pub fn service_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "platform.unavailable",
            "平台服务暂不可用",
        )
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.message, "code": self.code });
        if self.status == StatusCode::TOO_MANY_REQUESTS {
            body["retryable"] = json!(true);
        }
        (self.status, Json(body)).into_response()
    }
}

impl From<PlatformError> for AuthError {
    fn from(_: PlatformError) -> Self {
        Self::service_unavailable()
    }
}

#[derive(Clone, Debug)]
pub struct WorkspaceView {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub role: String,
}

#[derive(Clone, Debug)]
pub struct PlatformSession {
    pub session_id: String,
    pub account_id: String,
    pub username: String,
    /// 公开个人空间 handle（缺省回退登录用户名；自定义后与登录用户名分离）。
    pub public_handle: String,
    pub display_name: String,
    pub status: String,
    pub workspace_id: Option<String>,
    pub workspace_role: Option<String>,
    pub workspace_slug: Option<String>,
    pub workspace_name: Option<String>,
    pub instance_admin: bool,
    pub csrf_token: String,
    pub expires_at_ms: u64,
    /// 既有实例管理员（`password_policy_version < 1`）登录后必须按新策略改密。
    pub password_change_required: bool,
    pub totp_enabled: bool,
}

/// 登录结果：已签发会话，或需要完成 TOTP 挑战（不签发会话）。
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum LoginOutcome {
    Session(IssuedSession),
    MfaRequired {
        challenge_id: String,
        expires_in_secs: u64,
    },
}

/// 账号认证所需的最小只读字段（password hash 只用于本轮校验，不记录/不返回）。
struct AccountAuthRow {
    id: String,
    password_hash: Option<String>,
    status: String,
    username: String,
    display_name: String,
    instance_admin: bool,
    totp_confirmed: bool,
}

struct TotpRow {
    secret_ciphertext: String,
    secret_nonce: String,
    confirmed_at_ms: Option<i64>,
    updated_at_ms: i64,
    last_used_step: Option<i64>,
    recovery_code_hashes: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct IssuedSession {
    pub token: String,
    pub csrf_token: String,
    pub expires_at_ms: u64,
    pub session: PlatformSession,
    pub workspaces: Vec<WorkspaceView>,
}

/// 主机间登录交接签发结果（明文 code 只在本次响应回显一次，库中只存 SHA-256 哈希）。
#[derive(Clone, Debug)]
pub struct HandoffTicket {
    pub code: String,
    pub target_host: String,
    pub next_path: Option<String>,
    pub expires_in_secs: u64,
    pub expires_at_ms: u64,
}

#[allow(clippy::large_enum_variant)]
enum HandoffExchangeOutcome {
    Success {
        issued: IssuedSession,
        next_path: Option<String>,
    },
    Invalid {
        reason: &'static str,
        account_id: Option<String>,
    },
    Disabled {
        account_id: String,
    },
}

/// setup 可选安装档位/首次体验参数（ADR 0110 §4.2，D2/D3/D4）。
#[derive(Clone, Debug)]
pub struct SetupOptions {
    pub install_profile: InstallProfile,
    pub agent_workbench: bool,
    pub workspace_name: Option<String>,
    /// 初始管理员电子邮箱（可选；安装向导收集；为空则不登记）。
    pub email: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SetupOutcome {
    pub issued: IssuedSession,
    pub install_profile: InstallProfile,
    pub default_workspace_id: Option<String>,
    pub default_workspace_name: Option<String>,
}

/// 解析并校验 setup 可选字段：缺省档位 personal；Agent 默认勾选（blank 除外）；
/// workspaceName 1–80 字并去除控制字符；blank 忽略 workspaceName。
pub fn resolve_setup_options(
    install_profile: Option<&str>,
    agent_workbench: Option<bool>,
    workspace_name: Option<&str>,
) -> Result<SetupOptions, AuthError> {
    let profile_raw = install_profile.unwrap_or("personal");
    let Some(profile) = InstallProfile::parse(profile_raw) else {
        return Err(AuthError::validation(
            "installProfile 只能是 personal、team 或 blank",
        ));
    };
    let agent_workbench = agent_workbench.unwrap_or(profile != InstallProfile::Blank);
    let workspace_name = if profile == InstallProfile::Blank {
        None
    } else {
        match workspace_name {
            None => None,
            Some(raw) => {
                let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).collect();
                let cleaned = cleaned.trim();
                let count = cleaned.chars().count();
                if !(1..=80).contains(&count) {
                    return Err(AuthError::validation(
                        "workspaceName 需为 1–80 个字符（去除控制字符后）",
                    ));
                }
                Some(cleaned.to_string())
            }
        }
    };
    Ok(SetupOptions {
        install_profile: profile,
        agent_workbench,
        workspace_name,
        email: None,
    })
}

/// 电子邮箱校验（初始管理员邮箱）：去空白、最多 254 字符、单一 `@`、本地部分 ≤64 字符、
/// 域名至少含一个 `.` 且标签不以 `-` 开头结尾；返回去空白后的原样大小写邮箱。
pub fn validate_email(raw: &str) -> Result<String, AuthError> {
    let email = raw.trim();
    if email.is_empty() {
        return Err(AuthError::validation("请填写电子邮箱"));
    }
    if email.chars().count() > 254 || email.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AuthError::validation("电子邮箱格式不正确"));
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(AuthError::validation("电子邮箱格式不正确（缺少 @）"));
    };
    if domain.contains('@') || local.is_empty() || local.chars().count() > 64 || domain.is_empty() {
        return Err(AuthError::validation("电子邮箱格式不正确"));
    }
    let local_ok = local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'));
    let domain_ok = domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && domain
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'));
    if !local_ok
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !domain_ok
    {
        return Err(AuthError::validation("电子邮箱格式不正确"));
    }
    Ok(email.to_string())
}

/// PostgreSQL 平台认证/会话存储（S0-2 / S3-D）：会话与 CSRF 落 PG；
/// 登录锁定持久化到 `login_throttle`（按规范化用户名 + 来源哈希桶，PG 事务时间，
/// 多实例共享/重启保留）；TOTP 密钥使用平台 HSM 密钥派生密钥密封。
pub struct PlatformAuth {
    db: Arc<PlatformDb>,
    hsm_key: [u8; 32],
    metrics: Arc<Metrics>,
}

impl PlatformAuth {
    pub fn new(db: Arc<PlatformDb>, hsm_key: [u8; 32], metrics: Arc<Metrics>) -> Self {
        Self {
            db,
            hsm_key,
            metrics,
        }
    }

    /// 平台 HSM 根密钥（仅进程内派生 Webhook 密封密钥使用，不对外回显）。
    pub fn hsm_key(&self) -> &[u8; 32] {
        &self.hsm_key
    }

    /// 校验 API Token 所属账号仍处于 active 状态（停用账号的令牌即时失效）。
    pub async fn account_active(&self, account_id: &str) -> Result<bool, AuthError> {
        let account_id = account_id.to_string();
        let active = self
            .db
            .run(move |client| {
                let account_id = account_id.clone();
                Box::pin(async move {
                    let row = client
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.accounts WHERE id = $1 AND status = 'active'",
                            &[&account_id],
                        )
                        .await?;
                    Ok(row.is_some())
                })
            })
            .await?;
        Ok(active)
    }

    pub async fn setup_required(&self) -> Result<bool, AuthError> {
        let count: i64 = self
            .db
            .run(|client| {
                Box::pin(async move {
                    let row = client
                        .query_one("SELECT count(*) FROM hivepost_platform.accounts", &[])
                        .await?;
                    Ok(row.get::<_, i64>(0))
                })
            })
            .await?;
        Ok(count == 0)
    }

    pub async fn setup(
        &self,
        username: &str,
        password: &str,
        options: SetupOptions,
        request_id: &str,
    ) -> Result<SetupOutcome, AuthError> {
        let username = username.trim();
        validate_username(username)?;
        validate_password_v1(password, PasswordSubject::new(username, username, true))?;
        let email = match options.email.as_deref() {
            Some(raw) => Some(validate_email(raw)?),
            None => None,
        };
        let password_hash = hash_password_async(password.to_string()).await?;
        let username_owned = username.to_string();
        let email_owned = email;
        let request_id_owned = request_id.to_string();
        let workspace_name = match options.install_profile {
            InstallProfile::Blank => None,
            profile => Some(
                options
                    .workspace_name
                    .clone()
                    .unwrap_or_else(|| profile.default_workspace_name().to_string()),
            ),
        };
        let profile = options.install_profile;
        let agent_workbench = options.agent_workbench;
        let outcome: Result<SetupOutcome, AuthError> = self
            .db
            .run(move |client| {
                Box::pin(setup_transaction(
                    client,
                    username_owned.clone(),
                    password_hash.clone(),
                    email_owned.clone(),
                    profile,
                    agent_workbench,
                    workspace_name.clone(),
                    request_id_owned.clone(),
                ))
            })
            .await?;
        outcome
    }

    pub async fn login(
        &self,
        username: &str,
        password: &str,
        source: &str,
        presented_token: Option<&str>,
        request_id: &str,
    ) -> Result<LoginOutcome, AuthError> {
        let username_trimmed = username.trim();
        let bucket_key = throttle_bucket_key(username_trimmed, source);
        self.check_throttle(&bucket_key).await?;

        let account = self.find_account(username_trimmed).await?;
        let stored_hash = account.as_ref().and_then(|row| row.password_hash.clone());
        let status = account
            .as_ref()
            .map(|row| row.status.clone())
            .unwrap_or_else(|| "missing".to_string());
        let password_ok = verify_password_async(stored_hash, password.to_string()).await?;
        if !password_ok || status != "active" {
            let account_id = account.as_ref().map(|row| row.id.as_str());
            self.record_login_failure(&bucket_key).await?;
            self.metrics.record_login_failure();
            self.audit_best_effort(
                "instance",
                None,
                if account_id.is_some() {
                    "account"
                } else {
                    "system"
                },
                account_id,
                "auth.login.failure",
                "failure",
                Some(request_id),
                Some("account"),
                account_id,
                json!({"reason": "invalid-credentials"}),
            )
            .await;
            return Err(AuthError::invalid_credentials());
        }
        let account = account.expect("account present on success");
        if account.totp_confirmed {
            let challenge_id = random_hex(32);
            let challenge_hash = hash_challenge_id(&challenge_id);
            let account_id = account.id.clone();
            self.db
                .run(move |client| {
                    let challenge_hash = challenge_hash.clone();
                    let account_id = account_id.clone();
                    Box::pin(async move {
                        client
                            .execute(
                                "INSERT INTO hivepost_platform.login_challenges (challenge_hash, account_id, expires_at)
                                 VALUES ($1, $2, now() + make_interval(secs => $3))",
                                &[&challenge_hash, &account_id, &(TOTP_CHALLENGE_TTL_SECS as f64)],
                            )
                            .await?;
                        // 机会式清理过期/已消费挑战（保留 1 天）。
                        let _ = client
                            .execute(
                                "DELETE FROM hivepost_platform.login_challenges
                                 WHERE expires_at < now() - interval '1 day' OR consumed_at < now() - interval '1 day'",
                                &[],
                            )
                            .await?;
                        Ok(())
                    })
                })
                .await?;
            return Ok(LoginOutcome::MfaRequired {
                challenge_id,
                expires_in_secs: TOTP_CHALLENGE_TTL_SECS,
            });
        }
        self.clear_throttle(&bucket_key).await?;
        let presented_hash = presented_token.map(hash_session_token);
        let request_id_owned = request_id.to_string();
        let issued = self
            .db
            .run(move |client| {
                Box::pin(login_transaction(
                    client,
                    account.id.clone(),
                    presented_hash.clone(),
                    request_id_owned.clone(),
                ))
            })
            .await?;
        issued.map(LoginOutcome::Session)
    }

    pub async fn logout(
        &self,
        session: &PlatformSession,
        request_id: &str,
    ) -> Result<(), AuthError> {
        let session_id = session.session_id.clone();
        self.db
            .run(move |client| {
                let session_id = session_id.clone();
                Box::pin(async move {
                    client
                        .execute(
                            "UPDATE hivepost_platform.sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
                            &[&session_id],
                        )
                        .await?;
                    Ok(())
                })
            })
            .await?;
        self.audit_best_effort(
            "instance",
            None,
            "account",
            Some(&session.account_id),
            "auth.logout",
            "success",
            Some(request_id),
            Some("session"),
            Some(&session.session_id),
            json!({}),
        )
        .await;
        Ok(())
    }

    /// 签发主机间登录交接一次性 code（host-only 跨主机登录第一步）：只存 SHA-256 哈希，
    /// 绑定账号、目标主机与可选安全站内 next，短 TTL；目标主机校验由调用方按生效绑定表完成。
    pub async fn issue_handoff(
        &self,
        session: &PlatformSession,
        target_host: &str,
        next_path: Option<&str>,
        request_id: &str,
    ) -> Result<HandoffTicket, AuthError> {
        let _ = request_id;
        let account_id = session.account_id.clone();
        let code = random_hex(32);
        let code_hash = hash_handoff_code(&code);
        let target_host = target_host.to_string();
        let next_path = next_path.map(str::to_string);
        let target_for_db = target_host.clone();
        let next_for_db = next_path.clone();
        let expires_at_ms: Option<i64> = self
            .db
            .run(move |client| {
                let account_id = account_id.clone();
                let code_hash = code_hash.clone();
                let target_host = target_for_db.clone();
                let next_path = next_for_db.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let next_bind: Option<&str> = next_path.as_deref();
                    let row = tx
                        .query_opt(
                            "INSERT INTO hivepost_platform.auth_handoff_codes
                               (code_hash, account_id, target_host, next_path, expires_at)
                             SELECT $1, a.id, $2, $3, now() + make_interval(secs => $4)
                             FROM hivepost_platform.accounts a
                             WHERE a.id = $5 AND a.status = 'active'
                             RETURNING (EXTRACT(EPOCH FROM expires_at) * 1000)::bigint",
                            &[
                                &code_hash,
                                &target_host,
                                &next_bind,
                                &(HANDOFF_CODE_TTL_SECS as f64),
                                &account_id,
                            ],
                        )
                        .await?;
                    // 机会式清理过期/已消费记录（保留 1 天便于审计诊断）。
                    tx.execute(
                        "DELETE FROM hivepost_platform.auth_handoff_codes
                         WHERE expires_at < now() - interval '1 day' OR consumed_at < now() - interval '1 day'",
                        &[],
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(row.map(|row| row.get::<_, i64>(0)))
                })
            })
            .await?;
        let Some(expires_at_ms) = expires_at_ms else {
            return Err(AuthError::forbidden("账号不可用，无法签发登录交接码"));
        };
        Ok(HandoffTicket {
            code,
            target_host,
            next_path,
            expires_in_secs: HANDOFF_CODE_TTL_SECS,
            expires_at_ms: expires_at_ms.max(0) as u64,
        })
    }

    /// 兑换主机间登录交接 code（host-only 跨主机登录第二步）：原子单次消费（过期/已用/主机不符
    /// 统一 `auth.handoff-invalid`），消费与签发目标主机会话在同一事务内完成；
    /// 会话语义与正常登录一致（停用账号拒绝、强制改密/受限状态保持、TOTP 账号必须已在原主机完成 MFA）。
    pub async fn exchange_handoff(
        &self,
        code: &str,
        target_host: &str,
        presented_token: Option<&str>,
        request_id: &str,
    ) -> Result<(IssuedSession, Option<String>), AuthError> {
        let code = code.trim().to_string();
        let target_host = target_host.to_string();
        let request_id = request_id.to_string();
        let outcome = if code.is_empty() {
            HandoffExchangeOutcome::Invalid {
                reason: "empty-code",
                account_id: None,
            }
        } else {
            let code_hash = hash_handoff_code(&code);
            let presented_hash = presented_token.map(hash_session_token);
            let target_for_db = target_host.clone();
            self.db
                .run(move |client| {
                    let code_hash = code_hash.clone();
                    let presented_hash = presented_hash.clone();
                    let target_for_db = target_for_db.clone();
                    Box::pin(async move {
                        exchange_handoff_transaction(
                            client,
                            code_hash,
                            target_for_db,
                            presented_hash,
                        )
                        .await
                    })
                })
                .await?
        };
        match outcome {
            HandoffExchangeOutcome::Success { issued, next_path } => {
                self.audit_best_effort(
                    "instance",
                    None,
                    "account",
                    Some(&issued.session.account_id),
                    "auth.handoff.exchange",
                    "success",
                    Some(&request_id),
                    Some("host"),
                    Some(&target_host),
                    json!({
                        "accountId": &issued.session.account_id,
                        "targetHost": &target_host,
                        "reason": "exchanged",
                        "requestId": &request_id,
                    }),
                )
                .await;
                Ok((issued, next_path))
            }
            HandoffExchangeOutcome::Invalid { reason, account_id } => {
                self.audit_best_effort(
                    "instance",
                    None,
                    if account_id.is_some() {
                        "account"
                    } else {
                        "system"
                    },
                    account_id.as_deref(),
                    "auth.handoff.exchange",
                    "failure",
                    Some(&request_id),
                    Some("host"),
                    Some(&target_host),
                    json!({
                        "accountId": &account_id,
                        "targetHost": &target_host,
                        "reason": reason,
                        "requestId": &request_id,
                    }),
                )
                .await;
                Err(handoff_invalid_error())
            }
            HandoffExchangeOutcome::Disabled { account_id } => {
                self.audit_best_effort(
                    "instance",
                    None,
                    "account",
                    Some(&account_id),
                    "auth.handoff.exchange",
                    "failure",
                    Some(&request_id),
                    Some("host"),
                    Some(&target_host),
                    json!({
                        "accountId": &account_id,
                        "targetHost": &target_host,
                        "reason": "account-disabled",
                        "requestId": &request_id,
                    }),
                )
                .await;
                Err(handoff_invalid_error())
            }
        }
    }

    pub async fn authenticate(&self, token: &str) -> Result<Option<PlatformSession>, AuthError> {
        if token.is_empty() {
            return Ok(None);
        }
        let token_hash = hash_session_token(token);
        // ADR 0105 §4.3：实例级表（sessions/accounts/instance_role_grants）先查，
        // 会话选择的工作区成员/元数据再以 workspace scope 独立查询，避免未设 scope 时被 RLS 隐藏。
        let row = self
            .db
            .run(move |client| {
                let token_hash = token_hash.clone();
                Box::pin(async move {
                    client
                        .query_opt(
                            "SELECT s.id, s.account_id, s.workspace_id, s.csrf_token,
                                    (EXTRACT(EPOCH FROM s.expires_at) * 1000)::bigint,
                                    a.username, a.display_name, a.status,
                                    EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants g
                                           WHERE g.account_id = a.id AND g.role_id = 'instance_admin'),
                                    a.password_policy_version,
                                    EXISTS(SELECT 1 FROM hivepost_platform.account_totp t
                                           WHERE t.account_id = a.id AND t.confirmed_at IS NOT NULL),
                                    COALESCE(a.public_handle, a.username)
                             FROM hivepost_platform.sessions s
                             JOIN hivepost_platform.accounts a ON a.id = s.account_id
                             WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
                             LIMIT 1",
                            &[&token_hash],
                        )
                        .await
                })
            })
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let status: String = row.get(7);
        let csrf_token: Option<String> = row.get(3);
        let (Some(csrf_token), "active") = (csrf_token, status.as_str()) else {
            return Ok(None);
        };
        let session_id: String = row.get(0);
        let account_id: String = row.get(1);
        let workspace_id: Option<String> = row.get(2);
        let username: String = row.get(5);
        let display_name: String = row.get(6);
        let instance_admin: bool = row.get(8);
        let password_policy_version: i32 = row.get(9);
        let totp_enabled: bool = row.get(10);
        let public_handle: String = row.get(11);
        let expires_at_ms = row.get::<_, i64>(4).max(0) as u64;
        let (workspace_role, workspace_slug, workspace_name) = match workspace_id.clone() {
            Some(selected_workspace_id) => {
                let selected_account_id = account_id.clone();
                let workspace_row = self
                    .db
                    .run(move |client| {
                        let selected_workspace_id = selected_workspace_id.clone();
                        let selected_account_id = selected_account_id.clone();
                        Box::pin(async move {
                            let tx = begin_scoped_tx(
                                client,
                                &DbScope::Workspace(selected_workspace_id.clone()),
                            )
                            .await?;
                            let row = tx
                                .query_opt(
                                    "SELECT wm.role_id, w.slug, w.name
                                     FROM hivepost_platform.workspaces w
                                     LEFT JOIN hivepost_platform.workspace_memberships wm
                                       ON wm.workspace_id = w.id AND wm.account_id = $2
                                     WHERE w.id = $1",
                                    &[&selected_workspace_id, &selected_account_id],
                                )
                                .await?;
                            tx.commit().await?;
                            Ok(row)
                        })
                    })
                    .await?;
                match workspace_row {
                    Some(ws_row) => (ws_row.get(0), ws_row.get(1), ws_row.get(2)),
                    None => (None, None, None),
                }
            }
            None => (None, None, None),
        };
        Ok(Some(PlatformSession {
            session_id,
            account_id,
            username,
            public_handle,
            display_name,
            status,
            workspace_id,
            workspace_role,
            workspace_slug,
            workspace_name,
            instance_admin,
            csrf_token,
            expires_at_ms,
            password_change_required: instance_admin
                && password_policy_version < PASSWORD_POLICY_VERSION,
            totp_enabled,
        }))
    }

    pub async fn workspaces_for(&self, account_id: &str) -> Result<Vec<WorkspaceView>, AuthError> {
        let account_id = account_id.to_string();
        let workspaces = self
            .db
            .run(move |client| {
                let account_id = account_id.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Account(account_id.clone())).await?;
                    let rows = tx
                        .query(
                            "SELECT w.id, w.slug, w.name, wm.role_id
                             FROM hivepost_platform.workspace_memberships wm
                             JOIN hivepost_platform.workspaces w ON w.id = wm.workspace_id
                             WHERE wm.account_id = $1 AND w.status = 'active'
                             ORDER BY wm.created_at ASC, w.id ASC",
                            &[&account_id],
                        )
                        .await?;
                    tx.commit().await?;
                    Ok(rows
                        .into_iter()
                        .map(|row| WorkspaceView {
                            id: row.get(0),
                            slug: row.get(1),
                            name: row.get(2),
                            role: row.get(3),
                        })
                        .collect::<Vec<_>>())
                })
            })
            .await?;
        Ok(workspaces)
    }

    // -------------------- 实例管理员账号管理（最小集） --------------------

    pub async fn list_accounts(&self, actor: &PlatformSession) -> Result<Value, AuthError> {
        require_instance_admin(actor)?;
        self.list_accounts_unchecked().await
    }

    /// 内部用：已由调用方完成实例管理员校验后的账号列表查询（供宿主内置工具复用）。
    pub(crate) async fn list_accounts_unchecked(&self) -> Result<Value, AuthError> {
        let accounts = self
            .db
            .run(|client| {
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let accounts = fetch_accounts(&tx).await?;
                    tx.commit().await?;
                    Ok(accounts)
                })
            })
            .await?;
        Ok(json!({ "accounts": accounts }))
    }

    /// 实例级审计日志查看（仅实例管理员）：按动作前缀筛选，按 id 倒序分页。
    pub async fn list_instance_audit(
        &self,
        actor: &PlatformSession,
        action_prefix: Option<&str>,
        limit: u32,
        before_id: Option<i64>,
    ) -> Result<Value, AuthError> {
        require_instance_admin(actor)?;
        self.list_instance_audit_scoped(
            actor.workspace_id.as_deref(),
            action_prefix,
            limit,
            before_id,
        )
        .await
    }

    /// 内部用：实例 + 指定工作区审计查询（调用方已完成实例管理员校验；供宿主内置工具复用）。
    pub(crate) async fn list_instance_audit_scoped(
        &self,
        workspace_id: Option<&str>,
        action_prefix: Option<&str>,
        limit: u32,
        before_id: Option<i64>,
    ) -> Result<Value, AuthError> {
        let prefix = match action_prefix.map(str::trim).filter(|raw| !raw.is_empty()) {
            Some(raw) => {
                if raw.len() > 64
                    || !raw
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                {
                    return Err(AuthError::new(
                        StatusCode::BAD_REQUEST,
                        "audit.filter",
                        "动作筛选需为 1–64 位字母、数字或 . _ -",
                    ));
                }
                Some(raw.to_string())
            }
            None => None,
        };
        if let Some(before) = before_id {
            if before <= 0 {
                return Err(AuthError::new(
                    StatusCode::BAD_REQUEST,
                    "audit.page",
                    "beforeId 需为正整数",
                ));
            }
        }
        let limit = limit.clamp(1, 100) as i64;
        let query_limit = limit + 1;
        let workspace_id = workspace_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        const AUDIT_SELECT: &str = "SELECT e.id, e.scope, e.actor_type,
                    COALESCE(a.username, e.actor_id, ''), e.action, e.outcome,
                    e.target_type, e.target_id, e.detail,
                    (EXTRACT(EPOCH FROM e.created_at) * 1000)::bigint
             FROM hivepost_platform.audit_events e
             LEFT JOIN hivepost_platform.accounts a ON a.id = e.actor_id";
        let prefix_owned = prefix.clone();
        let instance_rows = self
            .db
            .run(move |client| {
                let prefix = prefix_owned.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let sql = format!(
                        "{AUDIT_SELECT}
                         WHERE e.scope = 'instance'
                           AND ($1::text IS NULL OR left(e.action, length($1)) = $1)
                           AND ($2::bigint IS NULL OR e.id < $2)
                         ORDER BY e.id DESC
                         LIMIT $3"
                    );
                    let rows = tx
                        .query(sql.as_str(), &[&prefix, &before_id, &query_limit])
                        .await?;
                    tx.commit().await?;
                    Ok(rows)
                })
            })
            .await?;
        let workspace_rows = match workspace_id {
            Some(workspace_id) => {
                let prefix_owned = prefix.clone();
                self.db
                    .run(move |client| {
                        let prefix = prefix_owned.clone();
                        let workspace_id = workspace_id.clone();
                        Box::pin(async move {
                            let tx =
                                begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone()))
                                    .await?;
                            let sql = format!(
                                "{AUDIT_SELECT}
                                 WHERE e.scope = 'workspace' AND e.workspace_id = $3
                                   AND ($1::text IS NULL OR left(e.action, length($1)) = $1)
                                   AND ($2::bigint IS NULL OR e.id < $2)
                                 ORDER BY e.id DESC
                                 LIMIT $4"
                            );
                            let rows = tx
                                .query(
                                    sql.as_str(),
                                    &[&prefix, &before_id, &workspace_id, &query_limit],
                                )
                                .await?;
                            tx.commit().await?;
                            Ok(rows)
                        })
                    })
                    .await?
            }
            None => Vec::new(),
        };
        let mut combined: Vec<(i64, Value)> = Vec::new();
        for row in instance_rows.iter().chain(workspace_rows.iter()) {
            let id: i64 = row.get(0);
            let scope: String = row.get(1);
            let actor_type: String = row.get(2);
            let actor_name: String = row.get(3);
            let action: String = row.get(4);
            let outcome: String = row.get(5);
            let target_type: Option<String> = row.get(6);
            let target_id: Option<String> = row.get(7);
            let detail: Value = row.get(8);
            let at_ms: i64 = row.get(9);
            combined.push((
                id,
                json!({
                    "id": id,
                    "scope": scope,
                    "atMs": at_ms,
                    "actorType": actor_type,
                    "actor": actor_name,
                    "action": action,
                    "outcome": outcome,
                    "targetType": target_type,
                    "targetId": target_id,
                    "detail": detail,
                }),
            ));
        }
        combined.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        let has_more = combined.len() > limit as usize;
        let events: Vec<Value> = combined
            .into_iter()
            .take(limit as usize)
            .map(|(_, event)| event)
            .collect();
        let next_before_id = if has_more {
            events
                .last()
                .and_then(|event| event.get("id"))
                .and_then(Value::as_i64)
        } else {
            None
        };
        Ok(json!({
            "events": events,
            "hasMore": has_more,
            "nextBeforeId": next_before_id,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_account(
        &self,
        actor: &PlatformSession,
        username: &str,
        password: &str,
        email: Option<&str>,
        instance_admin: bool,
        workspace_role: Option<&str>,
        request_id: &str,
    ) -> Result<Value, AuthError> {
        require_instance_admin(actor)?;
        let username = username.trim();
        validate_username(username)?;
        validate_password_v1(
            password,
            PasswordSubject::new(username, username, instance_admin),
        )?;
        let email = match email.map(str::trim).filter(|value| !value.is_empty()) {
            Some(raw) => Some(validate_email(raw)?),
            None => None,
        };
        let email_owned = email.clone().unwrap_or_default();
        if let Some(role) = workspace_role {
            if !matches!(
                role,
                "workspace_owner" | "workspace_admin" | "workspace_editor" | "workspace_viewer"
            ) {
                return Err(AuthError::validation("未知工作区角色"));
            }
        }
        let password_hash = hash_password_async(password.to_string()).await?;
        let actor_id = actor.account_id.clone();
        let username_owned = username.to_string();
        let workspace_role_owned = workspace_role.map(str::to_string);
        let request_id_owned = request_id.to_string();
        let outcome: Result<Value, AuthError> = self
            .db
            .run(move |client| {
                let actor_id = actor_id.clone();
                let username = username_owned.clone();
                let password_hash = password_hash.clone();
                let email = email_owned.clone();
                let workspace_role = workspace_role_owned.clone();
                let request_id = request_id_owned.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    // 登录用户名与默认公开 handle 共用命名空间（含历史 handle）；先串行化占位检查。
                    let handle_lock = format!("hivepost:handle:{username}");
                    tx.query_one(
                        "SELECT pg_advisory_xact_lock(hashtext($1)::bigint)",
                        &[&handle_lock],
                    )
                    .await?;
                    let taken = tx
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.accounts
                             WHERE lower(COALESCE(public_handle, username)) = lower($1)
                                OR lower($1) = ANY(previous_handles)
                             LIMIT 1",
                            &[&username],
                        )
                        .await?;
                    if taken.is_some() {
                        return Ok(Err(AuthError::conflict(
                            "auth.username-taken",
                            "用户名或默认公开 handle 已存在",
                        )));
                    }
                    let account_id = format!("acc_{}", random_hex(16));
                    let insert = tx
                        .execute(
                            "INSERT INTO hivepost_platform.accounts (id, username, display_name, status, password_hash, password_updated_at, password_policy_version, email, public_handle)
                             VALUES ($1, $2, $2, 'active', $3, now(), $4, $5, $2)",
                            &[
                                &account_id,
                                &username,
                                &password_hash,
                                &PASSWORD_POLICY_VERSION,
                                &email,
                            ],
                        )
                        .await;
                    if let Err(error) = insert {
                        if is_unique_violation(&error) {
                            let constraint = error
                                .as_db_error()
                                .and_then(|db| db.constraint())
                                .unwrap_or("");
                            if constraint == "accounts_email_ci_unique" {
                                return Ok(Err(AuthError::conflict(
                                    "auth.email-taken",
                                    "邮箱已被其他账号使用",
                                )));
                            }
                            if constraint == "accounts_public_handle_ci_unique"
                                || constraint == "accounts_username_ci_unique"
                            {
                                return Ok(Err(AuthError::conflict(
                                    "auth.username-taken",
                                    "用户名或默认公开 handle 已存在",
                                )));
                            }
                            return Ok(Err(AuthError::conflict(
                                "auth.username-taken",
                                "用户名已存在",
                            )));
                        }
                        return Err(error);
                    }
                    if instance_admin {
                        tx.execute(
                            "INSERT INTO hivepost_platform.instance_role_grants (account_id, role_id, granted_by)
                             VALUES ($1, 'instance_admin', $2)",
                            &[&account_id, &actor_id],
                        )
                        .await?;
                    }
                    if let Some(role) = workspace_role.as_deref() {
                        // 新安装不再自动创建 legacy_seed；仅加入既有可用工作区（默认 E2EE 空壳或既有 ws_default）。
                        let Some(row) = tx
                            .query_opt(
                                "SELECT id FROM hivepost_platform.workspaces
                                 WHERE status = 'active'
                                 ORDER BY created_at ASC, id ASC LIMIT 1",
                                &[],
                            )
                            .await?
                        else {
                            return Ok(Err(AuthError::conflict(
                                "workspace.mode",
                                "当前实例尚无可用工作区，无法授予工作区角色",
                            )));
                        };
                        let workspace_id: String = row.get(0);
                        // workspace_quotas 受工作区 RLS 约束：切到目标工作区 scope 读配额/成员数并写入成员。
                        DbScope::Workspace(workspace_id.clone())
                            .apply(&tx)
                            .await?;
                        let max_members: i64 = tx
                            .query_opt(
                                "SELECT max_members::bigint FROM hivepost_platform.workspace_quotas
                                 WHERE workspace_id = $1",
                                &[&workspace_id],
                            )
                            .await?
                            .map(|row| row.get(0))
                            .unwrap_or(DEFAULT_QUOTA_MAX_MEMBERS as i64);
                        let current_members: i64 = tx
                            .query_one(
                                "SELECT count(*)::bigint FROM hivepost_platform.workspace_memberships
                                 WHERE workspace_id = $1",
                                &[&workspace_id],
                            )
                            .await?
                            .get(0);
                        if current_members >= max_members {
                            return Ok(Err(AuthError::conflict(
                                "workspace.quota",
                                "工作区成员数量超过配额上限",
                            )));
                        }
                        tx.execute(
                            "INSERT INTO hivepost_platform.workspace_memberships (workspace_id, account_id, role_id, granted_by)
                             VALUES ($1, $2, $3, $4)",
                            &[&workspace_id, &account_id, &role, &actor_id],
                        )
                        .await?;
                        DbScope::Instance.apply(&tx).await?;
                    }
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&actor_id),
                        "account.created",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&account_id),
                        json!({"instanceAdmin": instance_admin, "workspaceRole": workspace_role}),
                    )
                    .await?;
                    let accounts = fetch_accounts(&tx).await?;
                    tx.commit().await?;
                    Ok(Ok(json!({ "accounts": accounts })))
                })
            })
            .await?;
        outcome
    }

    pub async fn set_account_disabled(
        &self,
        actor: &PlatformSession,
        username: &str,
        disabled: bool,
        request_id: &str,
    ) -> Result<Value, AuthError> {
        require_instance_admin(actor)?;
        if disabled && username.trim() == actor.username {
            return Err(AuthError::new(
                StatusCode::BAD_REQUEST,
                "auth.self-action",
                "不能禁用当前登录账号",
            ));
        }
        let actor_id = actor.account_id.clone();
        let actor_username = actor.username.clone();
        let username_owned = username.trim().to_string();
        let request_id_owned = request_id.to_string();
        let outcome: Result<Value, AuthError> = self
            .db
            .run(move |client| {
                let actor_id = actor_id.clone();
                let actor_username = actor_username.clone();
                let username = username_owned.clone();
                let request_id = request_id_owned.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let Some(target) = find_account_target(&tx, &username).await? else {
                        return Ok(Err(AuthError::new(
                            StatusCode::NOT_FOUND,
                            "auth.account-not-found",
                            "账号不存在",
                        )));
                    };
                    if disabled && actor_username == username {
                        return Ok(Err(AuthError::new(
                            StatusCode::BAD_REQUEST,
                            "auth.self-action",
                            "不能禁用当前登录账号",
                        )));
                    }
                    if disabled && target.active_admin && count_active_admins(&tx).await? <= 1 {
                        return Ok(Err(last_admin_error()));
                    }
                    let new_status = if disabled { "disabled" } else { "active" };
                    tx.execute(
                        "UPDATE hivepost_platform.accounts SET status = $2, updated_at = now() WHERE id = $1",
                        &[&target.id, &new_status],
                    )
                    .await?;
                    if disabled {
                        tx.execute(
                            "UPDATE hivepost_platform.sessions SET revoked_at = now() WHERE account_id = $1 AND revoked_at IS NULL",
                            &[&target.id],
                        )
                        .await?;
                    }
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&actor_id),
                        if disabled {
                            "account.disabled"
                        } else {
                            "account.enabled"
                        },
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&target.id),
                        json!({}),
                    )
                    .await?;
                    let accounts = fetch_accounts(&tx).await?;
                    tx.commit().await?;
                    Ok(Ok(json!({ "accounts": accounts })))
                })
            })
            .await?;
        outcome
    }

    pub async fn set_instance_admin(
        &self,
        actor: &PlatformSession,
        username: &str,
        instance_admin: bool,
        request_id: &str,
    ) -> Result<Value, AuthError> {
        require_instance_admin(actor)?;
        let actor_id = actor.account_id.clone();
        let username_owned = username.trim().to_string();
        let request_id_owned = request_id.to_string();
        let outcome: Result<Value, AuthError> = self
            .db
            .run(move |client| {
                let actor_id = actor_id.clone();
                let username = username_owned.clone();
                let request_id = request_id_owned.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let Some(target) = find_account_target(&tx, &username).await? else {
                        return Ok(Err(AuthError::new(
                            StatusCode::NOT_FOUND,
                            "auth.account-not-found",
                            "账号不存在",
                        )));
                    };
                    if !instance_admin && target.active_admin && count_active_admins(&tx).await? <= 1
                    {
                        return Ok(Err(last_admin_error()));
                    }
                    if instance_admin {
                        tx.execute(
                            "INSERT INTO hivepost_platform.instance_role_grants (account_id, role_id, granted_by)
                             VALUES ($1, 'instance_admin', $2)
                             ON CONFLICT (account_id, role_id) DO NOTHING",
                            &[&target.id, &actor_id],
                        )
                        .await?;
                    } else {
                        tx.execute(
                            "DELETE FROM hivepost_platform.instance_role_grants
                             WHERE account_id = $1 AND role_id = 'instance_admin'",
                            &[&target.id],
                        )
                        .await?;
                    }
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&actor_id),
                        "account.instance-admin.changed",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&target.id),
                        json!({"instanceAdmin": instance_admin}),
                    )
                    .await?;
                    let accounts = fetch_accounts(&tx).await?;
                    tx.commit().await?;
                    Ok(Ok(json!({ "accounts": accounts })))
                })
            })
            .await?;
        outcome
    }

    pub async fn set_account_password(
        &self,
        actor: &PlatformSession,
        username: &str,
        password: &str,
        request_id: &str,
    ) -> Result<Value, AuthError> {
        require_instance_admin(actor)?;
        let probe = self
            .db
            .run({
                let username = username.trim().to_string();
                move |client| {
                    let username = username.clone();
                    Box::pin(async move {
                        let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                        let row = find_account_target(&tx, &username).await?;
                        tx.commit().await?;
                        Ok(row)
                    })
                }
            })
            .await?;
        let Some(probe) = probe else {
            return Err(AuthError::new(
                StatusCode::NOT_FOUND,
                "auth.account-not-found",
                "账号不存在",
            ));
        };
        validate_password_v1(
            password,
            PasswordSubject::new(&probe.username, &probe.display_name, probe.is_admin),
        )?;
        let password_hash = hash_password_async(password.to_string()).await?;
        let actor_id = actor.account_id.clone();
        let username_owned = username.trim().to_string();
        let request_id_owned = request_id.to_string();
        let outcome: Result<Value, AuthError> = self
            .db
            .run(move |client| {
                let actor_id = actor_id.clone();
                let username = username_owned.clone();
                let password_hash = password_hash.clone();
                let request_id = request_id_owned.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let Some(target) = find_account_target(&tx, &username).await? else {
                        return Ok(Err(AuthError::new(
                            StatusCode::NOT_FOUND,
                            "auth.account-not-found",
                            "账号不存在",
                        )));
                    };
                    tx.execute(
                        "UPDATE hivepost_platform.accounts
                         SET password_hash = $2, password_policy_version = $3,
                             password_updated_at = now(), updated_at = now()
                         WHERE id = $1",
                        &[&target.id, &password_hash, &PASSWORD_POLICY_VERSION],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.sessions SET revoked_at = now() WHERE account_id = $1 AND revoked_at IS NULL",
                        &[&target.id],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.auth_handoff_codes SET consumed_at = now()
                         WHERE account_id = $1 AND consumed_at IS NULL",
                        &[&target.id],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&actor_id),
                        "account.password.reset",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&target.id),
                        json!({}),
                    )
                    .await?;
                    let accounts = fetch_accounts(&tx).await?;
                    tx.commit().await?;
                    Ok(Ok(json!({ "accounts": accounts })))
                })
            })
            .await?;
        outcome
    }

    /// 签发账号一次性动作令牌（邀请设置口令 / 忘记口令重置）：只存 SHA-256 哈希；
    /// 同一账号同用途的旧未使用令牌立即失效；无邮箱、账号不存在或非 active 返回 None。
    pub async fn issue_account_action_token(
        &self,
        identifier: &str,
        purpose: &str,
        ttl_secs: u64,
    ) -> Result<Option<ActionTokenTicket>, AuthError> {
        if !matches!(purpose, "invite" | "password_reset") {
            return Err(AuthError::validation("未知账号动作令牌用途"));
        }
        let identifier = identifier.trim();
        if identifier.is_empty()
            || identifier.chars().count() > 254
            || identifier.chars().any(char::is_control)
        {
            return Ok(None);
        }
        let token = random_hex(32);
        let token_hash = hash_action_token(&token);
        let identifier_owned = identifier.to_string();
        let purpose_owned = purpose.to_string();
        let ttl_secs_f = ttl_secs as f64;
        let outcome: Option<(String, String, String)> = self
            .db
            .run(move |client| {
                let identifier = identifier_owned.clone();
                let purpose = purpose_owned.clone();
                let token_hash = token_hash.clone();
                Box::pin(async move {
                    let row = client
                        .query_opt(
                            "SELECT a.id, a.username, a.email, a.status
                             FROM hivepost_platform.accounts a
                             WHERE lower(a.username) = lower($1)
                                OR (a.email <> '' AND lower(a.email) = lower($1))
                             ORDER BY (lower(a.username) = lower($1)) DESC, a.created_at ASC
                             LIMIT 1",
                            &[&identifier],
                        )
                        .await?;
                    let Some(row) = row else {
                        return Ok(None);
                    };
                    let account_id: String = row.get(0);
                    let username: String = row.get(1);
                    let email: String = row.get(2);
                    let status: String = row.get(3);
                    if status != "active" || email.trim().is_empty() {
                        return Ok(None);
                    }
                    let tx = client.transaction().await?;
                    tx.execute(
                        "UPDATE hivepost_platform.account_action_tokens
                         SET used_at = now()
                         WHERE account_id = $1 AND purpose = $2 AND used_at IS NULL",
                        &[&account_id, &purpose],
                    )
                    .await?;
                    let _ = tx
                        .execute(
                            "DELETE FROM hivepost_platform.account_action_tokens
                             WHERE expires_at < now() - interval '1 day'
                                OR used_at < now() - interval '7 days'",
                            &[],
                        )
                        .await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.account_action_tokens
                             (account_id, purpose, token_hash, expires_at)
                         VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
                        &[&account_id, &purpose, &token_hash, &ttl_secs_f],
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(Some((account_id, username, email)))
                })
            })
            .await?;
        Ok(
            outcome.map(|(account_id, username, email)| ActionTokenTicket {
                account_id,
                username,
                email,
                token,
                expires_in_secs: ttl_secs,
            }),
        )
    }

    /// 使用一次性动作令牌（邀请/口令重置）设置新口令：令牌单次使用、过期即拒，
    /// 设置成功后撤销该账号所有会话并作废其余未使用令牌，写入审计。
    pub async fn complete_account_action_token(
        &self,
        token: &str,
        password: &str,
        request_id: &str,
    ) -> Result<Value, AuthError> {
        let token = token.trim();
        if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(reset_token_error());
        }
        let token_hash = hash_action_token(token);
        let probe = self
            .db
            .run({
                let token_hash = token_hash.clone();
                move |client| {
                    let token_hash = token_hash.clone();
                    Box::pin(async move {
                        client
                            .query_opt(
                                "SELECT a.id, a.username, a.display_name, a.status,
                                        EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants g
                                               WHERE g.account_id = a.id AND g.role_id = 'instance_admin')
                                 FROM hivepost_platform.account_action_tokens t
                                 JOIN hivepost_platform.accounts a ON a.id = t.account_id
                                 WHERE t.token_hash = $1
                                   AND t.purpose IN ('invite', 'password_reset')
                                   AND t.used_at IS NULL
                                   AND t.expires_at > now()
                                 LIMIT 1",
                                &[&token_hash],
                            )
                            .await
                    })
                }
            })
            .await?;
        let Some(probe) = probe else {
            return Err(reset_token_error());
        };
        let account_id: String = probe.get(0);
        let username: String = probe.get(1);
        let display_name: String = probe.get(2);
        let status: String = probe.get(3);
        let is_admin: bool = probe.get(4);
        if status != "active" {
            return Err(reset_token_error());
        }
        validate_password_v1(
            password,
            PasswordSubject::new(&username, &display_name, is_admin),
        )?;
        let password_hash = hash_password_async(password.to_string()).await?;
        let request_id_owned = request_id.to_string();
        let outcome: Result<(), AuthError> = self
            .db
            .run(move |client| {
                let token_hash = token_hash.clone();
                let account_id = account_id.clone();
                let password_hash = password_hash.clone();
                let request_id = request_id_owned.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let consumed = tx
                        .query_opt(
                            "UPDATE hivepost_platform.account_action_tokens
                             SET used_at = now()
                             WHERE token_hash = $1 AND account_id = $2
                               AND purpose IN ('invite', 'password_reset')
                               AND used_at IS NULL AND expires_at > now()
                             RETURNING id",
                            &[&token_hash, &account_id],
                        )
                        .await?;
                    if consumed.is_none() {
                        return Ok(Err(reset_token_error()));
                    }
                    let updated = tx
                        .execute(
                            "UPDATE hivepost_platform.accounts
                             SET password_hash = $2, password_policy_version = $3,
                                 password_updated_at = now(), updated_at = now()
                             WHERE id = $1 AND status = 'active'",
                            &[&account_id, &password_hash, &PASSWORD_POLICY_VERSION],
                        )
                        .await?;
                    if updated != 1 {
                        return Ok(Err(reset_token_error()));
                    }
                    tx.execute(
                        "UPDATE hivepost_platform.sessions
                         SET revoked_at = now()
                         WHERE account_id = $1 AND revoked_at IS NULL",
                        &[&account_id],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.auth_handoff_codes SET consumed_at = now()
                         WHERE account_id = $1 AND consumed_at IS NULL",
                        &[&account_id],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.account_action_tokens
                         SET used_at = now()
                         WHERE account_id = $1 AND used_at IS NULL",
                        &[&account_id],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&account_id),
                        "account.password.reset",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&account_id),
                        json!({ "via": "email-token" }),
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(Ok(()))
                })
            })
            .await?;
        outcome?;
        Ok(json!({ "ok": true }))
    }

    pub async fn delete_account(
        &self,
        actor: &PlatformSession,
        username: &str,
        request_id: &str,
    ) -> Result<Value, AuthError> {
        require_instance_admin(actor)?;
        if username.trim() == actor.username {
            return Err(AuthError::new(
                StatusCode::BAD_REQUEST,
                "auth.self-action",
                "不能删除当前登录账号",
            ));
        }
        let actor_id = actor.account_id.clone();
        let username_owned = username.trim().to_string();
        let request_id_owned = request_id.to_string();
        let outcome: Result<Value, AuthError> = self
            .db
            .run(move |client| {
                let actor_id = actor_id.clone();
                let username = username_owned.clone();
                let request_id = request_id_owned.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let Some(target) = find_account_target(&tx, &username).await? else {
                        return Ok(Err(AuthError::new(
                            StatusCode::NOT_FOUND,
                            "auth.account-not-found",
                            "账号不存在",
                        )));
                    };
                    if target.active_admin && count_active_admins(&tx).await? <= 1 {
                        return Ok(Err(last_admin_error()));
                    }
                    tx.execute(
                        "DELETE FROM hivepost_platform.accounts WHERE id = $1",
                        &[&target.id],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&actor_id),
                        "account.deleted",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&target.id),
                        json!({}),
                    )
                    .await?;
                    let accounts = fetch_accounts(&tx).await?;
                    tx.commit().await?;
                    Ok(Ok(json!({ "accounts": accounts })))
                })
            })
            .await?;
        outcome
    }

    // -------------------- 内部辅助 --------------------

    async fn find_account(&self, username: &str) -> Result<Option<AccountAuthRow>, AuthError> {
        let username = username.to_string();
        let row = self
            .db
            .run(move |client| {
                let username = username.clone();
                Box::pin(async move {
                    client
                        .query_opt(
                            "SELECT a.id, a.password_hash, a.status, a.username, a.display_name,
                                    EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants g
                                           WHERE g.account_id = a.id AND g.role_id = 'instance_admin'),
                                    EXISTS(SELECT 1 FROM hivepost_platform.account_totp t
                                           WHERE t.account_id = a.id AND t.confirmed_at IS NOT NULL)
                             FROM hivepost_platform.accounts a
                             WHERE lower(a.username) = lower($1)
                                OR (a.email <> '' AND lower(a.email) = lower($1))
                             ORDER BY (lower(a.username) = lower($1)) DESC, a.created_at ASC
                             LIMIT 1",
                            &[&username],
                        )
                        .await
                })
            })
            .await?;
        Ok(row.map(|row| AccountAuthRow {
            id: row.get(0),
            password_hash: row.get(1),
            status: row.get(2),
            username: row.get(3),
            display_name: row.get(4),
            instance_admin: row.get(5),
            totp_confirmed: row.get(6),
        }))
    }

    async fn load_totp_row(&self, account_id: &str) -> Result<Option<TotpRow>, AuthError> {
        let account_id = account_id.to_string();
        let row = self
            .db
            .run(move |client| {
                let account_id = account_id.clone();
                Box::pin(async move {
                    client
                        .query_opt(
                            "SELECT secret_ciphertext, secret_nonce,
                                    (EXTRACT(EPOCH FROM confirmed_at) * 1000)::bigint,
                                    (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint,
                                    last_used_step, recovery_code_hashes
                             FROM hivepost_platform.account_totp WHERE account_id = $1",
                            &[&account_id],
                        )
                        .await
                })
            })
            .await?;
        Ok(row.map(|row| TotpRow {
            secret_ciphertext: row.get(0),
            secret_nonce: row.get(1),
            confirmed_at_ms: row.get(2),
            updated_at_ms: row.get::<_, i64>(3),
            last_used_step: row.get(4),
            recovery_code_hashes: serde_json::from_value(row.get::<_, Value>(5))
                .unwrap_or_default(),
        }))
    }

    async fn check_throttle(&self, bucket_key: &str) -> Result<(), AuthError> {
        let bucket_key = bucket_key.to_string();
        let retry_secs: Option<i64> = self
            .db
            .run(move |client| {
                let bucket_key = bucket_key.clone();
                Box::pin(async move {
                    let row = client
                        .query_opt(
                            "SELECT GREATEST(1, CEIL(EXTRACT(EPOCH FROM (locked_until - now()))))::bigint
                             FROM hivepost_platform.login_throttle
                             WHERE bucket_key = $1 AND locked_until IS NOT NULL AND locked_until > now()",
                            &[&bucket_key],
                        )
                        .await?;
                    Ok(row.map(|row| row.get::<_, i64>(0)))
                })
            })
            .await?;
        if let Some(seconds) = retry_secs {
            self.metrics.record_login_locked();
            return Err(AuthError::rate_limited(seconds.max(1) as u64));
        }
        Ok(())
    }

    async fn record_login_failure(&self, bucket_key: &str) -> Result<(), AuthError> {
        let bucket_key = bucket_key.to_string();
        self.db
            .run(move |client| {
                let bucket_key = bucket_key.clone();
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    record_throttle_failure_tx(&tx, &bucket_key).await?;
                    tx.commit().await?;
                    Ok(())
                })
            })
            .await?;
        Ok(())
    }

    async fn clear_throttle(&self, bucket_key: &str) -> Result<(), AuthError> {
        let bucket_key = bucket_key.to_string();
        self.db
            .run(move |client| {
                let bucket_key = bucket_key.clone();
                Box::pin(async move {
                    client
                        .execute(
                            "DELETE FROM hivepost_platform.login_throttle WHERE bucket_key = $1",
                            &[&bucket_key],
                        )
                        .await?;
                    Ok(())
                })
            })
            .await?;
        Ok(())
    }

    /// 自助改密（会话 + CSRF）：校验当前口令（失败计入锁定桶）、按策略 v1 校验新口令、
    /// 更新哈希与策略版本、撤销其他会话（保留当前）、清锁定桶并写 `account.password.changed` 审计。
    pub async fn change_password(
        &self,
        session: &PlatformSession,
        current_password: &str,
        new_password: &str,
        source: &str,
        request_id: &str,
    ) -> Result<(), AuthError> {
        let bucket_key = throttle_bucket_key(&session.username, source);
        self.check_throttle(&bucket_key).await?;
        let Some(account) = self.find_account(&session.username).await? else {
            return Err(AuthError::invalid_credentials());
        };
        let password_ok =
            verify_password_async(account.password_hash.clone(), current_password.to_string())
                .await?;
        if !password_ok || account.status != "active" {
            self.record_login_failure(&bucket_key).await?;
            self.metrics.record_login_failure();
            return Err(AuthError::invalid_credentials());
        }
        validate_password_v1(
            new_password,
            PasswordSubject::new(
                &account.username,
                &account.display_name,
                account.instance_admin,
            ),
        )?;
        let new_hash = hash_password_async(new_password.to_string()).await?;
        let account_id = session.account_id.clone();
        let session_id = session.session_id.clone();
        let request_id = request_id.to_string();
        self.db
            .run(move |client| {
                let account_id = account_id.clone();
                let session_id = session_id.clone();
                let new_hash = new_hash.clone();
                let bucket_key = bucket_key.clone();
                let request_id = request_id.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    tx.execute(
                        "UPDATE hivepost_platform.accounts
                         SET password_hash = $2, password_policy_version = $3,
                             password_updated_at = now(), updated_at = now()
                         WHERE id = $1",
                        &[&account_id, &new_hash, &PASSWORD_POLICY_VERSION],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.sessions SET revoked_at = now()
                         WHERE account_id = $1 AND revoked_at IS NULL AND id <> $2",
                        &[&account_id, &session_id],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.auth_handoff_codes SET consumed_at = now()
                         WHERE account_id = $1 AND consumed_at IS NULL",
                        &[&account_id],
                    )
                    .await?;
                    tx.execute(
                        "DELETE FROM hivepost_platform.login_throttle WHERE bucket_key = $1",
                        &[&bucket_key],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&account_id),
                        "account.password.changed",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&account_id),
                        json!({}),
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(())
                })
            })
            .await?;
        Ok(())
    }

    /// 开始/重新绑定 TOTP（需当前口令；已启用时还需当前 TOTP 或恢复码）。
    /// 返回一次性 `secret`（base32）、`otpauthUri` 与 10 个恢复码；不写日志/审计。
    /// `issuer` 为认证器条目的发行方（站点模式传站点名；为空回退 `HivePost`）。
    pub async fn totp_setup(
        &self,
        session: &PlatformSession,
        password: &str,
        code: Option<&str>,
        source: &str,
        request_id: &str,
        issuer: &str,
    ) -> Result<Value, AuthError> {
        let bucket_key = throttle_bucket_key(&session.username, source);
        self.check_throttle(&bucket_key).await?;
        let Some(account) = self.find_account(&session.username).await? else {
            return Err(AuthError::invalid_credentials());
        };
        let password_ok =
            verify_password_async(account.password_hash.clone(), password.to_string()).await?;
        if !password_ok || account.status != "active" {
            self.record_login_failure(&bucket_key).await?;
            self.metrics.record_login_failure();
            return Err(AuthError::invalid_credentials());
        }
        let existing = self.load_totp_row(&account.id).await?;
        let rebind = existing
            .as_ref()
            .is_some_and(|row| row.confirmed_at_ms.is_some());
        if rebind {
            let Some(provided) = code.map(str::trim).filter(|value| !value.is_empty()) else {
                return Err(AuthError::conflict(
                    "auth.totp-state",
                    "已启用 TOTP，重新绑定需提供当前验证码或恢复码",
                ));
            };
            let row = existing.as_ref().expect("rebind row present");
            let secret = open_totp_secret(
                &self.hsm_key,
                &account.id,
                &row.secret_ciphertext,
                &row.secret_nonce,
            )
            .map_err(|_| AuthError::service_unavailable())?;
            let verified = verify_totp_or_recovery(
                &secret,
                row.last_used_step.map(|step| step.max(0) as u64),
                &row.recovery_code_hashes,
                &self.hsm_key,
                provided,
                now_ms(),
            )
            .is_some();
            if !verified {
                return Err(AuthError::new(
                    StatusCode::UNAUTHORIZED,
                    "auth.totp-invalid",
                    "验证码或恢复码不正确",
                ));
            }
        }
        let secret = generate_totp_secret();
        let (ciphertext, nonce) = seal_totp_secret(&self.hsm_key, &account.id, &secret)
            .map_err(|_| AuthError::service_unavailable())?;
        let recovery_codes = generate_recovery_codes();
        let hashes = json!(hash_recovery_codes(&self.hsm_key, &recovery_codes));
        let account_id = account.id.clone();
        let request_id = request_id.to_string();
        self.db
            .run(move |client| {
                let account_id = account_id.clone();
                let ciphertext = ciphertext.clone();
                let nonce = nonce.clone();
                let hashes = hashes.clone();
                let request_id = request_id.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    tx.execute(
                        "INSERT INTO hivepost_platform.account_totp
                         (account_id, secret_ciphertext, secret_nonce, confirmed_at, last_used_step, recovery_code_hashes, updated_at)
                         VALUES ($1, $2, $3, NULL, NULL, $4, now())
                         ON CONFLICT (account_id) DO UPDATE SET
                           secret_ciphertext = EXCLUDED.secret_ciphertext,
                           secret_nonce = EXCLUDED.secret_nonce,
                           confirmed_at = NULL,
                           last_used_step = NULL,
                           recovery_code_hashes = EXCLUDED.recovery_code_hashes,
                           updated_at = now()",
                        &[&account_id, &ciphertext, &nonce, &hashes],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&account_id),
                        "account.totp.setup",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&account_id),
                        json!({"rebind": rebind}),
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(())
                })
            })
            .await?;
        let otpauth_uri = otpauth_uri_with_issuer(issuer, &account.username, &secret);
        let qr_svg = otpauth_qr_svg(&otpauth_uri);
        Ok(json!({
            "secret": hivepost_server_base32(&secret),
            "otpauthUri": otpauth_uri,
            "qrSvg": qr_svg,
            "recoveryCodes": recovery_codes,
            "issuer": if issuer.trim().is_empty() { TOTP_ISSUER } else { issuer.trim() },
            "digits": 6,
            "periodSecs": 30,
            "algorithm": "SHA1",
        }))
    }

    /// 确认 TOTP 绑定（校验当前步 ±1）；成功后撤销该账号其他会话并写审计。
    pub async fn totp_confirm(
        &self,
        session: &PlatformSession,
        code: &str,
        request_id: &str,
    ) -> Result<Value, AuthError> {
        let Some(row) = self.load_totp_row(&session.account_id).await? else {
            return Err(AuthError::conflict(
                "auth.totp-state",
                "不存在待确认的 TOTP 绑定",
            ));
        };
        if row.confirmed_at_ms.is_some() {
            return Err(AuthError::conflict(
                "auth.totp-state",
                "TOTP 已启用，请勿重复确认",
            ));
        }
        let now = now_ms();
        if now as i64 - row.updated_at_ms > TOTP_PENDING_TTL_MS {
            return Err(AuthError::conflict(
                "auth.totp-state",
                "TOTP 绑定已过期，请重新开始绑定",
            ));
        }
        let secret = open_totp_secret(
            &self.hsm_key,
            &session.account_id,
            &row.secret_ciphertext,
            &row.secret_nonce,
        )
        .map_err(|_| AuthError::service_unavailable())?;
        let Some(step) = verify_totp_code(&secret, code, now) else {
            return Err(AuthError::new(
                StatusCode::UNAUTHORIZED,
                "auth.totp-invalid",
                "验证码不正确",
            ));
        };
        let account_id = session.account_id.clone();
        let session_id = session.session_id.clone();
        let request_id = request_id.to_string();
        self.db
            .run(move |client| {
                let account_id = account_id.clone();
                let session_id = session_id.clone();
                let request_id = request_id.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let updated = tx
                        .execute(
                            "UPDATE hivepost_platform.account_totp
                             SET confirmed_at = now(), last_used_step = $2, updated_at = now()
                             WHERE account_id = $1 AND confirmed_at IS NULL",
                            &[&account_id, &(step as i64)],
                        )
                        .await?;
                    if updated == 0 {
                        tx.rollback().await?;
                        return Ok(Err(AuthError::conflict(
                            "auth.totp-state",
                            "TOTP 已启用，请勿重复确认",
                        )));
                    }
                    tx.execute(
                        "UPDATE hivepost_platform.sessions SET revoked_at = now()
                         WHERE account_id = $1 AND revoked_at IS NULL AND id <> $2",
                        &[&account_id, &session_id],
                    )
                    .await?;
                    tx.execute(
                        "UPDATE hivepost_platform.auth_handoff_codes SET consumed_at = now()
                         WHERE account_id = $1 AND consumed_at IS NULL",
                        &[&account_id],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&account_id),
                        "account.totp.enabled",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&account_id),
                        json!({}),
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(Ok(()))
                })
            })
            .await??;
        Ok(json!({ "totpEnabled": true }))
    }

    /// 停用 TOTP（所有账号均可选；需当前口令 + TOTP/恢复码重认证）。
    pub async fn totp_disable(
        &self,
        session: &PlatformSession,
        password: &str,
        code: &str,
        source: &str,
        request_id: &str,
    ) -> Result<Value, AuthError> {
        let bucket_key = throttle_bucket_key(&session.username, source);
        self.check_throttle(&bucket_key).await?;
        let Some(account) = self.find_account(&session.username).await? else {
            return Err(AuthError::invalid_credentials());
        };
        let password_ok =
            verify_password_async(account.password_hash.clone(), password.to_string()).await?;
        if !password_ok || account.status != "active" {
            self.record_login_failure(&bucket_key).await?;
            self.metrics.record_login_failure();
            return Err(AuthError::invalid_credentials());
        }
        let Some(row) = self
            .load_totp_row(&account.id)
            .await?
            .filter(|row| row.confirmed_at_ms.is_some())
        else {
            return Err(AuthError::conflict("auth.totp-state", "TOTP 未启用"));
        };
        let secret = open_totp_secret(
            &self.hsm_key,
            &account.id,
            &row.secret_ciphertext,
            &row.secret_nonce,
        )
        .map_err(|_| AuthError::service_unavailable())?;
        if verify_totp_or_recovery(
            &secret,
            row.last_used_step.map(|step| step.max(0) as u64),
            &row.recovery_code_hashes,
            &self.hsm_key,
            code,
            now_ms(),
        )
        .is_none()
        {
            return Err(AuthError::new(
                StatusCode::UNAUTHORIZED,
                "auth.totp-invalid",
                "验证码或恢复码不正确",
            ));
        }
        let account_id = account.id.clone();
        let request_id = request_id.to_string();
        self.db
            .run(move |client| {
                let account_id = account_id.clone();
                let request_id = request_id.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    tx.execute(
                        "DELETE FROM hivepost_platform.account_totp WHERE account_id = $1",
                        &[&account_id],
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&account_id),
                        "account.totp.disabled",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&account_id),
                        json!({}),
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(())
                })
            })
            .await?;
        Ok(json!({ "totpEnabled": false }))
    }

    /// 完成 TOTP 登录挑战：一次性挑战（TTL 5 分钟、最多 5 次尝试）、TOTP 时间步单调防重放、
    /// 恢复码一次性；成功消费挑战并签发正常会话。
    pub async fn login_with_totp(
        &self,
        challenge_id: &str,
        code: &str,
        source: &str,
        presented_token: Option<&str>,
        request_id: &str,
    ) -> Result<IssuedSession, AuthError> {
        let trimmed_challenge = challenge_id.trim();
        if trimmed_challenge.is_empty() {
            return Err(AuthError::new(
                StatusCode::UNAUTHORIZED,
                "auth.totp-challenge",
                "MFA 挑战缺失、过期、已消费或尝试次数过多",
            ));
        }
        let challenge_hash = hash_challenge_id(trimmed_challenge);
        let code = code.trim().to_string();
        let source = source.to_string();
        let hsm_key = self.hsm_key;
        let presented_hash = presented_token.map(hash_session_token);
        let request_id = request_id.to_string();
        #[allow(clippy::large_enum_variant)]
        enum Outcome {
            Success(IssuedSession),
            Invalid,
            Challenge,
        }
        let outcome = self
            .db
            .run(move |client| {
                let challenge_hash = challenge_hash.clone();
                let code = code.clone();
                let source = source.clone();
                let presented_hash = presented_hash.clone();
                let request_id = request_id.clone();
                Box::pin(async move {
                    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                    let row = tx
                        .query_opt(
                            "SELECT c.account_id,
                                    (c.consumed_at IS NOT NULL),
                                    (c.expires_at <= now()),
                                    c.attempts,
                                    a.username, a.display_name, a.status,
                                    a.password_policy_version,
                                    EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants g
                                           WHERE g.account_id = a.id AND g.role_id = 'instance_admin'),
                                    COALESCE(a.public_handle, a.username)
                             FROM hivepost_platform.login_challenges c
                             JOIN hivepost_platform.accounts a ON a.id = c.account_id
                             WHERE c.challenge_hash = $1
                             FOR UPDATE OF c",
                            &[&challenge_hash],
                        )
                        .await?;
                    let Some(row) = row else {
                        tx.rollback().await?;
                        return Ok(Outcome::Challenge);
                    };
                    let account_id: String = row.get(0);
                    let consumed: bool = row.get(1);
                    let expired: bool = row.get(2);
                    let attempts: i32 = row.get(3);
                    let username: String = row.get(4);
                    let display_name: String = row.get(5);
                    let status: String = row.get(6);
                    let password_policy_version: i32 = row.get(7);
                    let instance_admin: bool = row.get(8);
                    let public_handle: String = row.get(9);
                    if consumed || expired || attempts >= TOTP_CHALLENGE_MAX_ATTEMPTS {
                        tx.rollback().await?;
                        return Ok(Outcome::Challenge);
                    }
                    let bucket_key = throttle_bucket_key(&username, &source);
                    let totp_row = tx
                        .query_opt(
                            "SELECT secret_ciphertext, secret_nonce, last_used_step, recovery_code_hashes
                             FROM hivepost_platform.account_totp
                             WHERE account_id = $1 AND confirmed_at IS NOT NULL
                             FOR UPDATE",
                            &[&account_id],
                        )
                        .await?;
                    let Some(totp_row) = totp_row else {
                        tx.rollback().await?;
                        return Ok(Outcome::Challenge);
                    };
                    let secret_ct: String = totp_row.get(0);
                    let secret_nonce: String = totp_row.get(1);
                    let last_used_step: Option<i64> = totp_row.get(2);
                    let hashes: Vec<String> =
                        serde_json::from_value(totp_row.get::<_, Value>(3)).unwrap_or_default();
                    let now = now_ms();
                    let verified = open_totp_secret(&hsm_key, &account_id, &secret_ct, &secret_nonce)
                        .ok()
                        .and_then(|secret| {
                            verify_totp_or_recovery(
                                &secret,
                                last_used_step.map(|step| step.max(0) as u64),
                                &hashes,
                                &hsm_key,
                                &code,
                                now,
                            )
                        });
                    let Some(verification) = verified else {
                        tx.execute(
                            "UPDATE hivepost_platform.login_challenges
                             SET attempts = attempts + 1 WHERE challenge_hash = $1",
                            &[&challenge_hash],
                        )
                        .await?;
                        record_throttle_failure_tx(&tx, &bucket_key).await?;
                        tx.commit().await?;
                        return Ok(Outcome::Invalid);
                    };
                    if status != "active" {
                        tx.execute(
                            "UPDATE hivepost_platform.login_challenges
                             SET attempts = attempts + 1 WHERE challenge_hash = $1",
                            &[&challenge_hash],
                        )
                        .await?;
                        tx.commit().await?;
                        return Ok(Outcome::Invalid);
                    }
                    let mut recovery_used = false;
                    match verification {
                        TotpVerification::Totp { step } => {
                            tx.execute(
                                "UPDATE hivepost_platform.account_totp
                                 SET last_used_step = $2, updated_at = now()
                                 WHERE account_id = $1",
                                &[&account_id, &(step as i64)],
                            )
                            .await?;
                        }
                        TotpVerification::Recovery { index } => {
                            recovery_used = true;
                            let mut remaining = hashes.clone();
                            if index < remaining.len() {
                                remaining.remove(index);
                            }
                            let remaining = json!(remaining);
                            tx.execute(
                                "UPDATE hivepost_platform.account_totp
                                 SET recovery_code_hashes = $2, updated_at = now()
                                 WHERE account_id = $1",
                                &[&account_id, &remaining],
                            )
                            .await?;
                        }
                    }
                    tx.execute(
                        "UPDATE hivepost_platform.login_challenges
                         SET consumed_at = now() WHERE challenge_hash = $1",
                        &[&challenge_hash],
                    )
                    .await?;
                    tx.execute(
                        "DELETE FROM hivepost_platform.login_throttle WHERE bucket_key = $1",
                        &[&bucket_key],
                    )
                    .await?;
                    if let Some(presented_hash) = presented_hash.as_deref() {
                        tx.execute(
                            "UPDATE hivepost_platform.sessions SET revoked_at = now()
                             WHERE token_hash = $1 AND account_id = $2 AND revoked_at IS NULL",
                            &[&presented_hash, &account_id],
                        )
                        .await?;
                    }
                    let workspaces = list_workspaces_generic(&tx, &account_id).await?;
                    let selected = workspaces.first();
                    let token = random_hex(32);
                    let csrf_token = random_hex(32);
                    let expires_at_ms = insert_session(
                        &tx,
                        &account_id,
                        selected.map(|workspace| workspace.id.as_str()),
                        &hash_session_token(&token),
                        &csrf_token,
                    )
                    .await?;
                    insert_audit(
                        &tx,
                        "instance",
                        None,
                        "account",
                        Some(&account_id),
                        "auth.login.success",
                        "success",
                        Some(&request_id),
                        Some("account"),
                        Some(&account_id),
                        if recovery_used {
                            json!({"mfa": "recovery-code"})
                        } else {
                            json!({"mfa": "totp"})
                        },
                    )
                    .await?;
                    if recovery_used {
                        insert_audit(
                            &tx,
                            "instance",
                            None,
                            "account",
                            Some(&account_id),
                            "account.totp.recovery-used",
                            "success",
                            Some(&request_id),
                            Some("account"),
                            Some(&account_id),
                            json!({}),
                        )
                        .await?;
                    }
                    tx.commit().await?;
                    let session = PlatformSession {
                        session_id: String::new(),
                        account_id: account_id.clone(),
                        username,
                        public_handle,
                        display_name,
                        status,
                        workspace_id: selected.map(|workspace| workspace.id.clone()),
                        workspace_role: selected.map(|workspace| workspace.role.clone()),
                        workspace_slug: selected.map(|workspace| workspace.slug.clone()),
                        workspace_name: selected.map(|workspace| workspace.name.clone()),
                        instance_admin,
                        csrf_token: csrf_token.clone(),
                        expires_at_ms: expires_at_ms.max(0) as u64,
                        password_change_required: instance_admin
                            && password_policy_version < PASSWORD_POLICY_VERSION,
                        totp_enabled: true,
                    };
                    Ok(Outcome::Success(IssuedSession {
                        token,
                        csrf_token,
                        expires_at_ms: expires_at_ms.max(0) as u64,
                        session,
                        workspaces,
                    }))
                })
            })
            .await?;
        match outcome {
            Outcome::Success(issued) => Ok(issued),
            Outcome::Invalid => {
                self.metrics.record_login_failure();
                Err(AuthError::new(
                    StatusCode::UNAUTHORIZED,
                    "auth.totp-invalid",
                    "验证码或恢复码不正确",
                ))
            }
            Outcome::Challenge => Err(AuthError::new(
                StatusCode::UNAUTHORIZED,
                "auth.totp-challenge",
                "MFA 挑战缺失、过期、已消费或尝试次数过多",
            )),
        }
    }

    /// 实例作用域审计（S3-B 平台插件管理等）；`actor_type` 为 `account`（HTTP 管理员）
    /// 或 `service`（ops CLI）。detail 仅白名单字段，不含秘密。
    pub async fn record_instance_audit(
        &self,
        actor_id: Option<&str>,
        actor_type: &str,
        action: &str,
        outcome: &str,
        request_id: Option<&str>,
        target_type: Option<&str>,
        target_id: Option<&str>,
        detail: Value,
    ) {
        self.audit_best_effort(
            "instance",
            None,
            actor_type,
            actor_id,
            action,
            outcome,
            request_id,
            target_type,
            target_id,
            detail,
        )
        .await;
    }

    pub async fn record_workspace_audit(
        &self,
        workspace_id: &str,
        actor_id: &str,
        action: &str,
        outcome: &str,
        request_id: &str,
        target_type: Option<&str>,
        target_id: Option<&str>,
        detail: Value,
    ) {
        let workspace_id = workspace_id.to_string();
        let actor_id = actor_id.to_string();
        let action = action.to_string();
        let outcome = outcome.to_string();
        let request_id = request_id.to_string();
        let target_type = target_type.map(str::to_string);
        let target_id = target_id.map(str::to_string);
        let _ = self
            .db
            .run(move |client| {
                let workspace_id = workspace_id.clone();
                let actor_id = actor_id.clone();
                let action = action.clone();
                let outcome = outcome.clone();
                let request_id = request_id.clone();
                let target_type = target_type.clone();
                let target_id = target_id.clone();
                let detail = detail.clone();
                Box::pin(async move {
                    let tx =
                        begin_scoped_tx(client, &DbScope::Workspace(workspace_id.clone())).await?;
                    insert_audit(
                        &tx,
                        "workspace",
                        Some(&workspace_id),
                        "account",
                        Some(&actor_id),
                        &action,
                        &outcome,
                        Some(&request_id),
                        target_type.as_deref(),
                        target_id.as_deref(),
                        detail,
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(())
                })
            })
            .await;
    }

    async fn audit_best_effort(
        &self,
        scope: &str,
        workspace_id: Option<&str>,
        actor_type: &str,
        actor_id: Option<&str>,
        action: &str,
        outcome: &str,
        request_id: Option<&str>,
        target_type: Option<&str>,
        target_id: Option<&str>,
        detail: Value,
    ) {
        let scope = scope.to_string();
        let workspace_id = workspace_id.map(str::to_string);
        let actor_type = actor_type.to_string();
        let actor_id = actor_id.map(str::to_string);
        let action = action.to_string();
        let outcome = outcome.to_string();
        let request_id = request_id.map(str::to_string);
        let target_type = target_type.map(str::to_string);
        let target_id = target_id.map(str::to_string);
        let _ = self
            .db
            .run(move |client| {
                let scope = scope.clone();
                let workspace_id = workspace_id.clone();
                let actor_type = actor_type.clone();
                let actor_id = actor_id.clone();
                let action = action.clone();
                let outcome = outcome.clone();
                let request_id = request_id.clone();
                let target_type = target_type.clone();
                let target_id = target_id.clone();
                let detail = detail.clone();
                Box::pin(async move {
                    let db_scope = if scope == "workspace" {
                        match workspace_id.as_deref() {
                            Some(id) => DbScope::Workspace(id.to_string()),
                            None => DbScope::Instance,
                        }
                    } else {
                        DbScope::Instance
                    };
                    let tx = begin_scoped_tx(client, &db_scope).await?;
                    insert_audit(
                        &tx,
                        &scope,
                        workspace_id.as_deref(),
                        &actor_type,
                        actor_id.as_deref(),
                        &action,
                        &outcome,
                        request_id.as_deref(),
                        target_type.as_deref(),
                        target_id.as_deref(),
                        detail,
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(())
                })
            })
            .await;
    }
}

fn throttle_bucket_key(username: &str, source: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"hivepost-login-throttle/v1\n");
    hasher.update(username.trim().to_lowercase().as_bytes());
    hasher.update(b"\n");
    hasher.update(source.trim().to_ascii_lowercase().as_bytes());
    hex::encode(hasher.finalize())
}

fn hash_challenge_id(challenge_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(challenge_id.as_bytes());
    hex::encode(hasher.finalize())
}

/// 登录交接一次性 code 的 SHA-256 哈希（库中只存哈希，绝不明文）。
fn hash_handoff_code(code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(code.as_bytes());
    hex::encode(hasher.finalize())
}

fn handoff_invalid_error() -> AuthError {
    AuthError::new(
        StatusCode::UNAUTHORIZED,
        "auth.handoff-invalid",
        "登录交接码无效、已过期或不属于此主机",
    )
}

/// 在单事务内消费一次性 code 并签发目标主机会话；UPDATE ... WHERE consumed_at IS NULL
/// 原子抢占消费权，并发重放至多一个成功。
async fn exchange_handoff_transaction(
    client: &mut Client,
    code_hash: String,
    target_host: String,
    presented_hash: Option<String>,
) -> Result<HandoffExchangeOutcome, tokio_postgres::Error> {
    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
    let row = tx
        .query_opt(
            "UPDATE hivepost_platform.auth_handoff_codes
             SET consumed_at = now()
             WHERE code_hash = $1 AND consumed_at IS NULL
               AND expires_at > now() AND target_host = $2
             RETURNING account_id, next_path",
            &[&code_hash, &target_host],
        )
        .await?;
    let Some(row) = row else {
        // 诊断失败原因仅用于审计元信息（对外统一 auth.handoff-invalid，不泄露码存在性细节）。
        let diagnostic = tx
            .query_opt(
                "SELECT account_id, (consumed_at IS NOT NULL), (expires_at <= now()), target_host
                 FROM hivepost_platform.auth_handoff_codes WHERE code_hash = $1",
                &[&code_hash],
            )
            .await?;
        let (account_id, reason) = match diagnostic {
            None => (None, "not-found"),
            Some(row) => {
                let account_id: String = row.get(0);
                let consumed: bool = row.get(1);
                let expired: bool = row.get(2);
                let stored_target: String = row.get(3);
                if consumed {
                    (Some(account_id), "consumed")
                } else if expired {
                    (Some(account_id), "expired")
                } else if stored_target != target_host {
                    (Some(account_id), "host-mismatch")
                } else {
                    (Some(account_id), "invalid")
                }
            }
        };
        tx.commit().await?;
        return Ok(HandoffExchangeOutcome::Invalid { reason, account_id });
    };
    let account_id: String = row.get(0);
    let next_path: Option<String> = row.get(1);
    let account = tx
        .query_opt(
            "SELECT a.username, a.display_name, a.status, a.password_policy_version,
                    COALESCE(a.public_handle, a.username),
                    EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants g
                           WHERE g.account_id = a.id AND g.role_id = 'instance_admin'),
                    EXISTS(SELECT 1 FROM hivepost_platform.account_totp t
                           WHERE t.account_id = a.id AND t.confirmed_at IS NOT NULL)
             FROM hivepost_platform.accounts a WHERE a.id = $1",
            &[&account_id],
        )
        .await?;
    let Some(account) = account else {
        tx.commit().await?;
        return Ok(HandoffExchangeOutcome::Invalid {
            reason: "account-missing",
            account_id: Some(account_id),
        });
    };
    let username: String = account.get(0);
    let display_name: String = account.get(1);
    let status: String = account.get(2);
    let password_policy_version: i32 = account.get(3);
    let public_handle: String = account.get(4);
    let instance_admin: bool = account.get(5);
    let totp_enabled: bool = account.get(6);
    if status != "active" {
        tx.commit().await?;
        return Ok(HandoffExchangeOutcome::Disabled { account_id });
    }
    // TOTP 未完成（该账号存在未消费且未过期的登录挑战）：拒绝交接兑换，待原主机完成 MFA 后重新签发。
    let pending_totp: bool = tx
        .query_one(
            "SELECT EXISTS(
                 SELECT 1 FROM hivepost_platform.login_challenges
                 WHERE account_id = $1 AND consumed_at IS NULL AND expires_at > now()
             )",
            &[&account_id],
        )
        .await?
        .get(0);
    if pending_totp {
        tx.commit().await?;
        return Ok(HandoffExchangeOutcome::Invalid {
            reason: "totp-pending",
            account_id: Some(account_id),
        });
    }
    if let Some(presented_hash) = presented_hash.as_deref() {
        tx.execute(
            "UPDATE hivepost_platform.sessions SET revoked_at = now()
             WHERE token_hash = $1 AND account_id = $2 AND revoked_at IS NULL",
            &[&presented_hash, &account_id],
        )
        .await?;
    }
    let workspaces = list_workspaces_generic(&tx, &account_id).await?;
    let selected = workspaces.first();
    let token = random_hex(32);
    let csrf_token = random_hex(32);
    let expires_at_ms = insert_session(
        &tx,
        &account_id,
        selected.map(|workspace| workspace.id.as_str()),
        &hash_session_token(&token),
        &csrf_token,
    )
    .await?;
    // 机会式清理过期/已消费记录（保留 1 天便于审计诊断）。
    tx.execute(
        "DELETE FROM hivepost_platform.auth_handoff_codes
         WHERE expires_at < now() - interval '1 day' OR consumed_at < now() - interval '1 day'",
        &[],
    )
    .await?;
    tx.commit().await?;
    let expires_at_ms = expires_at_ms.max(0) as u64;
    let session = PlatformSession {
        session_id: String::new(),
        account_id,
        username,
        public_handle,
        display_name,
        status,
        workspace_id: selected.map(|workspace| workspace.id.clone()),
        workspace_role: selected.map(|workspace| workspace.role.clone()),
        workspace_slug: selected.map(|workspace| workspace.slug.clone()),
        workspace_name: selected.map(|workspace| workspace.name.clone()),
        instance_admin,
        csrf_token: csrf_token.clone(),
        expires_at_ms,
        password_change_required: instance_admin
            && password_policy_version < PASSWORD_POLICY_VERSION,
        totp_enabled,
    };
    Ok(HandoffExchangeOutcome::Success {
        issued: IssuedSession {
            token,
            csrf_token,
            expires_at_ms,
            session,
            workspaces,
        },
        next_path,
    })
}

fn hivepost_server_base32(secret: &[u8]) -> String {
    // 标准 base32 无填充（RFC 4648 字母表，供认证器手动输入）。
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in secret {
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

/// 在已开启事务内记录一次登录失败并推进锁定轮（5 次 → 30s，指数翻倍，上限 15min）。
async fn record_throttle_failure_tx<C: GenericClient>(
    client: &C,
    bucket_key: &str,
) -> Result<(), tokio_postgres::Error> {
    let row = client
        .query_opt(
            "SELECT failures, lock_round, (locked_until IS NOT NULL AND locked_until > now())
             FROM hivepost_platform.login_throttle WHERE bucket_key = $1 FOR UPDATE",
            &[&bucket_key],
        )
        .await?;
    match row {
        None => {
            client
                .execute(
                    "INSERT INTO hivepost_platform.login_throttle
                     (bucket_key, failures, lock_round, locked_until, last_failure_at)
                     VALUES ($1, 1, 0, NULL, now())",
                    &[&bucket_key],
                )
                .await?;
            // 机会式清理超过 1 天的旧桶。
            let _ = client
                .execute(
                    "DELETE FROM hivepost_platform.login_throttle
                     WHERE bucket_key <> $1
                       AND ((locked_until IS NULL AND last_failure_at < now() - interval '1 day')
                         OR (locked_until IS NOT NULL AND locked_until < now() - interval '1 day'))",
                    &[&bucket_key],
                )
                .await;
        }
        Some(row) => {
            let failures: i32 = row.get(0);
            let lock_round: i32 = row.get(1);
            let currently_locked: bool = row.get(2);
            if currently_locked {
                return Ok(());
            }
            let next_failures = failures + 1;
            if next_failures >= LOGIN_MAX_FAILURES as i32 {
                let next_round = lock_round + 1;
                let shift = (next_round - 1).clamp(0, 6) as u32;
                let duration_ms = (LOGIN_LOCK_BASE_MS as i64)
                    .saturating_mul(1i64 << shift)
                    .min(LOGIN_LOCK_MAX_MS as i64);
                client
                    .execute(
                        "UPDATE hivepost_platform.login_throttle
                         SET failures = 0, lock_round = $2,
                             locked_until = now() + ($3::bigint * interval '1 millisecond'),
                             last_failure_at = now()
                         WHERE bucket_key = $1",
                        &[&bucket_key, &next_round, &duration_ms],
                    )
                    .await?;
            } else {
                client
                    .execute(
                        "UPDATE hivepost_platform.login_throttle
                         SET failures = $2, last_failure_at = now()
                         WHERE bucket_key = $1",
                        &[&bucket_key, &next_failures],
                    )
                    .await?;
            }
        }
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn require_instance_admin(actor: &PlatformSession) -> Result<(), AuthError> {
    if actor.instance_admin {
        Ok(())
    } else {
        Err(AuthError::forbidden("仅实例管理员可访问"))
    }
}

fn last_admin_error() -> AuthError {
    AuthError::conflict("auth.last-admin", "至少保留一个可用的实例管理员账号")
}

pub(crate) fn validate_username(username: &str) -> Result<(), AuthError> {
    if !hivepost_core::auth::valid_username(username) {
        return Err(AuthError::validation(
            "用户名需为 3–32 位小写字母、数字、- 或 _，且以字母或数字开头",
        ));
    }
    Ok(())
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

fn hash_session_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"hivepost/session-token/v1:");
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

fn hash_password_sync(password: &str) -> Result<String, String> {
    let normalized: String = password.nfc().collect();
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let m = hivepost_core::vault::DEFAULT_ARGON2_M;
    let t = hivepost_core::vault::DEFAULT_ARGON2_T;
    let p = hivepost_core::vault::DEFAULT_ARGON2_P;
    let params = Params::new(m, t, p, Some(32)).map_err(|_| "Argon2id 参数非法".to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(normalized.as_bytes(), &salt, &mut out)
        .map_err(|_| "口令派生失败".to_string())?;
    Ok(format!(
        "{PASSWORD_SCHEME}$v=19$m={m},t={t},p={p}${}${}",
        hex::encode(salt),
        hex::encode(out)
    ))
}

fn verify_password_sync(stored: &str, password: &str) -> bool {
    let normalized: String = password.nfc().collect();
    let mut parts = stored.split('$');
    let (Some(scheme), Some(version), Some(params_text), Some(salt_hex), Some(hash_hex), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if scheme != PASSWORD_SCHEME || version != "v=19" {
        return false;
    }
    let mut m = 0u32;
    let mut t = 0u32;
    let mut p = 0u32;
    for part in params_text.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            return false;
        };
        let Ok(number) = value.parse::<u32>() else {
            return false;
        };
        match key {
            "m" => m = number,
            "t" => t = number,
            "p" => p = number,
            _ => return false,
        }
    }
    if !(8192..=1_048_576).contains(&m) || !(1..=16).contains(&t) || !(1..=16).contains(&p) {
        return false;
    }
    let Ok(salt) = hex::decode(salt_hex) else {
        return false;
    };
    let Ok(expected) = hex::decode(hash_hex) else {
        return false;
    };
    if salt.len() != 16 || expected.len() != 32 {
        return false;
    }
    let Ok(params) = Params::new(m, t, p, Some(32)) else {
        return false;
    };
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut actual = [0u8; 32];
    if argon2
        .hash_password_into(normalized.as_bytes(), &salt, &mut actual)
        .is_err()
    {
        return false;
    }
    hivepost_core::auth::constant_time_eq(&hex::encode(actual), hash_hex)
}

fn dummy_password_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY
        .get_or_init(|| hash_password_sync(DUMMY_PASSWORD).unwrap_or_default())
        .as_str()
}

async fn hash_password_async(password: String) -> Result<String, AuthError> {
    tokio::task::spawn_blocking(move || hash_password_sync(&password))
        .await
        .map_err(|_| {
            AuthError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "platform.internal",
                "口令派生任务失败",
            )
        })?
        .map_err(|_| {
            AuthError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "platform.internal",
                "口令派生失败",
            )
        })
}

async fn verify_password_async(
    stored: Option<String>,
    password: String,
) -> Result<bool, AuthError> {
    tokio::task::spawn_blocking(move || match stored {
        Some(hash) => verify_password_sync(&hash, &password),
        None => {
            // 未知用户也执行一次等价 Argon2 校验，避免通过响应耗时枚举账号。
            let _ = verify_password_sync(dummy_password_hash(), &password);
            false
        }
    })
    .await
    .map_err(|_| {
        AuthError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "platform.internal",
            "口令校验任务失败",
        )
    })
}

/// 账号一次性动作令牌（明文只出现在邮件与内存，不落库）。
#[derive(Debug, Clone)]
pub struct ActionTokenTicket {
    pub account_id: String,
    pub username: String,
    pub email: String,
    pub token: String,
    pub expires_in_secs: u64,
}

fn hash_action_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"hivepost/account-action-token/v1:");
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

fn reset_token_error() -> AuthError {
    AuthError::new(
        StatusCode::BAD_REQUEST,
        "auth.reset-token",
        "重置链接无效或已过期，请重新申请",
    )
}

fn is_unique_violation(error: &tokio_postgres::Error) -> bool {
    error
        .as_db_error()
        .map(|db| db.code().code() == "23505")
        .unwrap_or(false)
}

async fn insert_audit<C: GenericClient>(
    client: &C,
    scope: &str,
    workspace_id: Option<&str>,
    actor_type: &str,
    actor_id: Option<&str>,
    action: &str,
    outcome: &str,
    request_id: Option<&str>,
    target_type: Option<&str>,
    target_id: Option<&str>,
    detail: Value,
) -> Result<(), tokio_postgres::Error> {
    client
        .execute(
            "INSERT INTO hivepost_platform.audit_events
             (scope, workspace_id, actor_type, actor_id, action, outcome, request_id, target_type, target_id, detail)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            &[
                &scope,
                &workspace_id,
                &actor_type,
                &actor_id,
                &action,
                &outcome,
                &request_id,
                &target_type,
                &target_id,
                &detail,
            ],
        )
        .await?;
    Ok(())
}

async fn list_workspaces_generic<C: GenericClient>(
    client: &C,
    account_id: &str,
) -> Result<Vec<WorkspaceView>, tokio_postgres::Error> {
    let rows = client
        .query(
            "SELECT w.id, w.slug, w.name, wm.role_id
             FROM hivepost_platform.workspace_memberships wm
             JOIN hivepost_platform.workspaces w ON w.id = wm.workspace_id
             WHERE wm.account_id = $1 AND w.status = 'active'
             ORDER BY wm.created_at ASC, w.id ASC",
            &[&account_id],
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| WorkspaceView {
            id: row.get(0),
            slug: row.get(1),
            name: row.get(2),
            role: row.get(3),
        })
        .collect())
}

async fn fetch_accounts<C: GenericClient>(client: &C) -> Result<Vec<Value>, tokio_postgres::Error> {
    let rows = client
        .query(
            "SELECT a.id, a.username, a.display_name, a.status,
                    (EXTRACT(EPOCH FROM a.created_at) * 1000)::bigint,
                    EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants g
                           WHERE g.account_id = a.id AND g.role_id = 'instance_admin'),
                    wm.role_id, w.id, w.slug, w.name, a.email
             FROM hivepost_platform.accounts a
             LEFT JOIN hivepost_platform.workspace_memberships wm ON wm.account_id = a.id
             LEFT JOIN hivepost_platform.workspaces w ON w.id = wm.workspace_id
             ORDER BY a.created_at ASC, a.username ASC",
            &[],
        )
        .await?;
    let mut accounts: Vec<(String, Value)> = Vec::new();
    for row in rows {
        let id: String = row.get(0);
        let username: String = row.get(1);
        let display_name: String = row.get(2);
        let status: String = row.get(3);
        let created_at_ms: i64 = row.get(4);
        let instance_admin: bool = row.get(5);
        let role = if instance_admin {
            "instance_admin"
        } else {
            "user"
        };
        let position = match accounts
            .iter()
            .position(|(account_id, _)| account_id == &id)
        {
            Some(position) => position,
            None => {
                accounts.push((
                    id.clone(),
                    json!({
                        "id": id,
                        "username": username,
                        "displayName": display_name,
                        "disabled": status == "disabled",
                        "role": role,
                        "roleLabel": if instance_admin { "实例管理员" } else { "普通用户" },
                        "instanceAdmin": instance_admin,
                        "instanceRoles": if instance_admin { vec!["instance_admin"] } else { Vec::<&str>::new() },
                        "workspaces": [],
                        "email": row.get::<_, String>(10),
                        "createdAtMs": created_at_ms,
                    }),
                ));
                accounts.len() - 1
            }
        };
        if let Some(workspace_role) = row.get::<_, Option<String>>(6) {
            let workspace = json!({
                "id": row.get::<_, Option<String>>(7),
                "slug": row.get::<_, Option<String>>(8),
                "name": row.get::<_, Option<String>>(9),
                "role": workspace_role,
            });
            if let Some(list) = accounts[position].1["workspaces"].as_array_mut() {
                list.push(workspace);
            }
        }
    }
    Ok(accounts.into_iter().map(|(_, value)| value).collect())
}

struct AccountTarget {
    id: String,
    username: String,
    display_name: String,
    is_admin: bool,
    active_admin: bool,
}

async fn find_account_target<C: GenericClient>(
    client: &C,
    username: &str,
) -> Result<Option<AccountTarget>, tokio_postgres::Error> {
    let row = client
        .query_opt(
            "SELECT a.id, a.status, a.username, a.display_name,
                    EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants g
                           WHERE g.account_id = a.id AND g.role_id = 'instance_admin')
             FROM hivepost_platform.accounts a
             WHERE lower(a.username) = lower($1)
             LIMIT 1",
            &[&username],
        )
        .await?;
    Ok(row.map(|row| {
        let status: String = row.get(1);
        let is_admin: bool = row.get(4);
        AccountTarget {
            id: row.get(0),
            username: row.get(2),
            display_name: row.get(3),
            is_admin,
            active_admin: is_admin && status == "active",
        }
    }))
}

async fn count_active_admins<C: GenericClient>(client: &C) -> Result<i64, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.accounts a
             JOIN hivepost_platform.instance_role_grants g
               ON g.account_id = a.id AND g.role_id = 'instance_admin'
             WHERE a.status = 'active'",
            &[],
        )
        .await?;
    Ok(row.get(0))
}

async fn insert_session<C: GenericClient>(
    client: &C,
    account_id: &str,
    workspace_id: Option<&str>,
    token_hash: &str,
    csrf_token: &str,
) -> Result<i64, tokio_postgres::Error> {
    let session_id = format!("ses_{}", random_hex(16));
    let row = client
        .query_one(
            "INSERT INTO hivepost_platform.sessions
             (id, account_id, workspace_id, token_hash, csrf_token, expires_at)
             VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))
             RETURNING (EXTRACT(EPOCH FROM expires_at) * 1000)::bigint",
            &[
                &session_id,
                &account_id,
                &workspace_id,
                &token_hash,
                &csrf_token,
                &(SESSION_TTL_SECS as f64),
            ],
        )
        .await?;
    Ok(row.get(0))
}

async fn setup_transaction(
    client: &mut Client,
    username: String,
    password_hash: String,
    email: Option<String>,
    install_profile: InstallProfile,
    agent_workbench: bool,
    workspace_name: Option<String>,
    request_id: String,
) -> Result<Result<SetupOutcome, AuthError>, tokio_postgres::Error> {
    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
    tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&SETUP_LOCK_KEY])
        .await?;
    let count: i64 = tx
        .query_one("SELECT count(*) FROM hivepost_platform.accounts", &[])
        .await?
        .get(0);
    if count > 0 {
        return Ok(Err(AuthError::conflict(
            "auth.already-initialized",
            "服务器已经初始化管理员账号",
        )));
    }
    let account_id = format!("acc_{}", random_hex(16));
    let email_value = email.unwrap_or_default();
    tx.execute(
        "INSERT INTO hivepost_platform.accounts (id, username, display_name, status, password_hash, password_updated_at, password_policy_version, email, public_handle)
         VALUES ($1, $2, $2, 'active', $3, now(), $4, $5, $2)",
        &[
            &account_id,
            &username,
            &password_hash,
            &PASSWORD_POLICY_VERSION,
            &email_value,
        ],
    )
    .await?;
    tx.execute(
        "INSERT INTO hivepost_platform.instance_role_grants (account_id, role_id, granted_by)
         VALUES ($1, 'instance_admin', $1)",
        &[&account_id],
    )
    .await?;

    // 按档位创建默认普通工作区（vault_mode='ordinary'，沿用平台工作区模型与服务端可读存储）
    // 或空白不建；不再创建 workspace_e2ee 空壳，也不再创建 ws_default legacy_seed
    // （ADR 0113 / ADR 0114，Q5；既有 E2EE 实例原样保留）。
    let mut workspace_id: Option<String> = None;
    let mut created_workspace_name: Option<String> = None;
    if install_profile != InstallProfile::Blank {
        let ws_id = format!("ws_{}", random_hex(16));
        let name = workspace_name
            .clone()
            .unwrap_or_else(|| install_profile.default_workspace_name().to_string());
        tx.execute(
            "INSERT INTO hivepost_platform.workspaces
             (id, slug, name, status, vault_mode, key_epoch, rotation_state,
              directory_version, directory_sha256, updated_by)
             VALUES ($1, 'default', $2, 'active', 'ordinary', 0, 'steady', 0, NULL, $3)",
            &[&ws_id, &name, &account_id],
        )
        .await?;
        // workspace_memberships / workspace_quotas 受 RLS 约束：切到新工作区 scope 后写入，
        // 随后切回 instance scope 写实例级 instance_settings/审计。
        DbScope::Workspace(ws_id.clone()).apply(&tx).await?;
        tx.execute(
            "INSERT INTO hivepost_platform.workspace_memberships
             (workspace_id, account_id, role_id, granted_by)
             VALUES ($1, $2, 'workspace_owner', $2)",
            &[&ws_id, &account_id],
        )
        .await?;
        tx.execute(
            "INSERT INTO hivepost_platform.workspace_quotas
             (workspace_id, max_bytes, max_objects, max_members, max_plugins)
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &ws_id,
                &DEFAULT_QUOTA_MAX_BYTES,
                &DEFAULT_QUOTA_MAX_OBJECTS,
                &DEFAULT_QUOTA_MAX_MEMBERS,
                &DEFAULT_QUOTA_MAX_PLUGINS,
            ],
        )
        .await?;
        DbScope::Instance.apply(&tx).await?;
        workspace_id = Some(ws_id);
        created_workspace_name = Some(name);
    }
    tx.execute(
        "INSERT INTO hivepost_platform.instance_settings
         (id, install_profile, default_workspace_id, agent_workbench_selected, updated_by, updated_at)
         VALUES (1, $1, $2, $3, $4, now())",
        &[
            &install_profile.as_str(),
            &workspace_id,
            &agent_workbench,
            &account_id,
        ],
    )
    .await?;
    let token = random_hex(32);
    let csrf_token = random_hex(32);
    let expires_at_ms = insert_session(
        &tx,
        &account_id,
        workspace_id.as_deref(),
        &hash_session_token(&token),
        &csrf_token,
    )
    .await?;
    let roles: Vec<&str> = if workspace_id.is_some() {
        vec!["instance_admin", "workspace_owner"]
    } else {
        vec!["instance_admin"]
    };
    insert_audit(
        &tx,
        "instance",
        None,
        "account",
        Some(&account_id),
        "platform.setup",
        "success",
        Some(&request_id),
        Some("account"),
        Some(&account_id),
        json!({
            "workspaceId": workspace_id,
            "defaultWorkspaceId": workspace_id,
            "installProfile": install_profile.as_str(),
            "vaultMode": "ordinary",
            "agentWorkbench": agent_workbench,
            "roles": roles,
        }),
    )
    .await?;
    let workspaces = list_workspaces_generic(&tx, &account_id).await?;
    tx.commit().await?;
    let selected = workspaces.first();
    let session = PlatformSession {
        session_id: String::new(),
        account_id: account_id.clone(),
        username: username.clone(),
        public_handle: username.clone(),
        display_name: username,
        status: "active".to_string(),
        workspace_id: workspace_id.clone(),
        workspace_role: selected.map(|w| w.role.clone()),
        workspace_slug: selected.map(|w| w.slug.clone()),
        workspace_name: selected.map(|w| w.name.clone()),
        instance_admin: true,
        csrf_token: csrf_token.clone(),
        expires_at_ms: expires_at_ms.max(0) as u64,
        password_change_required: false,
        totp_enabled: false,
    };
    Ok(Ok(SetupOutcome {
        issued: IssuedSession {
            token,
            csrf_token,
            expires_at_ms: expires_at_ms.max(0) as u64,
            session,
            workspaces,
        },
        install_profile,
        default_workspace_id: workspace_id,
        default_workspace_name: created_workspace_name,
    }))
}

async fn login_transaction(
    client: &mut Client,
    account_id: String,
    presented_hash: Option<String>,
    request_id: String,
) -> Result<Result<IssuedSession, AuthError>, tokio_postgres::Error> {
    let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
    let account = tx
        .query_opt(
            "SELECT username, display_name, status, password_policy_version,
                    COALESCE(public_handle, username)
             FROM hivepost_platform.accounts WHERE id = $1",
            &[&account_id],
        )
        .await?;
    let Some(account) = account else {
        return Ok(Err(AuthError::invalid_credentials()));
    };
    let username: String = account.get(0);
    let display_name: String = account.get(1);
    let status: String = account.get(2);
    let password_policy_version: i32 = account.get(3);
    let public_handle: String = account.get(4);
    if status != "active" {
        return Ok(Err(AuthError::invalid_credentials()));
    }
    if let Some(presented_hash) = presented_hash.as_deref() {
        tx.execute(
            "UPDATE hivepost_platform.sessions SET revoked_at = now()
             WHERE token_hash = $1 AND account_id = $2 AND revoked_at IS NULL",
            &[&presented_hash, &account_id],
        )
        .await?;
    }
    let workspaces = list_workspaces_generic(&tx, &account_id).await?;
    let selected = workspaces.first();
    let token = random_hex(32);
    let csrf_token = random_hex(32);
    let expires_at_ms = insert_session(
        &tx,
        &account_id,
        selected.map(|w| w.id.as_str()),
        &hash_session_token(&token),
        &csrf_token,
    )
    .await?;
    let instance_admin: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants
             WHERE account_id = $1 AND role_id = 'instance_admin')",
            &[&account_id],
        )
        .await?
        .get(0);
    let totp_enabled: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM hivepost_platform.account_totp
             WHERE account_id = $1 AND confirmed_at IS NOT NULL)",
            &[&account_id],
        )
        .await?
        .get(0);
    insert_audit(
        &tx,
        "instance",
        None,
        "account",
        Some(&account_id),
        "auth.login.success",
        "success",
        Some(&request_id),
        Some("account"),
        Some(&account_id),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    let session = PlatformSession {
        session_id: String::new(),
        account_id,
        username,
        public_handle,
        display_name,
        status,
        workspace_id: selected.map(|w| w.id.clone()),
        workspace_role: selected.map(|w| w.role.clone()),
        workspace_slug: selected.map(|w| w.slug.clone()),
        workspace_name: selected.map(|w| w.name.clone()),
        instance_admin,
        csrf_token: csrf_token.clone(),
        expires_at_ms: expires_at_ms.max(0) as u64,
        password_change_required: instance_admin
            && password_policy_version < PASSWORD_POLICY_VERSION,
        totp_enabled,
    };
    Ok(Ok(IssuedSession {
        token,
        csrf_token,
        expires_at_ms: expires_at_ms.max(0) as u64,
        session,
        workspaces,
    }))
}
