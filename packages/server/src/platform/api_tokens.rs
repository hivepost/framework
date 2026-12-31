//! 作用域 API Token（API/集成基线）：
//! - 仅实例管理员在控制台创建/撤销；明文 `hpat_*` 只回显一次，状态文件
//!   `data/ops/api-tokens.json`（0600、原子写、限长）只存域分离 SHA-256 与元信息；
//! - 固定作用域白名单（`events.read` / `webhooks.read` / `tokens.read`），按端点最小授权；
//! - 过期、撤销、账号停用即时失效；与登录会话、CSRF、`HIVEPOST_MCP_TOKEN` 完全隔离；
//! - 创建/撤销/鉴权失败写实例审计 `integration.token.*`，不记载荷或令牌原文。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Extension, Json, Router};
use hivepost_core::auth::constant_time_eq;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as Sha2Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

const STATE_REL: &str = "ops/api-tokens.json";
const STATE_SCHEMA: u32 = 1;
const MAX_STATE_BYTES: u64 = 256 * 1024;
pub const MAX_TOKENS: usize = 32;
const TOKEN_PREFIX: &str = "hpat_";
const TOKEN_RANDOM_BYTES: usize = 32;
const MAX_NAME_CHARS: usize = 60;
pub const MIN_TTL_SECS: u64 = 5 * 60;
pub const MAX_TTL_SECS: u64 = 365 * 24 * 3600;
const TOKEN_HASH_DOMAIN: &str = "hivepost/api-token/v1:";

/// 固定作用域白名单（与集成端点一一对应，不提供通配符或管理域越权）。
pub const TOKEN_SCOPES: &[(&str, &str)] = &[
    ("events.read", "读取事件总线最近记录"),
    ("webhooks.read", "读取 Webhook 配置与投递记录"),
    ("tokens.read", "读取当前令牌元信息"),
];

pub fn scope_known(scope: &str) -> bool {
    TOKEN_SCOPES.iter().any(|(id, _)| *id == scope)
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(TOKEN_HASH_DOMAIN.as_bytes());
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenRecord {
    pub token_id: String,
    pub name: String,
    pub token_hash: String,
    /// 仅用于列表辨认的哈希后缀，不含令牌明文片段。
    pub token_hint: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
    pub created_by: String,
    pub created_by_username: String,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at_ms: Option<u64>,
}

impl TokenRecord {
    pub fn active(&self, now_ms: u64) -> bool {
        self.revoked_at_ms.is_none() && self.expires_at_ms > now_ms
    }

    pub fn view(&self, now_ms: u64) -> Value {
        json!({
            "tokenId": self.token_id,
            "name": self.name,
            "tokenHint": self.token_hint,
            "scopes": self.scopes,
            "createdAtMs": self.created_at_ms,
            "createdBy": self.created_by,
            "createdByUsername": self.created_by_username,
            "expiresAtMs": self.expires_at_ms,
            "revokedAtMs": self.revoked_at_ms,
            "lastUsedAtMs": self.last_used_at_ms,
            "status": if self.revoked_at_ms.is_some() { "revoked" }
                else if self.expires_at_ms <= now_ms { "expired" }
                else { "active" },
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiTokenState {
    #[serde(default = "default_schema")]
    schema: u32,
    #[serde(default)]
    tokens: Vec<TokenRecord>,
}

fn default_schema() -> u32 {
    STATE_SCHEMA
}

impl Default for ApiTokenState {
    fn default() -> Self {
        Self {
            schema: STATE_SCHEMA,
            tokens: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct ApiTokenStore {
    path: PathBuf,
    state: ApiTokenState,
    disk_signature: Option<(u128, u64)>,
}

impl ApiTokenStore {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(STATE_REL);
        let state = read_state(&path);
        let disk_signature = file_signature(&path);
        Self {
            path,
            state,
            disk_signature,
        }
    }

    fn reload_if_changed(&mut self) {
        let signature = file_signature(&self.path);
        if signature != self.disk_signature {
            self.state = read_state(&self.path);
            self.disk_signature = signature;
        }
    }

    fn save(&mut self) {
        let Some(parent) = self.path.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        self.state.schema = STATE_SCHEMA;
        let Ok(body) = serde_json::to_vec(&self.state) else {
            return;
        };
        let tmp = self.path.with_extension("json.tmp");
        if fs::write(&tmp, &body).is_err() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if fs::rename(&tmp, &self.path).is_ok() {
            self.disk_signature = file_signature(&self.path);
        }
    }

    fn prune_inactive(&mut self, now_ms: u64) {
        // 活跃令牌受 MAX_TOKENS 限制；已撤销/过期记录另保留最近 MAX_TOKENS 条用于审计追溯。
        let inactive = self
            .state
            .tokens
            .iter()
            .filter(|token| !token.active(now_ms))
            .count();
        let mut remove_count = inactive.saturating_sub(MAX_TOKENS);
        if remove_count == 0 {
            return;
        }
        let mut indexes = Vec::new();
        for (index, token) in self.state.tokens.iter().enumerate() {
            if remove_count == 0 {
                break;
            }
            if !token.active(now_ms) {
                indexes.push(index);
                remove_count -= 1;
            }
        }
        for index in indexes.into_iter().rev() {
            self.state.tokens.remove(index);
        }
    }

    pub fn create(
        &mut self,
        name: &str,
        scopes: Vec<String>,
        expires_in_secs: u64,
        created_by: &str,
        created_by_username: &str,
        now_ms: u64,
    ) -> Result<(String, TokenRecord), &'static str> {
        let cleaned: String = name.chars().filter(|ch| !ch.is_control()).collect();
        let name = cleaned.trim();
        let char_count = name.chars().count();
        if char_count == 0 || char_count > MAX_NAME_CHARS {
            return Err("token.name");
        }
        if scopes.is_empty() || scopes.len() > TOKEN_SCOPES.len() {
            return Err("token.scope");
        }
        let mut unique = Vec::with_capacity(scopes.len());
        for scope in scopes {
            if !scope_known(&scope) || unique.contains(&scope) {
                return Err("token.scope");
            }
            unique.push(scope);
        }
        if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&expires_in_secs) {
            return Err("token.ttl");
        }
        self.prune_inactive(now_ms);
        if self
            .state
            .tokens
            .iter()
            .filter(|t| t.active(now_ms))
            .count()
            >= MAX_TOKENS
        {
            return Err("token.limit");
        }
        let mut random = [0u8; TOKEN_RANDOM_BYTES];
        OsRng.fill_bytes(&mut random);
        let token = format!("{TOKEN_PREFIX}{}", hex::encode(random));
        let token_hash = hash_token(&token);
        let token_hint = token_hash[token_hash.len() - 6..].to_string();
        let mut id_bytes = [0u8; 10];
        OsRng.fill_bytes(&mut id_bytes);
        let record = TokenRecord {
            token_id: format!("tok_{}", hex::encode(id_bytes)),
            name: name.to_string(),
            token_hash,
            token_hint,
            scopes: unique,
            created_at_ms: now_ms,
            created_by: created_by.to_string(),
            created_by_username: created_by_username.to_string(),
            expires_at_ms: now_ms.saturating_add(expires_in_secs.saturating_mul(1000)),
            revoked_at_ms: None,
            last_used_at_ms: None,
        };
        self.state.tokens.push(record.clone());
        self.save();
        Ok((token, record))
    }

    pub fn revoke(&mut self, token_id: &str, now_ms: u64) -> Option<TokenRecord> {
        for token in &mut self.state.tokens {
            if token.token_id == token_id {
                if token.revoked_at_ms.is_none() {
                    token.revoked_at_ms = Some(now_ms);
                    let record = token.clone();
                    self.save();
                    return Some(record);
                }
                return Some(token.clone());
            }
        }
        None
    }

    /// 按令牌原文查找并校验状态（不更新使用时间）。
    pub fn lookup(&self, token: &str, now_ms: u64) -> Result<TokenRecord, &'static str> {
        if !token.starts_with(TOKEN_PREFIX)
            || token.len() != TOKEN_PREFIX.len() + TOKEN_RANDOM_BYTES * 2
        {
            return Err("token.invalid");
        }
        let hash = hash_token(token);
        let Some(record) = self
            .state
            .tokens
            .iter()
            .find(|item| constant_time_eq(&item.token_hash, &hash))
            .cloned()
        else {
            return Err("token.invalid");
        };
        if record.revoked_at_ms.is_some() {
            return Err("token.revoked");
        }
        if record.expires_at_ms <= now_ms {
            return Err("token.expired");
        }
        Ok(record)
    }

    pub fn mark_used(&mut self, token_id: &str, now_ms: u64) {
        if let Some(entry) = self
            .state
            .tokens
            .iter_mut()
            .find(|item| item.token_id == token_id)
        {
            entry.last_used_at_ms = Some(now_ms);
            self.save();
        }
    }

    /// 校验 Bearer 令牌并更新 `lastUsedAtMs`。
    pub fn authenticate(&mut self, token: &str, now_ms: u64) -> Result<TokenRecord, &'static str> {
        let record = self.lookup(token, now_ms)?;
        self.mark_used(&record.token_id, now_ms);
        Ok(record)
    }

    pub fn find(&self, token_id: &str) -> Option<&TokenRecord> {
        self.state
            .tokens
            .iter()
            .find(|item| item.token_id == token_id)
    }

    pub fn list_view(&self, now_ms: u64) -> Vec<Value> {
        self.state
            .tokens
            .iter()
            .map(|token| token.view(now_ms))
            .collect()
    }
}

fn read_state(path: &Path) -> ApiTokenState {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_STATE_BYTES => fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ApiTokenState>(&bytes).ok())
            .filter(|state| state.schema == STATE_SCHEMA)
            .unwrap_or_default(),
        _ => ApiTokenState::default(),
    }
}

fn file_signature(path: &Path) -> Option<(u128, u64)> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((modified.as_nanos(), meta.len()))
}

pub fn load_store(data_dir: &Path) -> Arc<Mutex<ApiTokenStore>> {
    Arc::new(Mutex::new(ApiTokenStore::load(data_dir)))
}

pub fn lock_tokens(state: &PlatformWebState) -> Result<MutexGuard<'_, ApiTokenStore>, Response> {
    let mut guard = state.api_tokens.lock().map_err(|_| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "token.unavailable",
            "API Token 状态锁不可用",
        )
    })?;
    guard.reload_if_changed();
    Ok(guard)
}

pub fn now_ms() -> u64 {
    super::site_backup::now_unix_ms()
}

/* -------------------- 控制台管理接口（会话 + 实例管理员 + CSRF 由 protected_guard 强制） -------------------- */

pub fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route(
            "/api/console/integrations/tokens",
            get(tokens_view).post(token_create),
        )
        .route(
            "/api/console/integrations/tokens/{token_id}",
            delete(token_revoke),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateTokenBody {
    name: String,
    scopes: Vec<String>,
    expires_in_secs: u64,
}

async fn tokens_view(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let now = now_ms();
    let guard = match lock_tokens(&state) {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    Json(json!({
        "scopes": TOKEN_SCOPES.iter().map(|(id, desc)| json!({ "id": id, "description": desc })).collect::<Vec<_>>(),
        "tokens": guard.list_view(now),
        "limits": { "maxTokens": MAX_TOKENS, "minTtlSecs": MIN_TTL_SECS, "maxTtlSecs": MAX_TTL_SECS },
    }))
    .into_response()
}

async fn token_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let request: CreateTokenBody = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "token.shape",
                "请求体不是合法 JSON 或含未知/缺失字段",
            )
        }
    };
    let now = now_ms();
    let created = {
        let mut guard = match lock_tokens(&state) {
            Ok(guard) => guard,
            Err(response) => return response,
        };
        guard.create(
            &request.name,
            request.scopes.clone(),
            request.expires_in_secs,
            &session.account_id,
            &session.username,
            now,
        )
    };
    let (token, record) = match created {
        Ok(created) => created,
        Err(code) => {
            let message = match code {
                "token.name" => "令牌名称需为 1–60 个字符",
                "token.scope" => "作用域非法、重复或为空",
                "token.ttl" => "有效期须在 5 分钟至 365 天之间",
                "token.limit" => "活跃令牌数量已达上限",
                _ => "无法创建令牌",
            };
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "integration.token.create",
                    "failure",
                    Some(&request_ctx.request_id),
                    Some("api-token"),
                    None,
                    json!({ "reason": code, "scopes": request.scopes }),
                )
                .await;
            return json_error(StatusCode::BAD_REQUEST, code, message);
        }
    };
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "integration.token.create",
            "success",
            Some(&request_ctx.request_id),
            Some("api-token"),
            Some(&record.token_id),
            json!({
                "tokenId": record.token_id,
                "name": record.name,
                "scopes": record.scopes,
                "expiresAtMs": record.expires_at_ms,
            }),
        )
        .await;
    Json(json!({
        "ok": true,
        "token": token,
        "tokenNotice": "令牌只显示这一次，请立即保存到安全位置；服务端只保存哈希。",
        "record": record.view(now),
    }))
    .into_response()
}

async fn token_revoke(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(token_id): AxumPath<String>,
) -> Response {
    let now = now_ms();
    let revoked = {
        let mut guard = match lock_tokens(&state) {
            Ok(guard) => guard,
            Err(response) => return response,
        };
        guard.revoke(&token_id, now)
    };
    let outcome = if revoked.is_some() {
        "success"
    } else {
        "failure"
    };
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "integration.token.revoke",
            outcome,
            Some(&request_ctx.request_id),
            Some("api-token"),
            Some(&token_id),
            json!({
                "tokenId": token_id,
                "reason": if revoked.is_some() { Value::Null } else { json!("token.not-found") },
            }),
        )
        .await;
    if revoked.is_none() {
        return json_error(StatusCode::NOT_FOUND, "token.not-found", "令牌不存在");
    }
    Json(json!({ "ok": true, "tokenId": token_id, "revokedAtMs": now })).into_response()
}

/* -------------------- 集成 API Bearer 鉴权复用 -------------------- */

#[derive(Debug, Clone)]
pub struct TokenAuth {
    pub token_id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub account_id: String,
    pub username: String,
}

impl TokenAuth {
    pub fn allows(&self, scope: &str) -> bool {
        self.scopes.iter().any(|item| item == scope)
    }
}

/// 校验 `Authorization: Bearer hpat_*` 与所需作用域；不读会话 Cookie、不要求 CSRF。
/// 失败写 `integration.token.auth` 审计（不记录令牌原文）。
pub async fn authenticate_bearer(
    state: &PlatformWebState,
    headers: &HeaderMap,
    required_scope: &'static str,
) -> Result<TokenAuth, Response> {
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, rest)| rest.trim())
        .filter(|token| !token.is_empty());
    let Some(provided) = provided else {
        audit_auth_failure(state, None, "token.missing", required_scope, None).await;
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "token.required",
            "集成接口需要有效的 Bearer API Token",
        ));
    };
    let now = now_ms();
    let record = {
        let guard = match lock_tokens(state) {
            Ok(guard) => guard,
            Err(response) => return Err(response),
        };
        guard.lookup(provided, now)
    };
    let record = match record {
        Ok(record) => record,
        Err(code) => {
            audit_auth_failure(state, None, code, required_scope, None).await;
            return Err(json_error(
                StatusCode::UNAUTHORIZED,
                code,
                "API Token 无效、已过期或已撤销",
            ));
        }
    };
    match state.auth.account_active(&record.created_by).await {
        Ok(true) => {}
        Ok(false) => {
            audit_auth_failure(
                state,
                Some(&record.created_by),
                "token.account-disabled",
                required_scope,
                Some(&record.token_id),
            )
            .await;
            return Err(json_error(
                StatusCode::UNAUTHORIZED,
                "token.account-disabled",
                "令牌所属账号已停用",
            ));
        }
        Err(_) => {
            return Err(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "platform.unavailable",
                "平台服务暂不可用",
            ))
        }
    }
    let auth = TokenAuth {
        token_id: record.token_id.clone(),
        name: record.name.clone(),
        scopes: record.scopes.clone(),
        account_id: record.created_by.clone(),
        username: record.created_by_username.clone(),
    };
    if !auth.allows(required_scope) {
        state
            .auth
            .record_instance_audit(
                Some(&record.created_by),
                "service",
                "integration.token.auth",
                "failure",
                None,
                Some("api-token"),
                Some(&record.token_id),
                json!({
                    "reason": "token.scope",
                    "requiredScope": required_scope,
                    "tokenId": record.token_id,
                }),
            )
            .await;
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "token.scope",
            "当前令牌缺少所需作用域",
        ));
    }
    if let Ok(mut guard) = lock_tokens(state) {
        guard.mark_used(&record.token_id, now);
    }
    state
        .auth
        .record_instance_audit(
            Some(&record.created_by),
            "service",
            "integration.token.auth",
            "success",
            None,
            Some("api-token"),
            Some(&record.token_id),
            json!({
                "requiredScope": required_scope,
                "tokenId": record.token_id,
            }),
        )
        .await;
    Ok(auth)
}

async fn audit_auth_failure(
    state: &PlatformWebState,
    actor_id: Option<&str>,
    reason: &'static str,
    required_scope: &'static str,
    token_id: Option<&str>,
) {
    state
        .auth
        .record_instance_audit(
            actor_id,
            "service",
            "integration.token.auth",
            "failure",
            None,
            Some("api-token"),
            token_id,
            json!({ "reason": reason, "requiredScope": required_scope }),
        )
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn token_create_hash_only_authenticate_expiry_and_revoke() {
        let tmp = tempdir().unwrap();
        let mut store = ApiTokenStore::load(tmp.path());
        let (token, record) = store
            .create(
                "CI 集成",
                vec!["events.read".into(), "webhooks.read".into()],
                3600,
                "acc-1",
                "owner",
                1000,
            )
            .unwrap();
        assert!(token.starts_with(TOKEN_PREFIX));
        assert_ne!(store.state.tokens[0].token_hash, token);
        assert_eq!(store.state.tokens[0].token_hash, hash_token(&token));
        assert!(!fs::read_to_string(tmp.path().join(STATE_REL))
            .unwrap()
            .contains(&token));
        assert_eq!(
            store.authenticate(&token, 1001).unwrap().token_id,
            record.token_id
        );
        assert_eq!(
            store.authenticate("hpat_bad", 1001).unwrap_err(),
            "token.invalid"
        );
        assert_eq!(
            store
                .authenticate(&token, record.expires_at_ms)
                .unwrap_err(),
            "token.expired"
        );
        store.revoke(&record.token_id, 2000).unwrap();
        assert_eq!(
            store.authenticate(&token, 2001).unwrap_err(),
            "token.revoked"
        );
        assert_eq!(store.list_view(2001)[0]["status"], "revoked");
    }

    #[test]
    fn token_validation_rejects_bad_names_scopes_and_ttl() {
        let tmp = tempdir().unwrap();
        let mut store = ApiTokenStore::load(tmp.path());
        assert_eq!(
            store
                .create("  ", vec!["events.read".into()], 3600, "a", "u", 1)
                .unwrap_err(),
            "token.name"
        );
        assert_eq!(
            store
                .create("ok", vec!["admin.all".into()], 3600, "a", "u", 1)
                .unwrap_err(),
            "token.scope"
        );
        assert_eq!(
            store
                .create(
                    "ok",
                    vec!["events.read".into(), "events.read".into()],
                    3600,
                    "a",
                    "u",
                    1
                )
                .unwrap_err(),
            "token.scope"
        );
        assert_eq!(
            store.create("ok", vec![], 3600, "a", "u", 1).unwrap_err(),
            "token.scope"
        );
        assert_eq!(
            store
                .create("ok", vec!["events.read".into()], 60, "a", "u", 1)
                .unwrap_err(),
            "token.ttl"
        );
        assert_eq!(
            store
                .create(
                    "ok",
                    vec!["events.read".into()],
                    MAX_TTL_SECS + 1,
                    "a",
                    "u",
                    1
                )
                .unwrap_err(),
            "token.ttl"
        );
    }

    #[test]
    fn token_active_limit_and_inactive_history_are_bounded() {
        let tmp = tempdir().unwrap();
        let mut store = ApiTokenStore::load(tmp.path());
        let mut ids = Vec::new();
        for index in 0..MAX_TOKENS {
            let (_, record) = store
                .create(
                    &format!("token-{index}"),
                    vec!["events.read".into()],
                    3600,
                    "acc",
                    "admin",
                    1000,
                )
                .unwrap();
            ids.push(record.token_id);
        }
        assert_eq!(
            store
                .create(
                    "overflow",
                    vec!["events.read".into()],
                    3600,
                    "acc",
                    "admin",
                    1100
                )
                .unwrap_err(),
            "token.limit"
        );
        // Revoked records no longer count toward the active limit but stay visible.
        store.revoke(&ids[0], 1100);
        let (_, fresh) = store
            .create(
                "replacement",
                vec!["events.read".into()],
                3600,
                "acc",
                "admin",
                1200,
            )
            .unwrap();
        assert_eq!(
            store
                .list_view(1200)
                .iter()
                .filter(|view| view["status"] == "active")
                .count(),
            MAX_TOKENS
        );
        assert_eq!(fresh.view(1200)["status"], "active");
        assert_eq!(
            store
                .create(
                    "overflow-again",
                    vec!["events.read".into()],
                    3600,
                    "acc",
                    "admin",
                    1300
                )
                .unwrap_err(),
            "token.limit"
        );
        // After expiry all records are inactive; pruning keeps at most MAX_TOKENS history rows.
        for index in 0..MAX_TOKENS {
            store
                .create(
                    &format!("later-{index}"),
                    vec!["events.read".into()],
                    3600,
                    "acc",
                    "admin",
                    10_000_000,
                )
                .unwrap();
        }
        assert!(store.state.tokens.len() <= MAX_TOKENS * 2);
        assert_eq!(
            store
                .list_view(10_000_001)
                .iter()
                .filter(|view| view["status"] == "active")
                .count(),
            MAX_TOKENS
        );
    }

    #[test]
    fn token_store_reloads_external_changes_and_updates_last_used() {
        let tmp = tempdir().unwrap();
        let mut store = ApiTokenStore::load(tmp.path());
        let (token, record) = store
            .create(
                "reload",
                vec!["tokens.read".into()],
                3600,
                "acc",
                "admin",
                1000,
            )
            .unwrap();
        let mut second = ApiTokenStore::load(tmp.path());
        second.authenticate(&token, 1500).unwrap();
        assert_eq!(store.find(&record.token_id).unwrap().last_used_at_ms, None);
        store.reload_if_changed();
        assert_eq!(
            store.find(&record.token_id).unwrap().last_used_at_ms,
            Some(1500)
        );
    }
}
