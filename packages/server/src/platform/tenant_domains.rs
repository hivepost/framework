//! 租户自定义域申请单（v1）：成员申请 + DNS TXT 所有权验证 + 实例管理员审批后写入 `config/routes.json`。
//!
//! - 成员（`/api/account/domain-requests`）：创建申请（返回一次性 DNS TXT 指引）、查询本人申请列表、
//!   触发 DNS TXT 验证（真实 DNS 查询，命中即 `verified`）、删除 `pending`/`verified` 申请；
//! - 实例管理员（`/api/console/routing/domain-requests`）：列出申请、批准 `verified` 申请
//!   （复用路由控制台同一写盘/热加载流程，把精确绑定 `{ host, pathPrefix: "/", surface: "space",
//!   canonical: true, handle }` 写入 `config/routes.json`）、拒绝申请（可带原因）；
//! - `token` 明文只在创建响应出现一次，库中只存 SHA-256 哈希；验证时对 DNS TXT 候选值哈希后与库中
//!   哈希做常量时间比较；任何列表/验证/审批响应与审计都不回显 token 或其哈希；
//! - 验证通过不会自动生效，必须管理员批准；不新增 DB 解析层，不改 `RoutingTable::resolve` 语义。
//! - DNS 解析默认走系统解析器（`hickory-resolver`），可用 `HIVEPOST_DNS_RESOLVER=<ip:port>` 覆盖
//!   （仅用于自托管内网 DNS / 集成测试），解析失败/超时一律按未通过处理（fail-closed）。

use super::auth::PlatformSession;
use super::db::{begin_scoped_tx, DbScope};
use super::logging::RequestContext;
use super::routing::{self, BindingView, RoutingSource, RoutingTable};
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 可选 DNS 解析器覆盖（`<ip>:<port>`，仅 UDP；未设置时使用系统解析器配置）。
pub const DNS_RESOLVER_ENV: &str = "HIVEPOST_DNS_RESOLVER";
/// 每账号最多活跃（`pending`/`verified`/`approved`）申请数。
pub const MAX_ACTIVE_DOMAIN_REQUESTS: i64 = 5;
/// 每账号每 60 秒最多触发 verify 次数。
const VERIFY_RATE_LIMIT: usize = 10;
const VERIFY_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_DECISION_REASON_CHARS: usize = 500;
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_QUERY_ATTEMPTS: usize = 2;
const DNS_HARD_TIMEOUT: Duration = Duration::from_secs(12);

const REQUEST_COLUMNS: &str = "id, account_id, handle, host, status, token_hash, \
    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint, \
    (EXTRACT(EPOCH FROM verified_at) * 1000)::bigint, \
    (EXTRACT(EPOCH FROM decided_at) * 1000)::bigint, decision_reason";
const ACTIVE_STATUSES_SQL: &str = "'pending','verified','approved'";

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route(
            "/api/account/domain-requests",
            get(list_member_requests).post(create_member_request),
        )
        .route(
            "/api/account/domain-requests/{id}/verify",
            post(verify_member_request),
        )
        .route(
            "/api/account/domain-requests/{id}",
            delete(cancel_member_request),
        )
        .route(
            "/api/console/routing/domain-requests",
            get(list_admin_requests),
        )
        .route(
            "/api/console/routing/domain-requests/{id}/approve",
            post(approve_admin_request),
        )
        .route(
            "/api/console/routing/domain-requests/{id}/reject",
            post(reject_admin_request),
        )
}

#[derive(Debug, Clone)]
struct DomainRequestRow {
    id: String,
    account_id: String,
    handle: String,
    host: String,
    status: String,
    token_hash: String,
    created_at_ms: i64,
    verified_at_ms: Option<i64>,
    decided_at_ms: Option<i64>,
    decision_reason: Option<String>,
}

impl DomainRequestRow {
    fn from_row(row: &tokio_postgres::Row) -> Self {
        Self {
            id: row.get(0),
            account_id: row.get(1),
            handle: row.get(2),
            host: row.get(3),
            status: row.get(4),
            token_hash: row.get(5),
            created_at_ms: row.get::<_, Option<i64>>(6).unwrap_or(0),
            verified_at_ms: row.get(7),
            decided_at_ms: row.get(8),
            decision_reason: row.get(9),
        }
    }

    fn to_member_json(&self) -> Value {
        let mut item = json!({
            "id": self.id,
            "host": self.host,
            "status": self.status,
            "handle": self.handle,
            "createdAtMs": self.created_at_ms.max(0) as u64,
            "verifiedAtMs": self.verified_at_ms.map(|value| value.max(0) as u64),
            "decidedAtMs": self.decided_at_ms.map(|value| value.max(0) as u64),
            "decisionReason": self.decision_reason,
        });
        if matches!(self.status.as_str(), "pending" | "verified") {
            item["record"] = json!({
                "type": "TXT",
                "name": format!("_hivepost.{}", self.host),
            });
        }
        item
    }

    fn admin_json(&self, username: &str) -> Value {
        json!({
            "id": self.id,
            "host": self.host,
            "handle": self.handle,
            "accountId": self.account_id,
            "username": username,
            "status": self.status,
            "createdAtMs": self.created_at_ms.max(0) as u64,
            "verifiedAtMs": self.verified_at_ms.map(|value| value.max(0) as u64),
            "decidedAtMs": self.decided_at_ms.map(|value| value.max(0) as u64),
            "decisionReason": self.decision_reason,
        })
    }
}

fn json_no_store(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn api_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    let mut response = json_error(status, code, message);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn parse_json_body<T: DeserializeOwned>(body: &[u8], code: &'static str) -> Result<T, Response> {
    serde_json::from_slice(body).map_err(|_| {
        api_error(
            StatusCode::BAD_REQUEST,
            code,
            "请求体不是合法 JSON 或含未知字段",
        )
    })
}

fn sha256_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    hex::encode(digest)
}

fn random_hex(bytes: usize) -> String {
    use rand::rngs::OsRng;
    use rand::RngCore;
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

fn request_select_sql() -> String {
    format!("SELECT {REQUEST_COLUMNS} FROM hivepost_platform.tenant_domain_requests")
}

fn normalize_decision_reason(raw: Option<&str>) -> Result<Option<String>, Response> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() > MAX_DECISION_REASON_CHARS {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "tenant-domain.reason",
            "拒绝原因不能超过 500 个字符",
        ));
    }
    Ok(if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    })
}

#[allow(clippy::too_many_arguments)]
async fn record_domain_audit(
    state: &PlatformWebState,
    actor_id: &str,
    action: &'static str,
    outcome: &'static str,
    request_ctx: &RequestContext,
    target_id: &str,
    detail: Value,
) {
    state
        .auth
        .record_instance_audit(
            Some(actor_id),
            "account",
            action,
            outcome,
            Some(&request_ctx.request_id),
            Some("tenant_domain"),
            Some(target_id),
            detail,
        )
        .await;
}

// -------------------- 成员 API --------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateDomainRequest {
    host: String,
}

enum CreateOutcome {
    Created(Box<DomainRequestRow>),
    HandleRequired,
    Quota,
    Conflict,
}

async fn list_member_requests(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let account_id = session.account_id.clone();
    let result = state
        .db
        .run(move |client| {
            let account_id = account_id.clone();
            Box::pin(async move {
                let sql = format!(
                    "{} WHERE account_id = $1 ORDER BY created_at DESC, id DESC",
                    request_select_sql()
                );
                let rows = client.query(&sql, &[&account_id]).await?;
                Ok(rows
                    .iter()
                    .map(DomainRequestRow::from_row)
                    .collect::<Vec<_>>())
            })
        })
        .await;
    match result {
        Ok(rows) => {
            let requests: Vec<Value> = rows.iter().map(DomainRequestRow::to_member_json).collect();
            json_no_store(StatusCode::OK, json!({ "requests": requests }))
        }
        Err(_) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant-domain.db",
            "读取自定义域申请失败",
        ),
    }
}

async fn create_member_request(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let request: CreateDomainRequest = match parse_json_body(&body, "tenant-domain.invalid") {
        Ok(request) => request,
        Err(response) => return response,
    };
    let host = match routing::normalize_domain_request_host(&request.host) {
        Ok(host) => host,
        Err(message) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "tenant-domain.host-invalid",
                message,
            )
        }
    };
    if state.routing.current().domain_request_host_conflicts(&host) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "tenant-domain.host-invalid",
            "该域名与站点规范主域名、保留子域或现有路由绑定冲突",
        );
    }
    let request_id = random_hex(16);
    let token = random_hex(32);
    let token_hash = sha256_hex(&token);
    let account_id = session.account_id.clone();
    let host_for_db = host.clone();
    let id_for_db = request_id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let account_id = account_id.clone();
            let host = host_for_db.clone();
            let id = id_for_db.clone();
            let token_hash = token_hash.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let account_lock = format!("hivepost:tenant-domain-account:{account_id}");
                tx.query_one(
                    "SELECT pg_advisory_xact_lock(hashtext($1)::bigint)",
                    &[&account_lock],
                )
                .await?;
                let account = tx
                    .query_opt(
                        "SELECT COALESCE(public_handle, username), status
                         FROM hivepost_platform.accounts WHERE id = $1",
                        &[&account_id],
                    )
                    .await?;
                let Some(account) = account else {
                    return Ok(CreateOutcome::HandleRequired);
                };
                let handle_raw: String = account.get(0);
                let status: String = account.get(1);
                let handle = handle_raw.trim().to_ascii_lowercase();
                if status != "active" || !routing::valid_tenant_handle(&handle) {
                    return Ok(CreateOutcome::HandleRequired);
                }
                let quota_sql = format!(
                    "SELECT count(*)::bigint FROM hivepost_platform.tenant_domain_requests
                     WHERE account_id = $1 AND status IN ({ACTIVE_STATUSES_SQL})"
                );
                let active: i64 = tx.query_one(&quota_sql, &[&account_id]).await?.get(0);
                if active >= MAX_ACTIVE_DOMAIN_REQUESTS {
                    return Ok(CreateOutcome::Quota);
                }
                let host_lock = format!("hivepost:tenant-domain-host:{host}");
                tx.query_one(
                    "SELECT pg_advisory_xact_lock(hashtext($1)::bigint)",
                    &[&host_lock],
                )
                .await?;
                let conflict_sql = format!(
                    "SELECT id FROM hivepost_platform.tenant_domain_requests
                     WHERE host = $1 AND status IN ({ACTIVE_STATUSES_SQL}) LIMIT 1"
                );
                if tx.query_opt(&conflict_sql, &[&host]).await?.is_some() {
                    return Ok(CreateOutcome::Conflict);
                }
                let insert_sql = format!(
                    "INSERT INTO hivepost_platform.tenant_domain_requests
                       (id, account_id, handle, host, status, token_hash)
                     VALUES ($1, $2, $3, $4, 'pending', $5)
                     RETURNING {REQUEST_COLUMNS}"
                );
                let row = tx
                    .query_one(
                        &insert_sql,
                        &[&id, &account_id, &handle, &host, &token_hash],
                    )
                    .await?;
                tx.commit().await?;
                Ok(CreateOutcome::Created(Box::new(
                    DomainRequestRow::from_row(&row),
                )))
            })
        })
        .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tenant-domain.db",
                "创建自定义域申请失败",
            )
        }
    };
    match outcome {
        CreateOutcome::Created(row) => {
            record_domain_audit(
                &state,
                &session.account_id,
                "tenant.domain.request",
                "success",
                &request_ctx,
                &row.id,
                json!({
                    "accountId": &session.account_id,
                    "host": &row.host,
                    "requestId": &row.id,
                }),
            )
            .await;
            json_no_store(
                StatusCode::CREATED,
                json!({
                    "request": row.to_member_json(),
                    "dnsRecord": {
                        "type": "TXT",
                        "name": format!("_hivepost.{}", row.host),
                        "value": token,
                    },
                }),
            )
        }
        CreateOutcome::HandleRequired => api_error(
            StatusCode::CONFLICT,
            "tenant-domain.handle-required",
            "当前公开 handle 不能作为租户/自定义域映射（需 3–32 位小写字母/数字/连字符且非保留字），请先在账户设置修改公开 handle",
        ),
        CreateOutcome::Quota => api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "tenant-domain.quota",
            "每个账号最多保留 5 条进行中或已通过的自定义域申请",
        ),
        CreateOutcome::Conflict => api_error(
            StatusCode::CONFLICT,
            "tenant-domain.conflict",
            "该域名已有进行中或已通过的自定义域申请",
        ),
    }
}

fn verify_rate_allow(account_id: &str) -> bool {
    static WINDOWS: OnceLock<Mutex<HashMap<String, VecDeque<Instant>>>> = OnceLock::new();
    let windows = WINDOWS.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut guard) = windows.lock() else {
        return false;
    };
    let now = Instant::now();
    let entry = guard.entry(account_id.to_string()).or_default();
    while entry
        .front()
        .is_some_and(|seen| now.duration_since(*seen) >= VERIFY_RATE_WINDOW)
    {
        entry.pop_front();
    }
    if entry.len() >= VERIFY_RATE_LIMIT {
        return false;
    }
    entry.push_back(now);
    guard.retain(|_, queue| {
        queue
            .back()
            .is_some_and(|seen| now.duration_since(*seen) < VERIFY_RATE_WINDOW)
    });
    true
}

async fn load_member_request(
    state: &PlatformWebState,
    id: &str,
    account_id: &str,
) -> Result<Option<DomainRequestRow>, ()> {
    let id = id.to_string();
    let account_id = account_id.to_string();
    let sql = format!("{} WHERE id = $1 AND account_id = $2", request_select_sql());
    state
        .db
        .run(move |client| {
            let id = id.clone();
            let account_id = account_id.clone();
            let sql = sql.clone();
            Box::pin(async move {
                let row = client.query_opt(&sql, &[&id, &account_id]).await?;
                Ok(row.as_ref().map(DomainRequestRow::from_row))
            })
        })
        .await
        .map_err(|_| ())
}

async fn verify_member_request(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let row = match load_member_request(&state, &id, &session.account_id).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "tenant-domain.not-found",
                "自定义域申请不存在",
            )
        }
        Err(()) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tenant-domain.db",
                "读取自定义域申请失败",
            )
        }
    };
    if row.status == "verified" {
        return json_no_store(StatusCode::OK, json!({ "request": row.to_member_json() }));
    }
    if row.status != "pending" {
        return api_error(
            StatusCode::CONFLICT,
            "tenant-domain.invalid-state",
            "当前状态的申请不能执行 DNS 验证",
        );
    }
    if !verify_rate_allow(&session.account_id) {
        record_domain_audit(
            &state,
            &session.account_id,
            "tenant.domain.verify",
            "failure",
            &request_ctx,
            &row.id,
            json!({
                "accountId": &session.account_id,
                "host": &row.host,
                "requestId": &row.id,
                "reason": "rate-limit",
            }),
        )
        .await;
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "tenant-domain.rate-limit",
            "验证请求过于频繁，请稍后再试（每 60 秒最多 10 次）",
        );
    }
    let matched = dns_txt_matches(&row.host, &row.token_hash).await;
    if !matched {
        record_domain_audit(
            &state,
            &session.account_id,
            "tenant.domain.verify",
            "failure",
            &request_ctx,
            &row.id,
            json!({
                "accountId": &session.account_id,
                "host": &row.host,
                "requestId": &row.id,
                "reason": "failed",
            }),
        )
        .await;
        return api_error(
            StatusCode::CONFLICT,
            "tenant-domain.verify-pending",
            format!(
                "尚未在 DNS 中找到匹配的 TXT 记录；请确认已添加 _hivepost.{} 并等待解析生效后重试",
                row.host
            ),
        );
    }
    let id_for_db = row.id.clone();
    let account_id = session.account_id.clone();
    let updated = state
        .db
        .run(move |client| {
            let id = id_for_db.clone();
            let account_id = account_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let sql = format!(
                    "UPDATE hivepost_platform.tenant_domain_requests
                     SET status = 'verified', verified_at = now()
                     WHERE id = $1 AND account_id = $2 AND status = 'pending'
                     RETURNING {REQUEST_COLUMNS}"
                );
                let row = tx.query_opt(&sql, &[&id, &account_id]).await?;
                tx.commit().await?;
                Ok(row.as_ref().map(DomainRequestRow::from_row))
            })
        })
        .await;
    let row = match updated {
        Ok(Some(row)) => row,
        Ok(None) => match load_member_request(&state, &row.id, &session.account_id).await {
            Ok(Some(current)) => current,
            _ => {
                return api_error(
                    StatusCode::NOT_FOUND,
                    "tenant-domain.not-found",
                    "自定义域申请不存在",
                )
            }
        },
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tenant-domain.db",
                "更新自定义域申请失败",
            )
        }
    };
    if row.status == "verified" {
        record_domain_audit(
            &state,
            &session.account_id,
            "tenant.domain.verify",
            "success",
            &request_ctx,
            &row.id,
            json!({
                "accountId": &session.account_id,
                "host": &row.host,
                "requestId": &row.id,
                "reason": "matched",
            }),
        )
        .await;
        json_no_store(StatusCode::OK, json!({ "request": row.to_member_json() }))
    } else {
        api_error(
            StatusCode::CONFLICT,
            "tenant-domain.invalid-state",
            "当前状态的申请不能执行 DNS 验证",
        )
    }
}

enum CancelOutcome {
    Deleted { host: String },
    NotFound,
    NotCancellable,
}

async fn cancel_member_request(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let account_id = session.account_id.clone();
    let id_for_db = id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let id = id_for_db.clone();
            let account_id = account_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let deleted = tx
                    .query_opt(
                        "DELETE FROM hivepost_platform.tenant_domain_requests
                         WHERE id = $1 AND account_id = $2 AND status IN ('pending','verified')
                         RETURNING host",
                        &[&id, &account_id],
                    )
                    .await?;
                if let Some(row) = deleted {
                    let host: String = row.get(0);
                    tx.commit().await?;
                    return Ok(CancelOutcome::Deleted { host });
                }
                let exists = tx
                    .query_opt(
                        "SELECT status FROM hivepost_platform.tenant_domain_requests
                         WHERE id = $1 AND account_id = $2",
                        &[&id, &account_id],
                    )
                    .await?;
                tx.commit().await?;
                Ok(match exists {
                    Some(_) => CancelOutcome::NotCancellable,
                    None => CancelOutcome::NotFound,
                })
            })
        })
        .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tenant-domain.db",
                "取消自定义域申请失败",
            )
        }
    };
    match outcome {
        CancelOutcome::Deleted { host } => {
            record_domain_audit(
                &state,
                &session.account_id,
                "tenant.domain.cancel",
                "success",
                &request_ctx,
                &id,
                json!({
                    "accountId": &session.account_id,
                    "host": &host,
                    "requestId": &id,
                }),
            )
            .await;
            json_no_store(StatusCode::OK, json!({ "ok": true }))
        }
        CancelOutcome::NotFound => api_error(
            StatusCode::NOT_FOUND,
            "tenant-domain.not-found",
            "自定义域申请不存在",
        ),
        CancelOutcome::NotCancellable => api_error(
            StatusCode::CONFLICT,
            "tenant-domain.not-cancellable",
            "已批准或已拒绝的申请不可取消",
        ),
    }
}

// -------------------- 实例管理员 API --------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminListQuery {
    #[serde(default)]
    status: Option<String>,
}

fn require_admin(session: &PlatformSession) -> Result<(), Response> {
    if session.instance_admin {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可管理自定义域申请",
        ))
    }
}

async fn list_admin_requests(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Query(query): Query<AdminListQuery>,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let active_only = match filter {
        None => true,
        Some(value) if value.eq_ignore_ascii_case("active") => true,
        Some(value) if value.eq_ignore_ascii_case("all") => false,
        Some(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "tenant-domain.query",
                "status 参数仅支持 all（默认仅列出 pending/verified）",
            )
        }
    };
    let result = state
        .db
        .run(move |client| {
            Box::pin(async move {
                let where_sql = if active_only {
                    "WHERE r.status IN ('pending','verified')"
                } else {
                    ""
                };
                let sql = format!(
                    "SELECT r.id, r.host, r.handle, r.account_id, a.username, r.status,
                            (EXTRACT(EPOCH FROM r.created_at) * 1000)::bigint,
                            (EXTRACT(EPOCH FROM r.verified_at) * 1000)::bigint,
                            (EXTRACT(EPOCH FROM r.decided_at) * 1000)::bigint,
                            r.decision_reason
                     FROM hivepost_platform.tenant_domain_requests r
                     JOIN hivepost_platform.accounts a ON a.id = r.account_id
                     {where_sql}
                     ORDER BY r.created_at DESC, r.id DESC"
                );
                let rows = client.query(&sql, &[]).await?;
                Ok(rows)
            })
        })
        .await;
    match result {
        Ok(rows) => {
            let requests: Vec<Value> = rows
                .iter()
                .map(|row| {
                    let request = DomainRequestRow::from_row_admin_columns(row, 0);
                    let username: String = row.get(4);
                    request.admin_json(&username)
                })
                .collect();
            json_no_store(StatusCode::OK, json!({ "requests": requests }))
        }
        Err(_) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant-domain.db",
            "读取自定义域申请失败",
        ),
    }
}

impl DomainRequestRow {
    /// 管理员列表查询列顺序：id, host, handle, account_id, username, status, created, verified, decided, reason。
    fn from_row_admin_columns(row: &tokio_postgres::Row, offset: usize) -> Self {
        Self {
            id: row.get(offset),
            account_id: row.get(offset + 3),
            handle: row.get(offset + 2),
            host: row.get(offset + 1),
            status: row.get(offset + 5),
            token_hash: String::new(),
            created_at_ms: row.get::<_, Option<i64>>(offset + 6).unwrap_or(0),
            verified_at_ms: row.get(offset + 7),
            decided_at_ms: row.get(offset + 8),
            decision_reason: row.get(offset + 9),
        }
    }
}

enum ApproveOutcome {
    NotFound,
    NotVerified,
    InvalidState,
    EnvConflict,
    NotConfigured,
    PrimaryRequired,
    HandleInvalid,
    HostConflict,
    WriteFailed,
    Approved {
        request: Box<DomainRequestRow>,
        binding_id: String,
        dangers: Vec<&'static str>,
        old_view: Box<routing::RoutingTableView>,
        new_view: Box<routing::RoutingTableView>,
    },
}

async fn approve_admin_request(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let admin_id = session.account_id.clone();
    let state_for_db = state.clone();
    let outcome = state
        .db
        .run(move |client| {
            let id = id.clone();
            let admin_id = admin_id.clone();
            let state_for_db = state_for_db.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let select_sql = format!("{} WHERE id = $1 FOR UPDATE", request_select_sql());
                let Some(row) = tx.query_opt(&select_sql, &[&id]).await? else {
                    return Ok(ApproveOutcome::NotFound);
                };
                let mut current = DomainRequestRow::from_row(&row);
                match current.status.as_str() {
                    "pending" => return Ok(ApproveOutcome::NotVerified),
                    "verified" => {}
                    _ => return Ok(ApproveOutcome::InvalidState),
                }
                let routing_store = state_for_db.routing.clone();
                if routing_store.env_locked() {
                    return Ok(ApproveOutcome::EnvConflict);
                }
                if routing_store.source() != RoutingSource::RoutesFile {
                    return Ok(ApproveOutcome::NotConfigured);
                }
                let table = routing_store.current();
                if table.primary_authority().is_none() {
                    return Ok(ApproveOutcome::PrimaryRequired);
                }
                let account = tx
                    .query_opt(
                        "SELECT status, COALESCE(public_handle, username)
                         FROM hivepost_platform.accounts WHERE id = $1",
                        &[&current.account_id],
                    )
                    .await?;
                let Some(account) = account else {
                    return Ok(ApproveOutcome::HandleInvalid);
                };
                let account_status: String = account.get(0);
                let handle_raw: String = account.get(1);
                let handle = handle_raw.trim().to_ascii_lowercase();
                if account_status != "active" || !routing::valid_tenant_handle(&handle) {
                    return Ok(ApproveOutcome::HandleInvalid);
                }
                if table.domain_request_host_conflicts(&current.host) {
                    return Ok(ApproveOutcome::HostConflict);
                }
                let binding_id = format!("tenant-domain-{}", current.id);
                let mut view = table.to_view();
                if view.bindings.iter().any(|binding| binding.id == binding_id) {
                    return Ok(ApproveOutcome::HostConflict);
                }
                view.bindings.push(BindingView {
                    id: binding_id.clone(),
                    host: current.host.clone(),
                    path_prefix: "/".to_string(),
                    surface: "space".to_string(),
                    canonical: true,
                    session_scope: "host-only".to_string(),
                    handle: Some(handle.clone()),
                });
                let raw = match serde_json::to_string_pretty(&view) {
                    Ok(raw) => raw,
                    Err(_) => return Ok(ApproveOutcome::HostConflict),
                };
                let next_table = match RoutingTable::from_json(&raw) {
                    Ok(next) => next,
                    Err(_) => return Ok(ApproveOutcome::HostConflict),
                };
                let dangers = table.dangerous_changes(&next_table);
                if super::routing_console::write_routing_table(&state_for_db, &next_table).is_err()
                {
                    return Ok(ApproveOutcome::WriteFailed);
                }
                let update_sql = format!(
                    "UPDATE hivepost_platform.tenant_domain_requests
                     SET status = 'approved', verified_at = COALESCE(verified_at, now()),
                         decided_at = now(), decided_by = $2, decision_reason = NULL, handle = $3
                     WHERE id = $1 AND status = 'verified'
                     RETURNING {REQUEST_COLUMNS}"
                );
                let updated = tx
                    .query_opt(&update_sql, &[&current.id, &admin_id, &handle])
                    .await?;
                let Some(updated) = updated else {
                    return Ok(ApproveOutcome::InvalidState);
                };
                tx.commit().await?;
                current = DomainRequestRow::from_row(&updated);
                let old_view = table.to_view();
                let new_view = next_table.to_view();
                Ok(ApproveOutcome::Approved {
                    request: Box::new(current),
                    binding_id,
                    dangers,
                    old_view: Box::new(old_view),
                    new_view: Box::new(new_view),
                })
            })
        })
        .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tenant-domain.db",
                "审批自定义域申请失败",
            )
        }
    };
    match outcome {
        ApproveOutcome::NotFound => api_error(
            StatusCode::NOT_FOUND,
            "tenant-domain.not-found",
            "自定义域申请不存在",
        ),
        ApproveOutcome::NotVerified => api_error(
            StatusCode::CONFLICT,
            "tenant-domain.not-verified",
            "申请尚未完成 DNS TXT 验证，不能批准",
        ),
        ApproveOutcome::InvalidState => api_error(
            StatusCode::CONFLICT,
            "tenant-domain.invalid-state",
            "仅 verified 状态的申请可批准（已批准或已拒绝的申请不可重复处理）",
        ),
        ApproveOutcome::EnvConflict => api_error(
            StatusCode::CONFLICT,
            "routing.env-conflict",
            format!(
                "已配置环境变量 {}，与 config/routes.json 互斥；请先移除该环境变量再审批",
                routing::BASE_DOMAIN_ENV
            ),
        ),
        ApproveOutcome::NotConfigured => api_error(
            StatusCode::CONFLICT,
            "routing.not-configured",
            "当前使用内置默认路由（未落盘 config/routes.json）；请先在「系统 → 路由与域名」保存一次配置再审批",
        ),
        ApproveOutcome::PrimaryRequired => api_error(
            StatusCode::CONFLICT,
            "routing.primary-required",
            "当前路由绑定表未声明规范主域名 primaryHost；请先在「系统 → 路由与域名」设置 primaryHost",
        ),
        ApproveOutcome::HandleInvalid => api_error(
            StatusCode::CONFLICT,
            "tenant-domain.handle-invalid",
            "申请人账号已停用或其当前公开 handle 不能作为租户/自定义域映射",
        ),
        ApproveOutcome::HostConflict => api_error(
            StatusCode::CONFLICT,
            "tenant-domain.host-conflict",
            "该域名与现有路由绑定冲突，审批未生效（未修改 config/routes.json 与申请状态）",
        ),
        ApproveOutcome::WriteFailed => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "routing.io",
            "写入 config/routes.json 失败",
        ),
        ApproveOutcome::Approved {
            request,
            binding_id,
            dangers,
            old_view,
            new_view,
        } => {
            let mut extra = Map::new();
            extra.insert("via".to_string(), json!("tenant-domain-approval"));
            extra.insert("tenantDomainRequestId".to_string(), json!(request.id));
            super::routing_console::record_routing_change_audit(
                &state,
                &session,
                &request_ctx,
                &old_view,
                &new_view,
                &dangers,
                true,
                Some(extra),
            )
            .await;
            record_domain_audit(
                &state,
                &session.account_id,
                "tenant.domain.approve",
                "success",
                &request_ctx,
                &request.id,
                json!({
                    "accountId": &request.account_id,
                    "host": &request.host,
                    "handle": &request.handle,
                    "requestId": &request.id,
                    "bindingId": &binding_id,
                }),
            )
            .await;
            json_no_store(
                StatusCode::OK,
                json!({
                    "request": request.to_member_json(),
                    "bindingId": binding_id,
                    "routing": super::routing_console::routing_view(&state),
                }),
            )
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RejectDomainRequest {
    #[serde(default)]
    reason: Option<String>,
}

async fn reject_admin_request(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    let request = if body.is_empty() {
        RejectDomainRequest::default()
    } else {
        match parse_json_body::<RejectDomainRequest>(&body, "tenant-domain.invalid") {
            Ok(request) => request,
            Err(response) => return response,
        }
    };
    let reason = match normalize_decision_reason(request.reason.as_deref()) {
        Ok(reason) => reason,
        Err(response) => return response,
    };
    let admin_id = session.account_id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let id = id.clone();
            let admin_id = admin_id.clone();
            let reason = reason.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let update_sql = format!(
                    "UPDATE hivepost_platform.tenant_domain_requests
                     SET status = 'rejected', decided_at = now(), decided_by = $2, decision_reason = $3
                     WHERE id = $1 AND status IN ('pending','verified')
                     RETURNING {REQUEST_COLUMNS}"
                );
                let row = tx.query_opt(&update_sql, &[&id, &admin_id, &reason]).await?;
                if let Some(row) = row {
                    tx.commit().await?;
                    return Ok::<Result<DomainRequestRow, &'static str>, tokio_postgres::Error>(Ok(
                        DomainRequestRow::from_row(&row),
                    ));
                }
                let exists = tx
                    .query_opt(
                        "SELECT status FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
                        &[&id],
                    )
                    .await?;
                tx.commit().await?;
                Ok(match exists {
                    Some(_) => Err("invalid-state"),
                    None => Err("not-found"),
                })
            })
        })
        .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "tenant-domain.db",
                "拒绝自定义域申请失败",
            )
        }
    };
    match outcome {
        Ok(request) => {
            let mut detail = Map::new();
            detail.insert("accountId".to_string(), json!(request.account_id));
            detail.insert("host".to_string(), json!(request.host));
            detail.insert("requestId".to_string(), json!(request.id));
            detail.insert(
                "hasReason".to_string(),
                json!(request.decision_reason.is_some()),
            );
            record_domain_audit(
                &state,
                &session.account_id,
                "tenant.domain.reject",
                "success",
                &request_ctx,
                &request.id,
                Value::Object(detail),
            )
            .await;
            json_no_store(
                StatusCode::OK,
                json!({ "request": request.to_member_json() }),
            )
        }
        Err("not-found") => api_error(
            StatusCode::NOT_FOUND,
            "tenant-domain.not-found",
            "自定义域申请不存在",
        ),
        Err(_) => api_error(
            StatusCode::CONFLICT,
            "tenant-domain.invalid-state",
            "仅 pending 或 verified 状态的申请可拒绝",
        ),
    }
}

// -------------------- DNS TXT 验证 --------------------

fn build_resolver() -> Result<TokioResolver, String> {
    match std::env::var(DNS_RESOLVER_ENV) {
        Ok(raw) if !raw.trim().is_empty() => {
            let addr: SocketAddr = raw
                .trim()
                .parse()
                .map_err(|_| format!("{DNS_RESOLVER_ENV} 必须是 <ip>:<port>（IP 字面量）"))?;
            if addr.port() == 0 {
                return Err(format!("{DNS_RESOLVER_ENV} 端口不能为 0"));
            }
            let mut name_server = NameServerConfig::udp(addr.ip());
            for connection in &mut name_server.connections {
                connection.port = addr.port();
            }
            let config = ResolverConfig::from_parts(None, Vec::new(), vec![name_server]);
            let mut builder =
                TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
            apply_resolver_options(builder.options_mut());
            builder
                .build()
                .map_err(|error| format!("构建 DNS 解析器失败：{error}"))
        }
        _ => {
            let mut builder = TokioResolver::builder_tokio()
                .map_err(|error| format!("读取系统 DNS 配置失败：{error}"))?;
            apply_resolver_options(builder.options_mut());
            builder
                .build()
                .map_err(|error| format!("构建 DNS 解析器失败：{error}"))
        }
    }
}

fn apply_resolver_options(options: &mut ResolverOpts) {
    options.timeout = DNS_QUERY_TIMEOUT;
    options.attempts = options.attempts.max(DNS_QUERY_ATTEMPTS);
    options.try_tcp_on_error = false;
}

/// 真实 DNS TXT 查询：在 `_hivepost.<host>` 的 TXT 记录中寻找与库中 `token_hash` 哈希后
/// 常量时间相等的候选值（多段字符字符串按 RFC 拼接、去空白与首尾引号）；任何失败/超时返回 `false`。
async fn dns_txt_matches(host: &str, token_hash: &str) -> bool {
    let Ok(resolver) = build_resolver() else {
        return false;
    };
    let name = format!("_hivepost.{host}.");
    let lookup = match tokio::time::timeout(
        DNS_HARD_TIMEOUT,
        resolver.lookup(name.as_str(), RecordType::TXT),
    )
    .await
    {
        Ok(Ok(lookup)) => lookup,
        _ => return false,
    };
    for record in lookup.answers() {
        let RData::TXT(txt) = &record.data else {
            continue;
        };
        let mut joined = Vec::new();
        for chunk in txt.txt_data.iter() {
            joined.extend_from_slice(chunk);
        }
        let text = String::from_utf8_lossy(&joined);
        let candidate = text.trim().trim_matches('"').trim();
        if candidate.is_empty() {
            continue;
        }
        if hivepost_core::auth::constant_time_eq(&sha256_hex(candidate), token_hash) {
            return true;
        }
    }
    false
}
