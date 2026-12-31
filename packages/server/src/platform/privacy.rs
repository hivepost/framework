//! 自助隐私导出：把当前账号（或实例管理员指定账号）的平台个人数据打包为可下载 ZIP。
//!
//! 内容：`manifest.json`（格式/版本/生成时间/请求者/文件摘要/数量/排除项）、
//! `account.json`（账号资料、实例角色、2FA/账号根状态、设备与会话元数据）、
//! `workspaces.json`（工作区成员关系与角色）、`content.json`（本人创建的内容条目与分类标签）、
//! `media.json`（本人上传的媒体元数据，不含二进制对象）、`activity.json`（本人实例级账号操作审计，
//! 最近 5000 条，详情经敏感键剔除）。
//!
//! 明确排除：口令哈希/更新时间之外的任何口令材料、账号动作令牌、登录限速/挑战表、TOTP 密钥与恢复码、
//! 会话令牌哈希与 CSRF 令牌、设备密钥与凭据、账号根私钥、工作区端到端密文与密钥信封、媒体二进制对象、
//! 其他账号的个人数据与工作区级审计。所有查询按目标账号作用域（本人走 `account` RLS，管理员走
//! `instance`）执行；导出操作写实例审计 `account.privacy.export`（只记元信息与字节数）。

use super::auth::PlatformSession;
use super::db::{begin_scoped_tx, DbScope, PlatformDb};
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

const EXPORT_FORMAT: &str = "hivepost-privacy-export";
const EXPORT_FORMAT_VERSION: i64 = 1;
const MAX_EXPORT_BYTES: usize = 32 * 1024 * 1024;
const MAX_ACTIVITY_EVENTS: i64 = 5000;
const MAX_DETAIL_STRING_CHARS: usize = 500;
const SENSITIVE_KEY_PARTS: [&str; 12] = [
    "password",
    "passwd",
    "secret",
    "token",
    "hash",
    "nonce",
    "csrf",
    "credential",
    "private",
    "cipher",
    "recovery",
    "key",
];

const EXCLUSIONS: [&str; 11] = [
    "password_hash",
    "account_action_tokens",
    "login_throttle_and_challenges",
    "totp_secret_and_recovery_codes",
    "session_tokens_and_csrf_tokens",
    "device_keys_and_credentials",
    "account_root_keys",
    "workspace_e2ee_ciphertext_and_keys",
    "workspace_scope_audit_events",
    "media_binary_objects",
    "other_accounts_personal_data",
];

#[derive(Debug)]
struct PrivacyError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl PrivacyError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn db() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "privacy.db",
            "隐私导出数据库操作失败",
        )
    }

    fn export() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "privacy.export",
            "隐私导出归档生成失败",
        )
    }

    fn too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "privacy.too-large",
            "隐私导出数据超过 32 MiB 上限，请先清理或联系实例管理员",
        )
    }

    fn account_not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "privacy.account-not-found",
            "账号不存在",
        )
    }

    fn into_response(self) -> Response {
        json_error(self.status, self.code, self.message)
    }
}

struct CollectedAccount {
    account: Value,
    workspaces: Value,
    content: Value,
    media: Value,
    counts: Value,
    username: String,
}

struct Artifact {
    zip: Vec<u8>,
    filename: String,
    subject_username: String,
    subject_account_id: String,
    counts: Value,
}

#[derive(Deserialize)]
struct AdminExportQuery {
    #[serde(default)]
    username: Option<String>,
}

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/account/privacy/export", get(export_self))
        .route("/api/console/privacy/export", get(export_admin))
}

async fn export_self(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    let scope = DbScope::Account(session.account_id.clone());
    let artifact = match build_artifact(&state, &session, &session.account_id, scope, "self").await
    {
        Ok(artifact) => artifact,
        Err(error) => return error.into_response(),
    };
    record_export_audit(&state, &session, &request_ctx, &artifact, "self").await;
    zip_response(artifact)
}

async fn export_admin(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Query(query): Query<AdminExportQuery>,
) -> Response {
    if !session.instance_admin {
        return json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可访问控制台",
        );
    }
    let Some(raw) = query
        .username
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "privacy.subject",
            "请指定要导出的账号用户名",
        );
    };
    if raw.chars().count() > 128 || raw.chars().any(char::is_control) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "privacy.subject",
            "账号用户名不合法",
        );
    }
    let subject_id = match find_account_id_by_username(&state.db, raw).await {
        Ok(Some(id)) => id,
        Ok(None) => return PrivacyError::account_not_found().into_response(),
        Err(error) => return error.into_response(),
    };
    let artifact = match build_artifact(
        &state,
        &session,
        &subject_id,
        DbScope::Instance,
        "instance-admin",
    )
    .await
    {
        Ok(artifact) => artifact,
        Err(error) => return error.into_response(),
    };
    record_export_audit(&state, &session, &request_ctx, &artifact, "instance-admin").await;
    zip_response(artifact)
}

async fn record_export_audit(
    state: &PlatformWebState,
    actor: &PlatformSession,
    request_ctx: &RequestContext,
    artifact: &Artifact,
    mode: &str,
) {
    let mut detail = json!({
        "mode": mode,
        "subjectAccountId": artifact.subject_account_id,
        "subjectUsername": artifact.subject_username,
        "bytes": artifact.zip.len(),
        "files": 6,
        "formatVersion": EXPORT_FORMAT_VERSION,
    });
    if let Some(object) = detail.as_object_mut() {
        object.insert("counts".to_string(), artifact.counts.clone());
    }
    state
        .auth
        .record_instance_audit(
            Some(&actor.account_id),
            "account",
            "account.privacy.export",
            "success",
            Some(&request_ctx.request_id),
            Some("account"),
            Some(&artifact.subject_account_id),
            detail,
        )
        .await;
}

fn zip_response(artifact: Artifact) -> Response {
    let disposition = format!("attachment; filename=\"{}\"", artifact.filename);
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/zip"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        artifact.zip,
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn find_account_id_by_username(
    db: &PlatformDb,
    username: &str,
) -> Result<Option<String>, PrivacyError> {
    let username = username.to_string();
    db.run(move |client| {
        let username = username.clone();
        Box::pin(async move {
            let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
            let row = tx
                .query_opt(
                    "SELECT id FROM hivepost_platform.accounts
                     WHERE lower(username) = lower($1)
                     LIMIT 1",
                    &[&username],
                )
                .await?;
            tx.commit().await?;
            Ok(row.map(|row| row.get::<_, String>(0)))
        })
    })
    .await
    .map_err(|_| PrivacyError::db())
}

async fn build_artifact(
    state: &PlatformWebState,
    actor: &PlatformSession,
    subject_id: &str,
    scope: DbScope,
    mode: &str,
) -> Result<Artifact, PrivacyError> {
    let collected = collect_account_data(&state.db, subject_id, scope).await?;
    let activity = collect_activity(&state.db, subject_id).await?;
    let activity_count = activity["events"].as_array().map(Vec::len).unwrap_or(0);
    let activity_truncated = activity["truncated"].as_bool().unwrap_or(false);
    let mut counts = collected.counts.clone();
    if let Some(object) = counts.as_object_mut() {
        object.insert("activityEvents".to_string(), json!(activity_count));
        object.insert("activityTruncated".to_string(), json!(activity_truncated));
    }
    let generated_at_ms = now_unix_ms();
    let subject_username = collected.username.clone();

    let account_bytes =
        serde_json::to_vec_pretty(&collected.account).map_err(|_| PrivacyError::export())?;
    let workspaces_bytes =
        serde_json::to_vec_pretty(&collected.workspaces).map_err(|_| PrivacyError::export())?;
    let content_bytes =
        serde_json::to_vec_pretty(&collected.content).map_err(|_| PrivacyError::export())?;
    let media_bytes =
        serde_json::to_vec_pretty(&collected.media).map_err(|_| PrivacyError::export())?;
    let activity_bytes =
        serde_json::to_vec_pretty(&activity).map_err(|_| PrivacyError::export())?;

    let data_files: Vec<(&str, &[u8])> = vec![
        ("account.json", account_bytes.as_slice()),
        ("workspaces.json", workspaces_bytes.as_slice()),
        ("content.json", content_bytes.as_slice()),
        ("media.json", media_bytes.as_slice()),
        ("activity.json", activity_bytes.as_slice()),
    ];
    let manifest_files: Vec<Value> = data_files
        .iter()
        .map(|(path, bytes)| {
            json!({
                "path": path,
                "bytes": bytes.len(),
                "sha256": sha256_hex(bytes),
            })
        })
        .collect();
    let manifest = json!({
        "format": EXPORT_FORMAT,
        "formatVersion": EXPORT_FORMAT_VERSION,
        "schema": 1,
        "generatedAtMs": generated_at_ms,
        "product": "hivepost-server",
        "version": env!("CARGO_PKG_VERSION"),
        "subject": {
            "accountId": subject_id,
            "username": subject_username,
        },
        "requestedBy": {
            "accountId": actor.account_id,
            "username": actor.username,
            "mode": mode,
        },
        "included": ["account", "workspaces", "content", "media", "activity"],
        "excluded": EXCLUSIONS,
        "counts": counts.clone(),
        "files": manifest_files,
    });
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|_| PrivacyError::export())?;

    let total: usize = data_files
        .iter()
        .map(|(_, bytes)| bytes.len())
        .sum::<usize>()
        + manifest_bytes.len();
    if total > MAX_EXPORT_BYTES {
        return Err(PrivacyError::too_large());
    }
    let mut entries: Vec<(String, Vec<u8>)> = data_files
        .iter()
        .map(|(path, bytes)| ((*path).to_string(), bytes.to_vec()))
        .collect();
    entries.push(("manifest.json".to_string(), manifest_bytes));
    let zip = build_zip(&entries).map_err(|_| PrivacyError::too_large())?;
    if zip.len() > MAX_EXPORT_BYTES {
        return Err(PrivacyError::too_large());
    }
    let filename = format!(
        "hivepost-privacy-export-{}-{}.zip",
        safe_filename_part(&subject_username),
        generated_at_ms
    );
    Ok(Artifact {
        zip,
        filename,
        subject_username,
        subject_account_id: subject_id.to_string(),
        counts,
    })
}

async fn collect_account_data(
    db: &PlatformDb,
    subject_id: &str,
    scope: DbScope,
) -> Result<CollectedAccount, PrivacyError> {
    let subject_id = subject_id.to_string();
    let result = db
        .run(move |client| {
            let subject_id = subject_id.clone();
            let scope = scope.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &scope).await?;
                let row = tx
                    .query_opt(
                        "SELECT a.id, a.username, a.display_name, a.email, a.status,
                                COALESCE(a.public_handle, a.username) AS public_handle,
                                a.previous_handles, a.public_bio, a.avatar_media_id,
                                (EXTRACT(EPOCH FROM a.created_at) * 1000)::bigint AS created_at_ms,
                                (EXTRACT(EPOCH FROM a.updated_at) * 1000)::bigint AS updated_at_ms,
                                (EXTRACT(EPOCH FROM a.password_updated_at) * 1000)::bigint AS password_updated_at_ms,
                                EXISTS(SELECT 1 FROM hivepost_platform.instance_role_grants g
                                       WHERE g.account_id = a.id AND g.role_id = 'instance_admin') AS instance_admin
                         FROM hivepost_platform.accounts a
                         WHERE a.id = $1",
                        &[&subject_id],
                    )
                    .await?;
                let Some(row) = row else {
                    return Ok(None);
                };
                let id: String = row.get("id");
                let username: String = row.get("username");
                let display_name: String = row.get("display_name");
                let email: String = row.get("email");
                let status: String = row.get("status");
                let public_handle: String = row.get("public_handle");
                let previous_handles: Vec<String> = row.get("previous_handles");
                let public_bio: String = row.get("public_bio");
                let avatar_media_id: Option<String> = row.get("avatar_media_id");
                let created_at_ms: i64 = row.get("created_at_ms");
                let updated_at_ms: i64 = row.get("updated_at_ms");
                let password_updated_at_ms: Option<i64> = row.get("password_updated_at_ms");
                let instance_admin: bool = row.get("instance_admin");

                let role_rows = tx
                    .query(
                        "SELECT g.role_id, r.name,
                                (EXTRACT(EPOCH FROM g.created_at) * 1000)::bigint AS granted_at_ms
                         FROM hivepost_platform.instance_role_grants g
                         LEFT JOIN hivepost_platform.roles r ON r.id = g.role_id
                         WHERE g.account_id = $1
                         ORDER BY g.role_id ASC",
                        &[&subject_id],
                    )
                    .await?;
                let instance_roles: Vec<Value> = role_rows
                    .into_iter()
                    .map(|row| {
                        json!({
                            "roleId": row.get::<_, String>("role_id"),
                            "name": row.get::<_, Option<String>>("name"),
                            "grantedAtMs": row.get::<_, Option<i64>>("granted_at_ms"),
                        })
                    })
                    .collect();

                let totp_row = tx
                    .query_opt(
                        "SELECT (confirmed_at IS NOT NULL) AS confirmed,
                                (EXTRACT(EPOCH FROM confirmed_at) * 1000)::bigint AS confirmed_at_ms,
                                (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint AS updated_at_ms
                         FROM hivepost_platform.account_totp
                         WHERE account_id = $1",
                        &[&subject_id],
                    )
                    .await?;
                let two_factor = match totp_row {
                    Some(row) => json!({
                        "enabled": row.get::<_, bool>("confirmed"),
                        "confirmedAtMs": row.get::<_, Option<i64>>("confirmed_at_ms"),
                        "updatedAtMs": row.get::<_, Option<i64>>("updated_at_ms"),
                    }),
                    None => json!({
                        "enabled": false,
                        "confirmedAtMs": null,
                        "updatedAtMs": null,
                    }),
                };

                let root_row = tx
                    .query_opt(
                        "SELECT schema,
                                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms,
                                (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint AS updated_at_ms
                         FROM hivepost_platform.account_roots
                         WHERE account_id = $1",
                        &[&subject_id],
                    )
                    .await?;
                let account_root = match root_row {
                    Some(row) => json!({
                        "registered": true,
                        "schema": row.get::<_, i32>("schema"),
                        "createdAtMs": row.get::<_, Option<i64>>("created_at_ms"),
                        "updatedAtMs": row.get::<_, Option<i64>>("updated_at_ms"),
                    }),
                    None => json!({
                        "registered": false,
                        "schema": null,
                        "createdAtMs": null,
                        "updatedAtMs": null,
                    }),
                };

                let device_rows = tx
                    .query(
                        "SELECT device_id, label, status,
                                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms,
                                (EXTRACT(EPOCH FROM revoked_at) * 1000)::bigint AS revoked_at_ms
                         FROM hivepost_platform.account_devices
                         WHERE account_id = $1
                         ORDER BY created_at ASC, device_id ASC",
                        &[&subject_id],
                    )
                    .await?;
                let devices: Vec<Value> = device_rows
                    .into_iter()
                    .map(|row| {
                        json!({
                            "deviceId": row.get::<_, String>("device_id"),
                            "label": row.get::<_, String>("label"),
                            "status": row.get::<_, String>("status"),
                            "createdAtMs": row.get::<_, Option<i64>>("created_at_ms"),
                            "revokedAtMs": row.get::<_, Option<i64>>("revoked_at_ms"),
                        })
                    })
                    .collect();

                let session_rows = tx
                    .query(
                        "SELECT workspace_id,
                                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms,
                                (EXTRACT(EPOCH FROM last_seen_at) * 1000)::bigint AS last_seen_at_ms,
                                (EXTRACT(EPOCH FROM expires_at) * 1000)::bigint AS expires_at_ms,
                                (EXTRACT(EPOCH FROM revoked_at) * 1000)::bigint AS revoked_at_ms,
                                (revoked_at IS NULL AND expires_at > now()) AS active
                         FROM hivepost_platform.sessions
                         WHERE account_id = $1
                         ORDER BY created_at DESC",
                        &[&subject_id],
                    )
                    .await?;
                let mut active_sessions: i64 = 0;
                let sessions: Vec<Value> = session_rows
                    .into_iter()
                    .map(|row| {
                        let active: bool = row.get("active");
                        if active {
                            active_sessions += 1;
                        }
                        json!({
                            "workspaceId": row.get::<_, Option<String>>("workspace_id"),
                            "createdAtMs": row.get::<_, Option<i64>>("created_at_ms"),
                            "lastSeenAtMs": row.get::<_, Option<i64>>("last_seen_at_ms"),
                            "expiresAtMs": row.get::<_, Option<i64>>("expires_at_ms"),
                            "revokedAtMs": row.get::<_, Option<i64>>("revoked_at_ms"),
                            "active": active,
                        })
                    })
                    .collect();

                let agent_conversation_rows = tx
                    .query(
                        "SELECT id,
                                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms
                         FROM hivepost_platform.agent_conversations
                         WHERE account_id = $1
                         ORDER BY created_at ASC, id ASC",
                        &[&subject_id],
                    )
                    .await?;
                let agent_conversations: Vec<Value> = agent_conversation_rows
                    .into_iter()
                    .map(|row| {
                        json!({
                            "conversationId": row.get::<_, String>("id"),
                            "createdAtMs": row.get::<_, Option<i64>>("created_at_ms"),
                        })
                    })
                    .collect();
                let agent_conversation_count = agent_conversations.len();

                let account = json!({
                    "format": "hivepost-account-export",
                    "schema": 1,
                    "id": id,
                    "username": username,
                    "publicHandle": public_handle,
                    "previousHandles": previous_handles,
                    "displayName": display_name,
                    "publicBio": public_bio,
                    "avatarMediaId": avatar_media_id,
                    "email": email,
                    "status": status,
                    "instanceAdmin": instance_admin,
                    "instanceRoles": instance_roles,
                    "createdAtMs": created_at_ms,
                    "updatedAtMs": updated_at_ms,
                    "passwordUpdatedAtMs": password_updated_at_ms,
                    "twoFactor": two_factor,
                    "accountRoot": account_root,
                    "devices": devices,
                    "sessions": sessions,
                    "activeSessionCount": active_sessions,
                    "agentConversations": agent_conversations,
                    "agentConversationCount": agent_conversation_count,
                });

                let membership_rows = tx
                    .query(
                        "SELECT wm.workspace_id, w.slug, w.name, w.status AS workspace_status,
                                w.vault_mode, wm.role_id, r.name AS role_name,
                                r.description AS role_description, wm.status AS membership_status,
                                (EXTRACT(EPOCH FROM wm.created_at) * 1000)::bigint AS created_at_ms,
                                (EXTRACT(EPOCH FROM wm.updated_at) * 1000)::bigint AS updated_at_ms,
                                (EXTRACT(EPOCH FROM wm.removed_at) * 1000)::bigint AS removed_at_ms
                         FROM hivepost_platform.workspace_memberships wm
                         LEFT JOIN hivepost_platform.workspaces w ON w.id = wm.workspace_id
                         LEFT JOIN hivepost_platform.roles r ON r.id = wm.role_id
                         WHERE wm.account_id = $1
                         ORDER BY wm.created_at ASC, wm.workspace_id ASC",
                        &[&subject_id],
                    )
                    .await?;
                let memberships: Vec<Value> = membership_rows
                    .into_iter()
                    .map(|row| {
                        json!({
                            "workspaceId": row.get::<_, String>("workspace_id"),
                            "workspaceSlug": row.get::<_, Option<String>>("slug"),
                            "workspaceName": row.get::<_, Option<String>>("name"),
                            "workspaceStatus": row.get::<_, Option<String>>("workspace_status"),
                            "vaultMode": row.get::<_, Option<String>>("vault_mode"),
                            "roleId": row.get::<_, String>("role_id"),
                            "roleName": row.get::<_, Option<String>>("role_name"),
                            "roleDescription": row.get::<_, Option<String>>("role_description"),
                            "membershipStatus": row.get::<_, String>("membership_status"),
                            "createdAtMs": row.get::<_, Option<i64>>("created_at_ms"),
                            "updatedAtMs": row.get::<_, Option<i64>>("updated_at_ms"),
                            "removedAtMs": row.get::<_, Option<i64>>("removed_at_ms"),
                        })
                    })
                    .collect();
                let membership_count = memberships.len();
                let workspaces = json!({
                    "format": "hivepost-workspaces-export",
                    "schema": 1,
                    "memberships": memberships,
                });

                let term_rows = tx
                    .query(
                        "SELECT et.entry_id, t.id, t.taxonomy, t.slug, t.name
                         FROM hivepost_platform.content_entry_terms et
                         JOIN hivepost_platform.content_terms t ON t.id = et.term_id
                         JOIN hivepost_platform.content_entries e ON e.id = et.entry_id
                         WHERE e.author_id = $1
                         ORDER BY t.taxonomy ASC, t.slug ASC",
                        &[&subject_id],
                    )
                    .await?;
                let mut terms_by_entry: BTreeMap<String, Vec<Value>> = BTreeMap::new();
                for row in term_rows {
                    let entry_id: String = row.get("entry_id");
                    terms_by_entry.entry(entry_id).or_default().push(json!({
                        "id": row.get::<_, String>("id"),
                        "taxonomy": row.get::<_, String>("taxonomy"),
                        "slug": row.get::<_, String>("slug"),
                        "name": row.get::<_, String>("name"),
                    }));
                }
                let entry_rows = tx
                    .query(
                        "SELECT id, type_key, slug, title, excerpt, body, fields, status,
                                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms,
                                (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint AS updated_at_ms,
                                (EXTRACT(EPOCH FROM published_at) * 1000)::bigint AS published_at_ms,
                                featured_media_id
                         FROM hivepost_platform.content_entries
                         WHERE author_id = $1
                         ORDER BY created_at ASC, id ASC",
                        &[&subject_id],
                    )
                    .await?;
                let entries: Vec<Value> = entry_rows
                    .into_iter()
                    .map(|row| {
                        let entry_id: String = row.get("id");
                        let terms = terms_by_entry
                            .get(&entry_id)
                            .cloned()
                            .unwrap_or_default();
                        json!({
                            "id": entry_id,
                            "typeKey": row.get::<_, String>("type_key"),
                            "slug": row.get::<_, String>("slug"),
                            "title": row.get::<_, String>("title"),
                            "excerpt": row.get::<_, String>("excerpt"),
                            "body": row.get::<_, Value>("body"),
                            "fields": row.get::<_, Value>("fields"),
                            "status": row.get::<_, String>("status"),
                            "createdAtMs": row.get::<_, Option<i64>>("created_at_ms"),
                            "updatedAtMs": row.get::<_, Option<i64>>("updated_at_ms"),
                            "publishedAtMs": row.get::<_, Option<i64>>("published_at_ms"),
                            "featuredMediaId": row.get::<_, Option<String>>("featured_media_id"),
                            "terms": terms,
                        })
                    })
                    .collect();
                let entry_count = entries.len();
                let content = json!({
                    "format": "hivepost-content-export",
                    "schema": 1,
                    "entries": entries,
                });

                let media_rows = tx
                    .query(
                        "SELECT id, sha256, filename, mime, size_bytes, width, height, alt, title,
                                variants,
                                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms,
                                (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint AS updated_at_ms
                         FROM hivepost_platform.media_assets
                         WHERE created_by = $1
                         ORDER BY created_at ASC, id ASC",
                        &[&subject_id],
                    )
                    .await?;
                let media: Vec<Value> = media_rows
                    .into_iter()
                    .map(|row| {
                        json!({
                            "id": row.get::<_, String>("id"),
                            "sha256": row.get::<_, String>("sha256"),
                            "filename": row.get::<_, String>("filename"),
                            "mime": row.get::<_, String>("mime"),
                            "sizeBytes": row.get::<_, i64>("size_bytes"),
                            "width": row.get::<_, Option<i32>>("width"),
                            "height": row.get::<_, Option<i32>>("height"),
                            "alt": row.get::<_, String>("alt"),
                            "title": row.get::<_, String>("title"),
                            "variants": row.get::<_, Value>("variants"),
                            "createdAtMs": row.get::<_, Option<i64>>("created_at_ms"),
                            "updatedAtMs": row.get::<_, Option<i64>>("updated_at_ms"),
                        })
                    })
                    .collect();
                let media_count = media.len();
                let media = json!({
                    "format": "hivepost-media-export",
                    "schema": 1,
                    "assets": media,
                });

                tx.commit().await?;
                Ok(Some(CollectedAccount {
                    account,
                    workspaces,
                    content,
                    media,
                    counts: json!({
                        "memberships": membership_count,
                        "entries": entry_count,
                        "mediaAssets": media_count,
                        "agentConversations": agent_conversation_count,
                    }),
                    username,
                }))
            })
        })
        .await
        .map_err(|_| PrivacyError::db())?;
    result.ok_or_else(PrivacyError::account_not_found)
}

async fn collect_activity(db: &PlatformDb, subject_id: &str) -> Result<Value, PrivacyError> {
    let subject_id = subject_id.to_string();
    let result = db
        .run(move |client| {
            let subject_id = subject_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let rows = tx
                    .query(
                        "SELECT id, scope, workspace_id, action, outcome, request_id,
                                target_type, target_id, detail,
                                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms
                         FROM hivepost_platform.audit_events
                         WHERE actor_type = 'account' AND actor_id = $1 AND scope = 'instance'
                         ORDER BY id DESC
                         LIMIT $2",
                        &[&subject_id, &(MAX_ACTIVITY_EVENTS + 1)],
                    )
                    .await?;
                tx.commit().await?;
                let truncated = rows.len() as i64 > MAX_ACTIVITY_EVENTS;
                let events: Vec<Value> = rows
                    .into_iter()
                    .take(MAX_ACTIVITY_EVENTS as usize)
                    .map(|row| {
                        let detail: Value = row.get("detail");
                        json!({
                            "id": row.get::<_, i64>("id"),
                            "scope": row.get::<_, String>("scope"),
                            "workspaceId": row.get::<_, Option<String>>("workspace_id"),
                            "action": row.get::<_, String>("action"),
                            "outcome": row.get::<_, String>("outcome"),
                            "requestId": row.get::<_, Option<String>>("request_id"),
                            "targetType": row.get::<_, Option<String>>("target_type"),
                            "targetId": row.get::<_, Option<String>>("target_id"),
                            "detail": sanitize_detail(&detail, 0),
                            "createdAtMs": row.get::<_, Option<i64>>("created_at_ms"),
                        })
                    })
                    .collect();
                Ok(json!({
                    "format": "hivepost-activity-export",
                    "schema": 1,
                    "scope": "instance",
                    "events": events,
                    "limit": MAX_ACTIVITY_EVENTS,
                    "truncated": truncated,
                }))
            })
        })
        .await
        .map_err(|_| PrivacyError::db())?;
    Ok(result)
}

fn sanitize_detail(value: &Value, depth: usize) -> Value {
    match value {
        Value::String(text) => {
            let mut chars = text.chars();
            let truncated: String = chars.by_ref().take(MAX_DETAIL_STRING_CHARS).collect();
            if chars.next().is_some() {
                Value::String(format!("{truncated}…"))
            } else {
                Value::String(truncated)
            }
        }
        Value::Array(items) => {
            if depth >= 4 {
                return Value::String("[truncated]".to_string());
            }
            Value::Array(
                items
                    .iter()
                    .take(64)
                    .map(|item| sanitize_detail(item, depth + 1))
                    .collect(),
            )
        }
        Value::Object(map) => {
            if depth >= 4 {
                return Value::String("[truncated]".to_string());
            }
            let mut out = Map::new();
            for (key, item) in map {
                if is_sensitive_detail_key(key) {
                    continue;
                }
                out.insert(key.clone(), sanitize_detail(item, depth + 1));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn is_sensitive_detail_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_PARTS.iter().any(|part| lower.contains(part))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn safe_filename_part(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "account".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// 内存 ZIP（stored，固定 DOS 时间，UTF-8 文件名），用于隐私导出多文件归档。
fn build_zip(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, &'static str> {
    const DOS_DATE: u16 = ((2025 - 1980) << 9) | (1 << 5) | 1;
    const DOS_TIME: u16 = 0;
    const FLAG_UTF8: u16 = 0x0800;
    if entries.len() > u16::MAX as usize {
        return Err("zip");
    }
    let total: usize = entries.iter().map(|(_, data)| data.len()).sum();
    if total > MAX_EXPORT_BYTES {
        return Err("too-large");
    }
    let mut out: Vec<u8> = Vec::with_capacity(total + entries.len() * 96 + 22);
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err("zip");
        }
        let offset = u32::try_from(out.len()).map_err(|_| "zip")?;
        let size32 = u32::try_from(data.len()).map_err(|_| "zip")?;
        let crc = crc32_ieee(data);
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size32.to_le_bytes());
        out.extend_from_slice(&size32.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&DOS_TIME.to_le_bytes());
        central.extend_from_slice(&DOS_DATE.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size32.to_le_bytes());
        central.extend_from_slice(&size32.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0u8; 8]);
        central.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = u32::try_from(out.len()).map_err(|_| "zip")?;
    let cd_size = u32::try_from(central.len()).map_err(|_| "zip")?;
    let count = u16::try_from(entries.len()).map_err(|_| "zip")?;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_detail_scrubbing_drops_sensitive_keys_and_bounds_strings() {
        let raw = json!({
            "ok": true,
            "passwordSet": true,
            "nested": {
                "recoveryCode": "abc",
                "list": [{"tokenHash": "deadbeef", "name": "keep"}],
                "note": "x".repeat(MAX_DETAIL_STRING_CHARS + 10)
            }
        });
        let cleaned = sanitize_detail(&raw, 0);
        assert_eq!(cleaned["ok"], true);
        assert!(cleaned.get("passwordSet").is_none());
        assert!(cleaned["nested"].get("recoveryCode").is_none());
        assert!(cleaned["nested"]["list"][0].get("tokenHash").is_none());
        assert_eq!(cleaned["nested"]["list"][0]["name"], "keep");
        let note = cleaned["nested"]["note"].as_str().unwrap();
        assert!(note.ends_with('…'));
        assert_eq!(note.chars().count(), MAX_DETAIL_STRING_CHARS + 1);
    }

    #[test]
    fn zip_builder_emits_stored_entries() {
        let entries = vec![
            ("a.json".to_string(), b"{\"a\":1}".to_vec()),
            ("manifest.json".to_string(), b"{\"ok\":true}".to_vec()),
        ];
        let zip = build_zip(&entries).unwrap();
        assert_eq!(&zip[..4], b"PK\x03\x04");
        let pos = zip
            .windows(b"a.json".len())
            .position(|window| window == b"a.json")
            .expect("ZIP 应包含 a.json 文件名");
        let data_start = pos + b"a.json".len();
        assert_eq!(
            &zip[data_start..data_start + b"{\"a\":1}".len()],
            b"{\"a\":1}"
        );
        assert!(zip
            .windows(b"manifest.json".len())
            .any(|window| window == b"manifest.json"));
        assert!(zip.len() > 22);
    }
}
