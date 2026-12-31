//! 账号公开资料（R2-4 公开 handle 与资料增强）：
//!
//! - `GET /api/account/profile`：登录账号读取本人公开资料（当前公开 handle、显示名称、简介、
//!   头像与公开主页路径）；
//! - `POST /api/account/profile`：登录账号更新本人公开资料（需 CSRF、仅本人行）：
//!   - 公开 handle 与登录用户名分离，默认由用户名生成（`COALESCE(public_handle, username)`），
//!     可自定义；格式 3–32 位小写字母/数字/`-`/`_`、以字母或数字开头，大小写不敏感归一化为小写；
//!   - 保留字与全站当前/历史 handle 冲突返回 400/409（写事务内以 advisory lock 串行化）；
//!   - 改名后旧 handle 追加到 `previous_handles`，公开路由据此 302 到新 `/space/{handle}`；
//!   - 显示名称最多 80 字符、简介最多 500 字符（仅允许换行/制表控制字符）；头像只能引用
//!     媒体库中的图片资产（传空清除，媒体删除时外键置空）；
//!   - 写操作记实例审计 `account.profile.update`（只记变更字段键与公开 handle，不记简介正文）。

use super::auth::PlatformSession;
use super::db::{begin_scoped_tx, DbScope};
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_postgres::Row;

pub const MAX_PUBLIC_DISPLAY_NAME_CHARS: usize = 80;
pub const MAX_PUBLIC_BIO_CHARS: usize = 500;
pub const RESERVED_PUBLIC_HANDLES: &[&str] = &[
    "admin",
    "api",
    "account",
    "accounts",
    "workspace",
    "workspaces",
    "console",
    "studio",
    "space",
    "login",
    "logout",
    "setup",
    "install",
    "assets",
    "media",
    "healthz",
    "readyz",
    "metrics",
    "mcp",
    "robots",
    "sitemap",
    "root",
    "system",
    "www",
    "null",
    "undefined",
    "index",
    "home",
    "about",
    "help",
    "support",
    "terms",
    "privacy",
    "security",
    "agent",
    "apps",
    "c",
    "p",
];

#[derive(Debug)]
struct ProfileError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ProfileError {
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
            "profile.db",
            "公开资料数据库操作失败",
        )
    }

    fn into_response(self) -> Response {
        json_error(self.status, self.code, self.message)
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProfileUpdateRequest {
    handle: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    bio: String,
    #[serde(default)]
    avatar_media_id: Option<String>,
}

type ProfileUpdateOutcome = Result<(Value, Vec<String>, String), ProfileError>;

const PROFILE_SELECT_SQL: &str =
    "SELECT a.id, a.username, COALESCE(a.public_handle, a.username) AS public_handle,
            a.display_name, a.public_bio, a.avatar_media_id,
            m.sha256 AS avatar_sha256
     FROM hivepost_platform.accounts a
     LEFT JOIN hivepost_platform.media_assets m
       ON m.id = a.avatar_media_id AND m.mime LIKE 'image/%'";

pub fn routes() -> Router<PlatformWebState> {
    Router::new().route(
        "/api/account/profile",
        get(get_profile).post(update_profile),
    )
}

fn normalize_handle_format(raw: &str) -> Result<String, ProfileError> {
    let lowered = raw.trim().to_ascii_lowercase();
    if !hivepost_core::auth::valid_username(&lowered) {
        return Err(ProfileError::new(
            StatusCode::BAD_REQUEST,
            "profile.handle",
            "公开 handle 需为 3–32 位小写字母、数字、- 或 _，且以字母或数字开头",
        ));
    }
    Ok(lowered)
}

fn is_reserved_handle(handle: &str) -> bool {
    RESERVED_PUBLIC_HANDLES.contains(&handle)
}

fn clean_display_name(raw: &str) -> Result<String, ProfileError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_PUBLIC_DISPLAY_NAME_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(ProfileError::new(
            StatusCode::BAD_REQUEST,
            "profile.display-name",
            format!("显示名称最多 {MAX_PUBLIC_DISPLAY_NAME_CHARS} 字符且不能包含控制字符"),
        ));
    }
    Ok(trimmed.to_string())
}

fn clean_bio(raw: &str) -> Result<String, ProfileError> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = normalized.trim();
    if trimmed.chars().count() > MAX_PUBLIC_BIO_CHARS
        || trimmed
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
    {
        return Err(ProfileError::new(
            StatusCode::BAD_REQUEST,
            "profile.bio",
            format!("简介最多 {MAX_PUBLIC_BIO_CHARS} 字符且不能包含非法控制字符"),
        ));
    }
    Ok(trimmed.to_string())
}

fn profile_json_from_row(row: &Row) -> Value {
    let handle: String = row.get("public_handle");
    let avatar_media_id: Option<String> = row.try_get("avatar_media_id").ok().flatten();
    let avatar_sha: Option<String> = row.try_get("avatar_sha256").ok().flatten();
    json!({
        "accountId": row.get::<_, String>("id"),
        "username": row.get::<_, String>("username"),
        "handle": handle,
        "publicPath": format!("/space/{handle}"),
        "displayName": row.try_get::<_, String>("display_name").unwrap_or_default(),
        "bio": row.try_get::<_, String>("public_bio").unwrap_or_default(),
        "avatarMediaId": avatar_media_id,
        "avatarUrl": avatar_sha.map(|sha| format!("/media/{sha}")),
    })
}

async fn get_profile(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let account_id = session.account_id.clone();
    let outcome: Result<Result<Value, ProfileError>, _> = state
        .db
        .run(move |client| {
            let account_id = account_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let row = tx
                    .query_opt(
                        &format!("{PROFILE_SELECT_SQL} WHERE a.id = $1"),
                        &[&account_id],
                    )
                    .await?;
                let Some(row) = row else {
                    return Ok(Err(ProfileError::new(
                        StatusCode::NOT_FOUND,
                        "profile.account-not-found",
                        "账号不存在",
                    )));
                };
                let profile = profile_json_from_row(&row);
                tx.commit().await?;
                Ok(Ok(profile))
            })
        })
        .await;
    match outcome {
        Ok(Ok(profile)) => Json(json!({ "profile": profile })).into_response(),
        Ok(Err(error)) => error.into_response(),
        Err(_) => ProfileError::db().into_response(),
    }
}

async fn update_profile(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let request: ProfileUpdateRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return ProfileError::new(
                StatusCode::BAD_REQUEST,
                "profile.request",
                "请求体不是合法 JSON、缺少必填字段或含未知字段",
            )
            .into_response()
        }
    };
    let account_id = session.account_id.clone();
    let outcome: Result<ProfileUpdateOutcome, _> = state
        .db
        .run(move |client| {
            let account_id = account_id.clone();
            let request = request.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                let row = tx
                    .query_opt(
                        "SELECT username, COALESCE(public_handle, username) AS current_handle,
                                display_name, public_bio, avatar_media_id
                         FROM hivepost_platform.accounts
                         WHERE id = $1
                         FOR UPDATE",
                        &[&account_id],
                    )
                    .await?;
                let Some(row) = row else {
                    return Ok(Err(ProfileError::new(
                        StatusCode::NOT_FOUND,
                        "profile.account-not-found",
                        "账号不存在",
                    )));
                };
                let old_handle: String = row.get("current_handle");
                let old_display_name: String = row.get("display_name");
                let old_bio: String = row.get("public_bio");
                let old_avatar: Option<String> = row.try_get("avatar_media_id").ok().flatten();

                let new_handle = match normalize_handle_format(&request.handle) {
                    Ok(value) => value,
                    Err(error) => return Ok(Err(error)),
                };
                let handle_changed = new_handle != old_handle;
                if handle_changed && is_reserved_handle(&new_handle) {
                    return Ok(Err(ProfileError::new(
                        StatusCode::BAD_REQUEST,
                        "profile.handle-reserved",
                        "该公开 handle 为系统保留字",
                    )));
                }
                if handle_changed {
                    let lock_key = format!("hivepost:handle:{new_handle}");
                    tx.query_one(
                        "SELECT pg_advisory_xact_lock(hashtext($1)::bigint)",
                        &[&lock_key],
                    )
                    .await?;
                    let taken = tx
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.accounts
                             WHERE id <> $1
                               AND (lower(COALESCE(public_handle, username)) = $2
                                    OR $2 = ANY(previous_handles))
                             LIMIT 1",
                            &[&account_id, &new_handle],
                        )
                        .await?;
                    if taken.is_some() {
                        return Ok(Err(ProfileError::new(
                            StatusCode::CONFLICT,
                            "profile.handle-taken",
                            "公开 handle 已被其他账号占用（含历史 handle）",
                        )));
                    }
                }
                let display_name = match clean_display_name(&request.display_name) {
                    Ok(value) => value,
                    Err(error) => return Ok(Err(error)),
                };
                let bio = match clean_bio(&request.bio) {
                    Ok(value) => value,
                    Err(error) => return Ok(Err(error)),
                };
                let avatar_input = request
                    .avatar_media_id
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("");
                let avatar_media_id: Option<String> = if avatar_input.is_empty() {
                    None
                } else {
                    if avatar_input.chars().count() > 64
                        || avatar_input.chars().any(char::is_control)
                    {
                        return Ok(Err(ProfileError::new(
                            StatusCode::BAD_REQUEST,
                            "profile.avatar",
                            "头像媒体标识非法",
                        )));
                    }
                    let found = tx
                        .query_opt(
                            "SELECT 1 FROM hivepost_platform.media_assets
                             WHERE id = $1 AND mime LIKE 'image/%'",
                            &[&avatar_input],
                        )
                        .await?;
                    if found.is_none() {
                        return Ok(Err(ProfileError::new(
                            StatusCode::BAD_REQUEST,
                            "profile.avatar",
                            "头像媒体不存在或不是图片类型",
                        )));
                    }
                    Some(avatar_input.to_string())
                };

                if handle_changed {
                    tx.execute(
                        "UPDATE hivepost_platform.accounts
                         SET public_handle = $2,
                             previous_handles = array_remove(array_append(previous_handles, $3), $2),
                             display_name = $4,
                             public_bio = $5,
                             avatar_media_id = $6,
                             updated_at = now()
                         WHERE id = $1",
                        &[
                            &account_id,
                            &new_handle,
                            &old_handle,
                            &display_name,
                            &bio,
                            &avatar_media_id,
                        ],
                    )
                    .await?;
                } else {
                    tx.execute(
                        "UPDATE hivepost_platform.accounts
                         SET display_name = $2,
                             public_bio = $3,
                             avatar_media_id = $4,
                             updated_at = now()
                         WHERE id = $1",
                        &[&account_id, &display_name, &bio, &avatar_media_id],
                    )
                    .await?;
                }
                let updated = tx
                    .query_opt(
                        &format!("{PROFILE_SELECT_SQL} WHERE a.id = $1"),
                        &[&account_id],
                    )
                    .await?;
                let Some(updated) = updated else {
                    return Ok(Err(ProfileError::db()));
                };
                let profile = profile_json_from_row(&updated);
                tx.commit().await?;

                let mut changed: Vec<String> = Vec::new();
                if handle_changed {
                    changed.push("handle".to_string());
                }
                if display_name != old_display_name {
                    changed.push("displayName".to_string());
                }
                if bio != old_bio {
                    changed.push("bio".to_string());
                }
                if avatar_media_id != old_avatar {
                    changed.push("avatar".to_string());
                }
                Ok(Ok((profile, changed, new_handle)))
            })
        })
        .await;
    match outcome {
        Ok(Ok((profile, changed, handle))) => {
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "account.profile.update",
                    "success",
                    Some(request_ctx.request_id.as_str()),
                    Some("account"),
                    Some(&session.account_id),
                    json!({ "fields": changed, "handle": handle }),
                )
                .await;
            Json(json!({ "profile": profile })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ProfileError::db().into_response(),
    }
}
