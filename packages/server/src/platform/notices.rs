//! 宿主站内系统提醒（Agent 提醒收件箱 + 更新页通知共用）：
//!
//! - 存储 `data/ops/system-notices.json`（schema 1，0600、原子写，最多保留最近 50 条），
//!   由事件总线订阅者（升级可用/成功/失败/回滚、扩展更新成功/失败）追加；
//! - 正文只放脱敏摘要（版本号、扩展 id、错误码），不含令牌、连接串或更新日志正文；
//! - 控制台接口（仅实例管理员 + CSRF，由保护路由守卫强制）：
//!   `POST /api/console/notices/{notice_id}/read`、`POST /api/console/notices/read-all`，
//!   审计 `system.notice.read`（仅记录 id/是否全部已读，不记正文）。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const STATE_REL: &str = "ops/system-notices.json";
const STATE_SCHEMA: u32 = 1;
const MAX_STATE_BYTES: u64 = 512 * 1024;
const MAX_NOTICES: usize = 50;
const MAX_RECENT_LIMIT: usize = 50;
const MAX_TITLE_CHARS: usize = 120;
const MAX_DETAIL_CHARS: usize = 400;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoticeRecord {
    pub id: String,
    pub at_ms: u64,
    pub kind: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default)]
    pub read: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoticesFile {
    #[serde(default = "default_schema")]
    schema: u32,
    #[serde(default)]
    next_seq: u64,
    #[serde(default)]
    notices: Vec<NoticeRecord>,
}

fn default_schema() -> u32 {
    STATE_SCHEMA
}

impl Default for NoticesFile {
    fn default() -> Self {
        Self {
            schema: STATE_SCHEMA,
            next_seq: 0,
            notices: Vec::new(),
        }
    }
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_REL)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn load(data_dir: &Path) -> NoticesFile {
    let path = state_path(data_dir);
    let Ok(meta) = fs::metadata(&path) else {
        return NoticesFile::default();
    };
    if meta.len() > MAX_STATE_BYTES {
        return NoticesFile::default();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return NoticesFile::default();
    };
    match serde_json::from_str::<NoticesFile>(&raw) {
        Ok(file) if file.schema == STATE_SCHEMA => file,
        _ => NoticesFile::default(),
    }
}

fn save(data_dir: &Path, file: &NoticesFile) -> Result<(), String> {
    let path = state_path(data_dir);
    let Some(parent) = path.parent() else {
        return Err("系统提醒路径非法".to_string());
    };
    fs::create_dir_all(parent).map_err(|e| format!("创建系统提醒目录失败：{e}"))?;
    let body = serde_json::to_vec_pretty(file).map_err(|e| format!("序列化系统提醒失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &body).map_err(|e| format!("写入系统提醒失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("替换系统提醒失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 追加一条站内提醒；写入失败不阻断事件发布（返回 `None`）。
pub(crate) fn push_notice(
    data_dir: &Path,
    kind: &str,
    title: &str,
    detail: &str,
    now_ms: u64,
) -> Option<NoticeRecord> {
    let mut file = load(data_dir);
    file.schema = STATE_SCHEMA;
    file.next_seq = file.next_seq.saturating_add(1).max(1);
    let record = NoticeRecord {
        id: format!("notice-{:06}", file.next_seq),
        at_ms: now_ms,
        kind: kind.to_string(),
        title: truncate_chars(title, MAX_TITLE_CHARS),
        detail: truncate_chars(detail, MAX_DETAIL_CHARS),
        read: false,
    };
    file.notices.push(record.clone());
    if file.notices.len() > MAX_NOTICES {
        let excess = file.notices.len() - MAX_NOTICES;
        file.notices.drain(0..excess);
    }
    if save(data_dir, &file).is_err() {
        return None;
    }
    Some(record)
}

/// 最近系统提醒（倒序，最多 50 条）。
pub(crate) fn recent_notices(data_dir: &Path, limit: usize) -> Vec<Value> {
    let limit = limit.clamp(1, MAX_RECENT_LIMIT);
    let mut notices = load(data_dir).notices;
    if notices.len() > limit {
        let keep_from = notices.len() - limit;
        notices.drain(0..keep_from);
    }
    notices.reverse();
    notices
        .into_iter()
        .filter_map(|notice| serde_json::to_value(notice).ok())
        .collect()
}

/// 视图摘要：未读数 + 最近提醒（倒序）。
pub(crate) fn summary(data_dir: &Path, limit: usize) -> Value {
    let file = load(data_dir);
    let unread = file.notices.iter().filter(|notice| !notice.read).count();
    let notices = recent_notices(data_dir, limit);
    json!({
        "unread": unread,
        "notices": notices,
    })
}

pub(crate) fn mark_read(data_dir: &Path, notice_id: &str) -> Result<bool, String> {
    let mut file = load(data_dir);
    let Some(notice) = file.notices.iter_mut().find(|item| item.id == notice_id) else {
        return Ok(false);
    };
    if !notice.read {
        notice.read = true;
        save(data_dir, &file)?;
    }
    Ok(true)
}

pub(crate) fn mark_all_read(data_dir: &Path) -> Result<usize, String> {
    let mut file = load(data_dir);
    let mut changed = 0usize;
    for notice in file.notices.iter_mut() {
        if !notice.read {
            notice.read = true;
            changed += 1;
        }
    }
    if changed > 0 {
        save(data_dir, &file)?;
    }
    Ok(changed)
}

pub fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/notices/read-all", post(notices_read_all))
        .route("/api/console/notices/{notice_id}/read", post(notice_read))
}

fn require_admin(session: &PlatformSession) -> Result<(), Response> {
    if session.instance_admin {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可管理站内提醒",
        ))
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EmptyRequest {}

fn parse_empty_body(body: &Bytes) -> Result<(), Response> {
    if body.iter().all(|value| value.is_ascii_whitespace())
        || serde_json::from_slice::<EmptyRequest>(body).is_ok()
    {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::BAD_REQUEST,
            "notice.request",
            "站内提醒请求不接受未知字段（请求体为 {} 或空）",
        ))
    }
}

async fn notice_read(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(notice_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    if let Err(response) = parse_empty_body(&body) {
        return response;
    }
    match mark_read(&state.data_dir, &notice_id) {
        Ok(true) => {
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "system.notice.read",
                    "success",
                    Some(request_ctx.request_id.as_str()),
                    Some("site"),
                    Some("notice"),
                    json!({ "noticeId": notice_id, "readAll": false }),
                )
                .await;
            Json(summary(&state.data_dir, 20)).into_response()
        }
        Ok(false) => json_error(
            StatusCode::NOT_FOUND,
            "notice.not-found",
            "提醒不存在或已过期",
        ),
        Err(message) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message),
    }
}

async fn notices_read_all(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    if let Err(response) = require_admin(&session) {
        return response;
    }
    if let Err(response) = parse_empty_body(&body) {
        return response;
    }
    match mark_all_read(&state.data_dir) {
        Ok(changed) => {
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "system.notice.read",
                    "success",
                    Some(request_ctx.request_id.as_str()),
                    Some("site"),
                    Some("notice"),
                    json!({ "readAll": true, "changed": changed }),
                )
                .await;
            Json(summary(&state.data_dir, 20)).into_response()
        }
        Err(message) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn notices_are_bounded_newest_first_and_mark_read_persists() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        assert_eq!(summary(data, 10)["unread"], 0);

        for index in 0..(MAX_NOTICES + 3) {
            let record = push_notice(
                data,
                "system.upgrade.available",
                &format!("有可用更新 v0.4.{index}"),
                "通道 security",
                index as u64,
            )
            .unwrap();
            assert!(!record.read);
        }
        let view = summary(data, 10);
        assert_eq!(view["unread"], MAX_NOTICES);
        assert_eq!(view["notices"].as_array().unwrap().len(), 10);
        assert!(view["notices"][0]["title"]
            .as_str()
            .unwrap()
            .contains("0.4.52"));
        let all = recent_notices(data, 50);
        assert_eq!(all.len(), MAX_NOTICES);
        assert_eq!(all[0]["title"], "有可用更新 v0.4.52");

        let target_id = all[0]["id"].as_str().unwrap().to_string();
        assert!(mark_read(data, &target_id).unwrap());
        assert!(!mark_read(data, "notice-999999").unwrap());
        let after = summary(data, 50);
        assert_eq!(after["unread"], MAX_NOTICES - 1);
        assert_eq!(after["notices"][0]["read"], true);

        assert_eq!(mark_all_read(data).unwrap(), MAX_NOTICES - 1);
        assert_eq!(summary(data, 5)["unread"], 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(state_path(data)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 损坏的状态文件回退为空，不阻塞后续事件写入。
        fs::write(state_path(data), "{broken").unwrap();
        assert_eq!(summary(data, 5)["unread"], 0);
        assert!(push_notice(data, "system.upgrade.failed", "升级失败", "", 1).is_some());
        assert_eq!(summary(data, 5)["unread"], 1);
    }
}
