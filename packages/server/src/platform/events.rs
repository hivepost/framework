//! 宿主事件总线：系统事件先追加到 `data/ops/events.jsonl`（0600、限长压缩），
//! 再分发给内置订阅者（当前：`backup.scheduled.failed` → 失败通知邮件）。
//!
//! 事件载荷只允许脱敏摘要（不写口令、连接串或令牌）；任何订阅者失败都不阻断调用方。

use super::notify;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const EVENTS_LOG_REL: &str = "ops/events.jsonl";
const MAX_LOG_BYTES: u64 = 256 * 1024;
const MAX_STORED_RECORDS: usize = 200;
const MAX_RECENT_LIMIT: usize = 100;
const MAX_KIND_CHARS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventRecord {
    pub at_ms: u64,
    pub kind: String,
    pub payload: Value,
}

pub fn log_path(data_dir: &Path) -> PathBuf {
    data_dir.join(EVENTS_LOG_REL)
}

fn valid_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.chars().count() <= MAX_KIND_CHARS
        && kind
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// 发布宿主事件：持久化记录并同步分发给订阅者（调用方忽略订阅者结果）。
pub fn publish_event(data_dir: &Path, kind: &str, payload: Value, now_ms: u64) -> EventRecord {
    let kind = if valid_kind(kind) {
        kind.to_string()
    } else {
        "event.invalid".to_string()
    };
    let payload = if payload.is_object() {
        payload
    } else {
        json!({})
    };
    let record = EventRecord {
        at_ms: now_ms,
        kind,
        payload,
    };
    let _ = append_event(data_dir, &record);
    dispatch_subscribers(data_dir, &record, now_ms);
    record
}

fn dispatch_subscribers(data_dir: &Path, event: &EventRecord, now_ms: u64) {
    match event.kind.as_str() {
        "backup.scheduled.failed" => {
            let failure_code = event
                .payload
                .get("failureCode")
                .and_then(Value::as_str)
                .unwrap_or("backup.failed");
            let detail = event
                .payload
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("");
            notify::notify_backup_failed(data_dir, failure_code, detail, now_ms);
        }
        "system.upgrade.available"
        | "system.upgrade.succeeded"
        | "system.upgrade.failed"
        | "system.upgrade.rollback" => {
            notify::notify_upgrade_event(data_dir, &event.kind, &event.payload, now_ms);
        }
        _ => {}
    }
}

fn append_event(data_dir: &Path, record: &EventRecord) -> std::io::Result<()> {
    let path = log_path(data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut line = serde_json::to_string(record).map_err(std::io::Error::other)?;
    line.push('\n');
    if fs::metadata(&path)
        .map(|meta| meta.len() > MAX_LOG_BYTES)
        .unwrap_or(false)
    {
        compact_log(&path)?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    file.write_all(line.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn compact_log(path: &Path) -> std::io::Result<()> {
    let raw = fs::read_to_string(path)?;
    let mut lines: Vec<&str> = raw.lines().filter(|line| !line.trim().is_empty()).collect();
    if lines.len() > MAX_STORED_RECORDS {
        lines = lines.split_off(lines.len() - MAX_STORED_RECORDS);
    }
    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let tmp = path.with_extension("jsonl.tmp");
    fs::write(&tmp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// 最近事件（倒序，最多 100 条）。
pub fn recent_events(data_dir: &Path, limit: usize) -> Vec<Value> {
    let limit = limit.clamp(1, MAX_RECENT_LIMIT);
    let Ok(raw) = fs::read_to_string(log_path(data_dir)) else {
        return Vec::new();
    };
    let mut records: Vec<Value> = raw
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect();
    if records.len() > limit {
        records = records.split_off(records.len() - limit);
    }
    records.reverse();
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn publishes_persists_and_lists_events_newest_first() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        let first = publish_event(data, "task.succeeded", json!({ "taskId": "x" }), 100);
        assert_eq!(first.kind, "task.succeeded");
        let second = publish_event(
            data,
            "backup.scheduled.failed",
            json!({ "failureCode": "x.y", "detail": "说明" }),
            200,
        );
        assert_eq!(second.kind, "backup.scheduled.failed");
        // 失败事件订阅者即使未配置 SMTP 也只在通知日志记 skipped，不影响调用方。
        let recent = recent_events(data, 10);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0]["kind"], "backup.scheduled.failed");
        assert_eq!(recent[0]["atMs"], 200);
        assert_eq!(recent[0]["payload"]["failureCode"], "x.y");
        assert_eq!(recent[1]["kind"], "task.succeeded");
        // 非法事件名与非对象载荷被安全收敛。
        let invalid = publish_event(data, "bad kind!", json!("not-object"), 300);
        assert_eq!(invalid.kind, "event.invalid");
        assert_eq!(invalid.payload, json!({}));
    }

    #[test]
    fn backup_failed_event_triggers_notification_record() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        publish_event(
            data,
            "backup.scheduled.failed",
            json!({ "failureCode": "server-backup.password", "detail": "口令不匹配" }),
            100,
        );
        let notifications = notify::recent_notifications(data, 10);
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0]["kind"], "backup.scheduled.failed");
        assert_eq!(notifications[0]["status"], "skipped");
        assert_eq!(notifications[0]["reason"], "smtp.unconfigured");
    }
}
