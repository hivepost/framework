//! 宿主系统通知：把重要系统事件（如定时备份失败）通过 SMTP 发给「通知接收邮箱」，
//! 并把每次投递结果追加到 `data/ops/notifications.jsonl`（0600，最近若干条，不含敏感内容）。
//!
//! 未配置 SMTP 或未填写通知邮箱时只记录跳过原因，不视为错误；通知失败不影响调用方的
//! 主流程（例如定时备份仍按原错误码返回）。

use super::console;
use super::smtp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const NOTIFICATION_LOG_REL: &str = "ops/notifications.jsonl";
const MAX_LOG_BYTES: u64 = 256 * 1024;
const MAX_STORED_RECORDS: usize = 200;
const MAX_RECENT_LIMIT: usize = 50;
const MAX_TEXT_CHARS: usize = 240;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationRecord {
    pub at_ms: u64,
    pub kind: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    /// `sent` / `skipped` / `failed`。
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
}

pub fn log_path(data_dir: &Path) -> PathBuf {
    data_dir.join(NOTIFICATION_LOG_REL)
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// 发送一条系统通知并记录结果（同步阻塞，适合运维任务或后台线程调用）。
/// 未指定收件人时发往 SMTP 设置里的「通知接收邮箱」。
pub fn notify_event(
    data_dir: &Path,
    kind: &str,
    subject: &str,
    body: &str,
    now_ms: u64,
) -> NotificationRecord {
    deliver_notification(data_dir, None, kind, subject, body, now_ms)
}

/// 发送到指定收件人（账号邮箱：邀请/口令重置等面向用户的邮件），优先于通知接收邮箱。
pub fn notify_recipient(
    data_dir: &Path,
    recipient: &str,
    kind: &str,
    subject: &str,
    body: &str,
    now_ms: u64,
) -> NotificationRecord {
    deliver_notification(
        data_dir,
        Some(recipient.to_string()),
        kind,
        subject,
        body,
        now_ms,
    )
}

fn deliver_notification(
    data_dir: &Path,
    recipient_override: Option<String>,
    kind: &str,
    subject: &str,
    body: &str,
    now_ms: u64,
) -> NotificationRecord {
    let (recipient, status, reason, detail, message_id) = match console::saved_smtp_config(data_dir)
    {
        None => (
            recipient_override.clone(),
            "skipped",
            Some("smtp.unconfigured".to_string()),
            None,
            None,
        ),
        Some(config) => {
            let target = recipient_override
                .clone()
                .or_else(|| config.notify_address.clone());
            match target {
                None => (
                    None,
                    "skipped",
                    Some("recipient.unconfigured".to_string()),
                    None,
                    None,
                ),
                Some(to) => {
                    let mail = smtp::OutgoingMail {
                        to: to.clone(),
                        subject: subject.to_string(),
                        text_body: body.to_string(),
                    };
                    match smtp::send_mail(&config, &mail) {
                        Ok(id) => (Some(to), "sent", None, None, Some(id)),
                        Err(error) => (
                            Some(to),
                            "failed",
                            Some(error.code.to_string()),
                            Some(truncate(&error.message, MAX_TEXT_CHARS)),
                            None,
                        ),
                    }
                }
            }
        }
    };
    let record = NotificationRecord {
        at_ms: now_ms,
        kind: kind.to_string(),
        subject: truncate(subject, MAX_TEXT_CHARS),
        recipient,
        status: status.to_string(),
        reason,
        detail,
        message_id,
    };
    let _ = append_record(data_dir, &record);
    record
}

/// 账号邀请 / 初始账号通知：收件人为账号邮箱，链接可设置口令（一次性、限时）。
pub fn notify_account_invite(
    data_dir: &Path,
    to: &str,
    site_name: &str,
    username: &str,
    link: &str,
    expires_hours: u64,
    now_ms: u64,
) -> NotificationRecord {
    let site = site_name.trim();
    let site = if site.is_empty() { "HivePost" } else { site };
    let subject = format!("[{site}] 账号已创建，请设置口令");
    let body = format!(
        "你好 {username}：\n\n\
         站点「{site}」已为你创建账号（用户名：{username}）。\n\
         请打开下面的链接设置你的登录口令（{expires_hours} 小时内有效，仅可使用一次）：\n\
         {link}\n\n\
         如果这不是你预期的操作，请忽略本邮件并联系站点管理员。\n"
    );
    notify_recipient(data_dir, to, "account.invite", &subject, &body, now_ms)
}

/// 忘记口令重置邮件：收件人为账号邮箱，链接可设置新口令（一次性、限时）。
pub fn notify_password_reset(
    data_dir: &Path,
    to: &str,
    site_name: &str,
    username: &str,
    link: &str,
    expires_minutes: u64,
    now_ms: u64,
) -> NotificationRecord {
    let site = site_name.trim();
    let site = if site.is_empty() { "HivePost" } else { site };
    let subject = format!("[{site}] 重置登录口令");
    let body = format!(
        "你好 {username}：\n\n\
         我们收到了站点「{site}」账号 {username} 的口令重置请求。\n\
         请打开下面的链接设置新口令（{expires_minutes} 分钟内有效，仅可使用一次）：\n\
         {link}\n\n\
         如果这不是你本人的操作，请忽略本邮件；你的当前口令仍然有效。\n"
    );
    notify_recipient(
        data_dir,
        to,
        "account.password-reset",
        &subject,
        &body,
        now_ms,
    )
}

/// 升级 / 扩展更新事件标签（事件订阅与站内提醒共用）。
pub(crate) fn update_event_label(kind: &str) -> &'static str {
    match kind {
        "system.upgrade.available" => "有可用更新",
        "system.upgrade.succeeded" => "升级成功",
        "system.upgrade.failed" => "升级失败",
        "system.upgrade.rollback" => "升级已回滚",
        "extension.update.succeeded" => "扩展更新成功",
        "extension.update.failed" => "扩展更新失败",
        _ => "更新通知",
    }
}

/// 是否属于更新/升级类的宿主事件（写入站内提醒与更新页通知）。
pub(crate) fn is_update_event_kind(kind: &str) -> bool {
    matches!(
        kind,
        "system.upgrade.available"
            | "system.upgrade.succeeded"
            | "system.upgrade.failed"
            | "system.upgrade.rollback"
            | "extension.update.succeeded"
            | "extension.update.failed"
    )
}

/// 升级相关事件通知：订阅 `system.upgrade.*` / `extension.update.*` 事件，发给通知接收邮箱。
pub fn notify_upgrade_event(
    data_dir: &Path,
    kind: &str,
    payload: &Value,
    now_ms: u64,
) -> NotificationRecord {
    let site = console::effective_site_name(data_dir);
    let label = update_event_label(kind);
    let mut details = Vec::new();
    for key in [
        "version",
        "fromVersion",
        "toVersion",
        "extensionKind",
        "id",
        "stage",
        "message",
        "detail",
        "reason",
        "code",
    ] {
        if let Some(value) = payload.get(key).and_then(Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                details.push(format!("{key}: {}", truncate(trimmed, 160)));
            }
        }
    }
    let subject = format!("[{site}] {label}");
    let mut body = format!(
        "站点「{site}」升级通知：{label}\n时间（UTC）：{}\n",
        smtp::format_rfc2822(now_ms / 1000)
    );
    if !details.is_empty() {
        body.push_str(&details.join("\n"));
        body.push('\n');
    }
    body.push_str("请登录站点控制台「设置」查看当前状态与后续操作。\n");
    notify_event(data_dir, kind, &subject, &body, now_ms)
}

fn backup_failure_mail(
    site: &str,
    failure_code: &str,
    detail: &str,
    now_ms: u64,
) -> (String, String) {
    let subject = format!("[{site}] 定时备份失败");
    let body = format!(
        "站点「{site}」的一次定时备份没有成功完成。\n\n\
         时间（UTC）：{}\n\
         错误码：{failure_code}\n\
         说明：{}\n\n\
         最近一次备份状态已写入 data/ops/backup-status.json。\n\
         请登录站点控制台「设置 → 备份」查看计划与最近结果，并检查备份口令、数据库与站点磁盘状态。\n",
        smtp::format_rfc2822(now_ms / 1000),
        truncate(detail, MAX_TEXT_CHARS)
    );
    (subject, body)
}

/// 定时备份失败通知：主题带站点名，正文包含错误码与处理提示。
pub fn notify_backup_failed(
    data_dir: &Path,
    failure_code: &str,
    detail: &str,
    now_ms: u64,
) -> NotificationRecord {
    let site = console::effective_site_name(data_dir);
    let (subject, body) = backup_failure_mail(&site, failure_code, detail, now_ms);
    notify_event(data_dir, "backup.scheduled.failed", &subject, &body, now_ms)
}

fn append_record(data_dir: &Path, record: &NotificationRecord) -> std::io::Result<()> {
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
        .map(|m| m.len() > MAX_LOG_BYTES)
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

/// 整理通知日志到最多保留最近 200 条，返回移除的旧记录数（供通用任务调用）。
pub fn compact_notifications(data_dir: &Path) -> Result<usize, String> {
    let path = log_path(data_dir);
    if !path.exists() {
        return Ok(0);
    }
    let raw = fs::read_to_string(&path).map_err(|error| error.to_string())?;
    let count = raw.lines().filter(|line| !line.trim().is_empty()).count();
    if count <= MAX_STORED_RECORDS {
        return Ok(0);
    }
    compact_log(&path).map_err(|error| error.to_string())?;
    Ok(count - MAX_STORED_RECORDS)
}

/// 最近通知记录（按时间倒序，最多 50 条）。
pub fn recent_notifications(data_dir: &Path, limit: usize) -> Vec<Value> {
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
    fn records_skipped_notifications_and_returns_recent_newest_first() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        let first = notify_event(data, "test.one", "主题一", "正文", 100);
        assert_eq!(first.status, "skipped");
        assert_eq!(first.reason.as_deref(), Some("smtp.unconfigured"));

        fs::create_dir_all(data.join("console")).unwrap();
        fs::write(
            data.join("console/settings.json"),
            r#"{"schema":1,"smtp":{"host":"127.0.0.1","port":2525,"security":"none","fromAddress":"noreply@example.com"}}"#,
        )
        .unwrap();
        let second = notify_event(data, "test.two", "主题二", "正文", 200);
        assert_eq!(second.status, "skipped");
        assert_eq!(second.reason.as_deref(), Some("recipient.unconfigured"));

        let recent = recent_notifications(data, 10);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0]["kind"], "test.two");
        assert_eq!(recent[0]["atMs"], 200);
        assert_eq!(recent[1]["kind"], "test.one");
        let limited = recent_notifications(data, 1);
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0]["kind"], "test.two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(log_path(data)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn backup_failure_mail_contains_site_code_and_utc_time() {
        let (subject, body) =
            backup_failure_mail("演示站点", "server-backup.password", "口令不匹配", 0);
        assert_eq!(subject, "[演示站点] 定时备份失败");
        assert!(body.contains("站点「演示站点」"));
        assert!(body.contains("错误码：server-backup.password"));
        assert!(body.contains("说明：口令不匹配"));
        assert!(body.contains("Thu, 01 Jan 1970 00:00:00 +0000"));
        assert!(body.contains("设置 → 备份"));

        let tmp = tempdir().unwrap();
        let record = notify_backup_failed(tmp.path(), "server-backup.password", "口令不匹配", 0);
        assert_eq!(record.kind, "backup.scheduled.failed");
        assert_eq!(record.status, "skipped");
        assert!(record.subject.ends_with("定时备份失败"));
        let raw = fs::read_to_string(log_path(tmp.path())).unwrap();
        assert!(raw.contains("backup.scheduled.failed"));
    }
}
