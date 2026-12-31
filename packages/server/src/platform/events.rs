//! 宿主事件总线：系统事件先追加到 `data/ops/events.jsonl`（0600、限长压缩），
//! 再分发给内置订阅者（当前：`backup.scheduled.failed` → 失败通知邮件）与
//! 插件清单 `events[]` 声明的只读订阅动作（`Kernel::dispatch_event`，只读投影运行、
//! 不写内核事实；投递元信息落 `data/ops/event-deliveries.json`，0600、原子写、最多 100 条）。
//! 插件自定义事件（`plugin.<插件 id>.<事件 id>`）由宿主 API 或插件动作经
//! `Kernel::plan_plugin_event_publish` 校验后调用同一事件总线发布。
//!
//! 事件载荷只允许脱敏摘要（不写口令、连接串或令牌）；任何订阅者失败都不阻断调用方。

use super::notify;
use hivepost_core::capability::PublishedPluginEvent;
use hivepost_core::kernel::{HostProfile, Kernel};
use hivepost_core::manifest::MAX_EVENT_KIND_CHARS;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const EVENTS_LOG_REL: &str = "ops/events.jsonl";
const MAX_LOG_BYTES: u64 = 256 * 1024;
const MAX_STORED_RECORDS: usize = 200;
const MAX_RECENT_LIMIT: usize = 100;
const DELIVERIES_REL: &str = "ops/event-deliveries.json";
const DELIVERIES_SCHEMA: u32 = 1;
const MAX_DELIVERIES: usize = 100;
const MAX_RECENT_DELIVERIES: usize = 50;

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
        && kind.chars().count() <= MAX_EVENT_KIND_CHARS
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
    dispatch_plugin_subscribers(data_dir, &record);
    super::webhooks::enqueue_event(data_dir, &record.kind, &record.payload, record.at_ms);
    record
}

/// 发布已通过内核校验的插件自定义事件（`event.event` 为完整 `plugin.<插件 id>.<事件 id>`）。
pub fn publish_plugin_event(
    data_dir: &Path,
    event: &PublishedPluginEvent,
    now_ms: u64,
) -> EventRecord {
    let payload = if event.payload.is_object() {
        event.payload.clone()
    } else {
        json!({})
    };
    publish_event(data_dir, &event.event, payload, now_ms)
}

/// 发布一批插件动作产生的自定义事件并写实例审计 `system.event.publish`
/// （只记插件/事件/摘要/字节数与触发路径，不记载荷正文；任何订阅者失败不影响发布结果）。
pub async fn publish_plugin_events(
    state: &super::web::PlatformWebState,
    actor_id: Option<&str>,
    actor_type: &str,
    request_id: Option<&str>,
    via: &str,
    events: &[PublishedPluginEvent],
) {
    for item in events {
        let now_ms = super::site_backup::now_unix_ms();
        let record = publish_plugin_event(&state.data_dir, item, now_ms);
        state
            .auth
            .record_instance_audit(
                actor_id,
                actor_type,
                "system.event.publish",
                "success",
                request_id,
                Some("plugin"),
                Some(&item.plugin_id),
                json!({
                    "pluginId": item.plugin_id,
                    "eventId": item.event_id,
                    "event": record.kind,
                    "via": via,
                    "payloadSha256": item.payload_sha256,
                    "payloadBytes": item.payload_bytes,
                }),
            )
            .await;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeliveryRecord {
    at_ms: u64,
    event_kind: String,
    plugin_id: String,
    subscription_id: String,
    action_id: String,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_bytes: Option<u64>,
    duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeliveriesFile {
    #[serde(default = "default_deliveries_schema")]
    schema: u32,
    #[serde(default)]
    deliveries: Vec<DeliveryRecord>,
}

fn default_deliveries_schema() -> u32 {
    DELIVERIES_SCHEMA
}

impl Default for DeliveriesFile {
    fn default() -> Self {
        Self {
            schema: DELIVERIES_SCHEMA,
            deliveries: Vec::new(),
        }
    }
}

fn deliveries_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DELIVERIES_REL)
}

fn load_deliveries(data_dir: &Path) -> DeliveriesFile {
    let Ok(raw) = fs::read_to_string(deliveries_path(data_dir)) else {
        return DeliveriesFile::default();
    };
    match serde_json::from_str::<DeliveriesFile>(&raw) {
        Ok(file) if file.schema == DELIVERIES_SCHEMA => file,
        _ => DeliveriesFile::default(),
    }
}

fn save_deliveries(data_dir: &Path, file: &DeliveriesFile) -> Result<(), String> {
    let path = deliveries_path(data_dir);
    let dir = path
        .parent()
        .ok_or_else(|| "事件投递记录路径非法".to_string())?;
    fs::create_dir_all(dir).map_err(|error| format!("无法创建事件投递目录：{error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let mut payload = file.clone();
    payload.schema = DELIVERIES_SCHEMA;
    let body = serde_json::to_string_pretty(&payload)
        .map_err(|error| format!("序列化事件投递记录失败：{error}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body).map_err(|error| format!("写入事件投递记录失败：{error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|error| format!("替换事件投递记录失败：{error}"))
}

fn append_delivery_records(data_dir: &Path, records: &[DeliveryRecord]) -> Result<(), String> {
    if records.is_empty() {
        return Ok(());
    }
    let mut file = load_deliveries(data_dir);
    file.deliveries.extend(records.iter().cloned());
    if file.deliveries.len() > MAX_DELIVERIES {
        let excess = file.deliveries.len() - MAX_DELIVERIES;
        file.deliveries.drain(0..excess);
    }
    save_deliveries(data_dir, &file)
}

/// 最近事件投递记录（倒序，最多 50 条）。
pub fn recent_deliveries(data_dir: &Path, limit: usize) -> Vec<Value> {
    let limit = limit.clamp(1, MAX_RECENT_DELIVERIES);
    let mut deliveries = load_deliveries(data_dir).deliveries;
    if deliveries.len() > limit {
        let keep_from = deliveries.len() - limit;
        deliveries.drain(0..keep_from);
    }
    deliveries.reverse();
    deliveries
        .into_iter()
        .filter_map(|record| serde_json::to_value(record).ok())
        .collect()
}

fn dispatch_plugins_dir(data_dir: &Path) -> Option<PathBuf> {
    if let Some(root) = super::site_backup::site_root_from_data_dir(data_dir) {
        let dir = root.join("plugins");
        if dir.is_dir() {
            return Some(dir);
        }
    }
    let fallback = crate::ext::default_plugin_sources();
    if fallback.is_dir() {
        Some(fallback)
    } else {
        None
    }
}

fn dispatch_plugin_subscribers(data_dir: &Path, event: &EventRecord) {
    let Some(plugins_dir) = dispatch_plugins_dir(data_dir) else {
        return;
    };
    let host = HostProfile::new(
        "事件分发宿主",
        env!("CARGO_PKG_VERSION"),
        super::admin_plugins::SERVER_CAPABILITIES,
    );
    let registry_path = std::env::var("HIVEPOST_PUBLISHER_REGISTRY")
        .ok()
        .map(|raw| PathBuf::from(raw.trim()))
        .filter(|path| path.is_file());
    let opened = match registry_path {
        Some(path) => Kernel::open_read_only(data_dir.to_path_buf(), plugins_dir, host)
            .and_then(|kernel| kernel.with_publisher_registry_file(&path)),
        None => Kernel::open_read_only(data_dir.to_path_buf(), plugins_dir, host),
    };
    let Ok(mut kernel) = opened else {
        return;
    };
    let Ok(outcomes) = kernel.dispatch_event(&event.kind, &event.payload, event.at_ms) else {
        return;
    };
    if outcomes.is_empty() {
        return;
    }
    let records: Vec<DeliveryRecord> = outcomes
        .into_iter()
        .map(|outcome| DeliveryRecord {
            at_ms: event.at_ms,
            event_kind: event.kind.clone(),
            plugin_id: outcome.plugin_id,
            subscription_id: outcome.subscription_id,
            action_id: outcome.action_id,
            status: outcome.status,
            error_code: outcome.error_code,
            output_sha256: outcome.output_sha256,
            output_bytes: outcome.output_bytes,
            duration_ms: outcome.duration_ms,
        })
        .collect();
    let _ = append_delivery_records(data_dir, &records);
}

fn notice_for_event(kind: &str, payload: &Value) -> (String, String) {
    let text = |key: &str| {
        payload
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    let from = text("fromVersion").unwrap_or_default();
    let to = text("toVersion")
        .or_else(|| text("version"))
        .unwrap_or_default();
    let version_path = if from.is_empty() {
        if to.is_empty() {
            String::new()
        } else {
            format!("v{to}")
        }
    } else if to.is_empty() {
        format!("v{from}")
    } else {
        format!("v{from} → v{to}")
    };
    let mut detail_parts: Vec<String> = Vec::new();
    if let Some(channel) = text("channel") {
        detail_parts.push(format!("通道 {channel}"));
    }
    if let Some(ext_kind) = text("extensionKind") {
        let id = text("id").unwrap_or_else(|| "—".to_string());
        detail_parts.push(format!("{ext_kind} {id}"));
    }
    if let Some(stage) = text("stage") {
        detail_parts.push(format!("阶段 {stage}"));
    }
    if let Some(reason) = text("reason") {
        detail_parts.push(reason);
    }
    if let Some(code) = text("code") {
        detail_parts.push(format!("错误码 {code}"));
    }
    if let Some(message) = text("message") {
        detail_parts.push(message);
    }
    let title = match kind {
        "system.upgrade.available" => {
            if version_path.is_empty() {
                "有可用更新".to_string()
            } else {
                format!("有可用更新 {version_path}")
            }
        }
        "system.upgrade.succeeded" => {
            if version_path.is_empty() {
                "系统升级成功".to_string()
            } else {
                format!("系统升级成功 {version_path}")
            }
        }
        "system.upgrade.failed" => {
            if version_path.is_empty() {
                "系统升级失败".to_string()
            } else {
                format!("系统升级失败 {version_path}")
            }
        }
        "system.upgrade.rollback" => "系统升级已回滚".to_string(),
        "extension.update.succeeded" => {
            let label = format!(
                "{} {}",
                text("extensionKind").unwrap_or_default(),
                text("id").unwrap_or_default()
            );
            if version_path.is_empty() {
                format!("扩展更新成功 {}", label.trim())
            } else {
                format!("扩展更新成功 {} {version_path}", label.trim())
            }
        }
        "extension.update.failed" => {
            let label = format!(
                "{} {}",
                text("extensionKind").unwrap_or_default(),
                text("id").unwrap_or_default()
            );
            format!("扩展更新失败 {}", label.trim())
        }
        _ => "更新通知".to_string(),
    };
    (title.trim().to_string(), detail_parts.join(" · "))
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
        kind if notify::is_update_event_kind(kind) => {
            notify::notify_upgrade_event(data_dir, &event.kind, &event.payload, now_ms);
            let (title, detail) = notice_for_event(&event.kind, &event.payload);
            let _ = super::notices::push_notice(data_dir, &event.kind, &title, &detail, now_ms);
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

    #[test]
    fn delivery_log_keeps_latest_bounded_records_newest_first() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        let records: Vec<DeliveryRecord> = (0..(MAX_DELIVERIES + 5))
            .map(|index| DeliveryRecord {
                at_ms: index as u64,
                event_kind: "task.succeeded".into(),
                plugin_id: "event-demo".into(),
                subscription_id: format!("sub-{index}"),
                action_id: "on-task".into(),
                status: "ok".into(),
                error_code: None,
                output_sha256: Some("a".repeat(64)),
                output_bytes: Some(12),
                duration_ms: 1,
            })
            .collect();
        append_delivery_records(data, &records).unwrap();
        let stored = load_deliveries(data);
        assert_eq!(stored.deliveries.len(), MAX_DELIVERIES);
        assert_eq!(stored.deliveries.first().unwrap().at_ms, 5);
        let recent = recent_deliveries(data, 3);
        assert_eq!(recent.len(), 3);
        assert_eq!(
            recent[0]["subscriptionId"],
            format!("sub-{}", MAX_DELIVERIES + 4)
        );
        assert_eq!(recent[0]["eventKind"], "task.succeeded");
        assert_eq!(recent[0]["outputBytes"], 12);
        assert!(recent[0].get("errorCode").is_none());
        // 损坏的记录文件回退为空，不阻塞事件发布。
        fs::write(deliveries_path(data), "{broken").unwrap();
        assert!(recent_deliveries(data, 5).is_empty());
    }
}
