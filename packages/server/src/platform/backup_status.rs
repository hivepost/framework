//! 备份调度状态文件摘要（ADR 0110 §5.3 / D9）。
//!
//! 状态文件 `data_dir/ops/backup-status.json` 由 `hivepost-server-ops backup-scheduled`
//! 在每次定时备份后原子写入（目录 0700/文件 0600，`format="hivepost-backup-status"`、
//! `schema=1`），只含摘要，不含口令/连接串/密钥/路径。本模块提供写入与白名单读取；
//! 缺失/损坏一律视为未配置（`configured=false`），不外泄文件内容或路径。
//! 状态文件不进备份闭包/verifier/客户端状态。

use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

pub const BACKUP_STATUS_FORMAT: &str = "hivepost-backup-status";
pub const BACKUP_STATUS_SCHEMA: u32 = 1;
const MAX_STATUS_FILE_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupStatusSummary {
    pub configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failure_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failure_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
}

pub fn status_path(data_dir: &Path) -> PathBuf {
    data_dir.join("ops").join("backup-status.json")
}

fn bounded_label(value: Option<&Value>, max_len: usize) -> Option<String> {
    let raw = value?.as_str()?.trim();
    if raw.is_empty() || raw.len() > max_len {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return None;
    }
    Some(raw.to_string())
}

fn positive_i64(value: Option<&Value>) -> Option<i64> {
    value.and_then(Value::as_i64).filter(|item| *item >= 0)
}

/// 解析状态文件摘要（仅白名单字段；缺失/损坏/超限返回 configured=false）。
pub fn parse_backup_status(bytes: &[u8]) -> BackupStatusSummary {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return BackupStatusSummary::default();
    };
    if value["format"].as_str() != Some(BACKUP_STATUS_FORMAT)
        || value["schema"].as_u64() != Some(BACKUP_STATUS_SCHEMA as u64)
    {
        return BackupStatusSummary::default();
    }
    let Some(last_attempt_at_ms) = positive_i64(Some(&value["lastAttemptAtMs"])) else {
        return BackupStatusSummary::default();
    };
    let Some(last_attempt_ok) = value["lastAttemptOk"].as_bool() else {
        return BackupStatusSummary::default();
    };
    BackupStatusSummary {
        configured: true,
        last_attempt_at_ms: Some(last_attempt_at_ms),
        last_attempt_ok: Some(last_attempt_ok),
        last_success_at_ms: positive_i64(Some(&value["lastSuccessAtMs"])),
        last_failure_at_ms: positive_i64(Some(&value["lastFailureAtMs"])),
        last_failure_code: bounded_label(Some(&value["lastFailureCode"]), 64),
        backup_id: bounded_label(Some(&value["backupId"]), 128),
        verified: value["verified"].as_bool(),
        duration_ms: positive_i64(Some(&value["durationMs"])),
    }
}

/// 读取 `data_dir/ops/backup-status.json` 摘要；文件不存在/超限/非法均视为未配置。
pub fn load_backup_status(data_dir: &Path) -> BackupStatusSummary {
    let path = status_path(data_dir);
    let Ok(metadata) = std::fs::metadata(&path) else {
        return BackupStatusSummary::default();
    };
    if !metadata.is_file() || metadata.len() > MAX_STATUS_FILE_BYTES {
        return BackupStatusSummary::default();
    }
    match std::fs::read(&path) {
        Ok(bytes) => parse_backup_status(&bytes),
        Err(_) => BackupStatusSummary::default(),
    }
}

/// 一次定时备份尝试的结果（写入状态文件用；只含白名单摘要）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupAttemptRecord {
    pub attempt_at_ms: u64,
    pub ok: bool,
    pub backup_id: Option<String>,
    pub verified: Option<bool>,
    pub duration_ms: Option<u64>,
    pub failure_code: Option<String>,
}

/// 清洗失败码/备份 ID：仅 ASCII 字母数字与 `.` `-` `_` `:`，长度 1–64；非法返回 `None`。
pub fn sanitize_status_label(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return None;
    }
    Some(raw.to_string())
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) {}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) {}

/// 原子写入 `data_dir/ops/backup-status.json`：保留上次成功/失败的历史字段，
/// 成功时记录本次备份 ID 与校验结果，失败时只更新最近失败时间与失败码（不含秘密）。
pub fn record_backup_attempt(
    data_dir: &Path,
    record: &BackupAttemptRecord,
) -> Result<(), &'static str> {
    let dir = data_dir.join("ops");
    fs::create_dir_all(&dir).map_err(|_| "backup-status-io")?;
    restrict_dir_permissions(&dir);
    let previous = load_backup_status(data_dir);
    let mut map = serde_json::Map::new();
    map.insert(
        "format".to_string(),
        Value::String(BACKUP_STATUS_FORMAT.to_string()),
    );
    map.insert(
        "schema".to_string(),
        Value::Number(BACKUP_STATUS_SCHEMA.into()),
    );
    map.insert(
        "lastAttemptAtMs".to_string(),
        Value::Number(record.attempt_at_ms.into()),
    );
    map.insert("lastAttemptOk".to_string(), Value::Bool(record.ok));
    if record.ok {
        map.insert(
            "lastSuccessAtMs".to_string(),
            Value::Number(record.attempt_at_ms.into()),
        );
        if let Some(id) = sanitize_status_label(record.backup_id.as_deref()) {
            map.insert("backupId".to_string(), Value::String(id));
        }
        if let Some(verified) = record.verified {
            map.insert("verified".to_string(), Value::Bool(verified));
        }
        if let Some(at) = previous.last_failure_at_ms {
            map.insert("lastFailureAtMs".to_string(), Value::Number(at.into()));
        }
        if let Some(code) = previous.last_failure_code {
            map.insert("lastFailureCode".to_string(), Value::String(code));
        }
    } else {
        map.insert(
            "lastFailureAtMs".to_string(),
            Value::Number(record.attempt_at_ms.into()),
        );
        if let Some(code) = sanitize_status_label(record.failure_code.as_deref()) {
            map.insert("lastFailureCode".to_string(), Value::String(code));
        }
        if let Some(at) = previous.last_success_at_ms {
            map.insert("lastSuccessAtMs".to_string(), Value::Number(at.into()));
        }
        if let Some(id) = previous.backup_id {
            map.insert("backupId".to_string(), Value::String(id));
        }
        if let Some(verified) = previous.verified {
            map.insert("verified".to_string(), Value::Bool(verified));
        }
    }
    if let Some(duration_ms) = record.duration_ms {
        map.insert("durationMs".to_string(), Value::Number(duration_ms.into()));
    }
    let body = serde_json::to_vec_pretty(&Value::Object(map)).map_err(|_| "backup-status-io")?;
    let target = status_path(data_dir);
    let tmp = target.with_extension("json.tmp");
    fs::write(&tmp, body).map_err(|_| "backup-status-io")?;
    restrict_file_permissions(&tmp);
    fs::rename(&tmp, &target).map_err(|_| "backup-status-io")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn status_summary_is_whitelisted_and_fails_closed() {
        let valid = json!({
            "format": "hivepost-backup-status",
            "schema": 1,
            "lastAttemptAtMs": 1700000000000i64,
            "lastAttemptOk": true,
            "lastSuccessAtMs": 1700000000000i64,
            "backupId": "backup-20260101T000000Z",
            "verified": true,
            "durationMs": 1234,
            "secret": "should-not-appear",
            "databaseUrl": "postgres://user:pw@host/db",
        });
        let summary = parse_backup_status(valid.to_string().as_bytes());
        assert!(summary.configured);
        assert_eq!(summary.last_attempt_ok, Some(true));
        assert_eq!(
            summary.backup_id.as_deref(),
            Some("backup-20260101T000000Z")
        );
        assert_eq!(summary.verified, Some(true));
        assert_eq!(summary.duration_ms, Some(1234));
        let text = serde_json::to_string(&summary).unwrap();
        assert!(!text.contains("should-not-appear"));
        assert!(!text.contains("postgres://"));
        assert!(!text.contains("secret"));

        assert!(!parse_backup_status(b"not-json").configured);
        assert!(
            !parse_backup_status(
                json!({"format":"other","schema":1,"lastAttemptAtMs":1,"lastAttemptOk":false})
                    .to_string()
                    .as_bytes()
            )
            .configured
        );
        assert!(!parse_backup_status(
            json!({"format":"hivepost-backup-status","schema":2,"lastAttemptAtMs":1,"lastAttemptOk":false})
                .to_string()
                .as_bytes()
        )
        .configured);
        // 非法失败码（含秘密/路径字符）被丢弃而非回显。
        let dirty = json!({
            "format": "hivepost-backup-status",
            "schema": 1,
            "lastAttemptAtMs": 10,
            "lastAttemptOk": false,
            "lastFailureCode": "password=abc/def",
            "lastFailureAtMs": 10,
        });
        let summary = parse_backup_status(dirty.to_string().as_bytes());
        assert_eq!(summary.last_failure_code, None);
        assert_eq!(summary.last_attempt_ok, Some(false));

        let tmp = tempfile::tempdir().unwrap();
        assert!(!load_backup_status(tmp.path()).configured);
        std::fs::create_dir_all(tmp.path().join("ops")).unwrap();
        std::fs::write(status_path(tmp.path()), valid.to_string()).unwrap();
        assert!(load_backup_status(tmp.path()).configured);
    }

    #[test]
    fn record_attempt_roundtrips_keeps_history_and_sanitizes_labels() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        // 首次失败：写失败时间/失败码；非法失败码（含秘密）被丢弃。
        record_backup_attempt(
            &data_dir,
            &BackupAttemptRecord {
                attempt_at_ms: 1_000,
                ok: false,
                failure_code: Some("server-backup.password".to_string()),
                duration_ms: Some(12),
                ..Default::default()
            },
        )
        .unwrap();
        let failed = load_backup_status(&data_dir);
        assert!(failed.configured);
        assert_eq!(failed.last_attempt_at_ms, Some(1_000));
        assert_eq!(failed.last_attempt_ok, Some(false));
        assert_eq!(failed.last_failure_at_ms, Some(1_000));
        assert_eq!(
            failed.last_failure_code.as_deref(),
            Some("server-backup.password")
        );
        assert_eq!(failed.last_success_at_ms, None);
        assert_eq!(failed.backup_id, None);
        assert_eq!(failed.duration_ms, Some(12));

        // 成功后保留最近失败历史，并记录新备份 ID 与校验状态。
        record_backup_attempt(
            &data_dir,
            &BackupAttemptRecord {
                attempt_at_ms: 2_000,
                ok: true,
                backup_id: Some("scheduled-2000".to_string()),
                verified: Some(true),
                duration_ms: Some(34),
                failure_code: None,
            },
        )
        .unwrap();
        let ok = load_backup_status(&data_dir);
        assert_eq!(ok.last_attempt_at_ms, Some(2_000));
        assert_eq!(ok.last_attempt_ok, Some(true));
        assert_eq!(ok.last_success_at_ms, Some(2_000));
        assert_eq!(ok.last_failure_at_ms, Some(1_000));
        assert_eq!(
            ok.last_failure_code.as_deref(),
            Some("server-backup.password")
        );
        assert_eq!(ok.backup_id.as_deref(), Some("scheduled-2000"));
        assert_eq!(ok.verified, Some(true));
        assert_eq!(ok.duration_ms, Some(34));

        // 再次失败：保留上次成功信息与备份 ID，只更新失败字段；含秘密的失败码被丢弃。
        record_backup_attempt(
            &data_dir,
            &BackupAttemptRecord {
                attempt_at_ms: 3_000,
                ok: false,
                failure_code: Some("password=leak/secret".to_string()),
                duration_ms: Some(5),
                ..Default::default()
            },
        )
        .unwrap();
        let failed_again = load_backup_status(&data_dir);
        assert_eq!(failed_again.last_attempt_at_ms, Some(3_000));
        assert_eq!(failed_again.last_attempt_ok, Some(false));
        assert_eq!(failed_again.last_success_at_ms, Some(2_000));
        assert_eq!(failed_again.last_failure_at_ms, Some(3_000));
        assert_eq!(failed_again.last_failure_code, None);
        assert_eq!(failed_again.backup_id.as_deref(), Some("scheduled-2000"));
        assert_eq!(failed_again.verified, Some(true));

        let raw = fs::read_to_string(status_path(&data_dir)).unwrap();
        assert!(!raw.contains("leak"));
        assert!(!raw.contains("secret"));
        assert_eq!(sanitize_status_label(Some("a b")), None);
        assert_eq!(sanitize_status_label(Some("")), None);
        assert_eq!(sanitize_status_label(Some(&"a".repeat(65))), None);
        assert_eq!(
            sanitize_status_label(Some(" backup-1 ")),
            Some("backup-1".to_string())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(status_path(&data_dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = fs::metadata(data_dir.join("ops"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
    }
}
