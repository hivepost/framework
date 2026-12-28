//! 备份调度状态文件摘要（ADR 0110 §5.3 / D9）。
//!
//! 状态文件 `data_dir/ops/backup-status.json` 由 `scripts/server/backup-scheduled.sh` 原子写入
//! （目录 0700/文件 0600，`format="hivepost-backup-status"`、`schema=1`），只含摘要，
//! 不含口令/连接串/密钥/路径。本模块只读取白名单字段；缺失/损坏一律视为未配置（`configured=false`），
//! 不外泄文件内容或路径。状态文件不进备份闭包/verifier/客户端状态。

use serde::Serialize;
use serde_json::Value;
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
}
