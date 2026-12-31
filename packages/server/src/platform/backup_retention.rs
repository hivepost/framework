//! 手动/上传/手动命名备份的保留策略：配置、只读预览与受保护的清理执行。
//!
//! 保留策略只作用于普通备份（非 `scheduled-*`、非 `pre-restore-*`，且未被
//! `.restore-plan.json` 引用）；`scheduled-*` 继续由 `backup_schedule` 自己的 retention
//! 管理，`pre-restore-*`、恢复计划引用备份与升级回滚点永不被本策略清理。
//! 执行清理前获取定时备份独占锁，避免与正在运行的定时备份任务并发。

use super::{backup_schedule, site_backup};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

pub const MAX_KEEP_COUNT: u32 = 100;
pub const MAX_KEEP_DAYS: u32 = 3650;
const DEFAULT_KEEP_COUNT: u32 = 7;
const DEFAULT_KEEP_DAYS: u32 = 30;
const SCAN_LIMIT: usize = 10_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RetentionMode {
    #[default]
    Count,
    Days,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRetentionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: RetentionMode,
    #[serde(default = "default_keep_count")]
    pub keep_count: u32,
    #[serde(default = "default_keep_days")]
    pub keep_days: u32,
}

fn default_keep_count() -> u32 {
    DEFAULT_KEEP_COUNT
}

fn default_keep_days() -> u32 {
    DEFAULT_KEEP_DAYS
}

impl Default for BackupRetentionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: RetentionMode::Count,
            keep_count: DEFAULT_KEEP_COUNT,
            keep_days: DEFAULT_KEEP_DAYS,
        }
    }
}

impl BackupRetentionConfig {
    /// 策略生效时的保留上限（份数或天数）；未启用或为 0 时返回 0（不自动清理）。
    pub fn effective_limit(&self) -> u32 {
        if !self.enabled {
            return 0;
        }
        match self.mode {
            RetentionMode::Count => self.keep_count,
            RetentionMode::Days => self.keep_days,
        }
    }

    pub fn is_active(&self) -> bool {
        self.effective_limit() > 0
    }
}

pub fn validate_retention(config: &BackupRetentionConfig) -> Result<(), String> {
    if config.keep_count > MAX_KEEP_COUNT {
        return Err(format!(
            "保留份数需为 0–{MAX_KEEP_COUNT}（0 表示不自动清理）"
        ));
    }
    if config.keep_days > MAX_KEEP_DAYS {
        return Err(format!(
            "保留天数需为 0–{MAX_KEEP_DAYS}（0 表示不自动清理）"
        ));
    }
    Ok(())
}

pub fn retention_limits() -> Value {
    json!({
        "maxKeepCount": MAX_KEEP_COUNT,
        "maxKeepDays": MAX_KEEP_DAYS,
        "defaultKeepCount": DEFAULT_KEEP_COUNT,
        "defaultKeepDays": DEFAULT_KEEP_DAYS,
        "modes": ["count", "days"],
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedBackupView {
    pub name: String,
    pub reason: &'static str,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionPlanView {
    pub active: bool,
    pub mode: RetentionMode,
    pub limit: u32,
    pub cutoff_at_ms: Option<u64>,
    pub candidates: Vec<site_backup::BackupEntry>,
    pub protected: Vec<ProtectedBackupView>,
    pub candidate_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionCleanupReport {
    pub removed: Vec<String>,
    pub removed_bytes: u64,
    pub protected_count: usize,
    pub failed: Vec<String>,
}

/// 只读计算保留策略将清理的备份：按创建时间从新到旧（上传/手动命名同一规则），
/// `scheduled-*`、`pre-restore-*` 与 `.restore-plan.json` 引用的备份受保护且不占保留名额。
pub fn plan_retention(
    data_dir: &Path,
    config: &BackupRetentionConfig,
    now_ms: u64,
) -> RetentionPlanView {
    let limit = config.effective_limit();
    let active = limit > 0;
    let plan_backup = site_backup::read_restore_plan(data_dir).map(|plan| plan.backup_name);
    let entries = site_backup::list_backups(data_dir, SCAN_LIMIT);
    let mut protected = Vec::new();
    let mut eligible = Vec::new();
    for entry in entries {
        let protection = if plan_backup.as_deref() == Some(entry.name.as_str()) {
            Some("restore-plan")
        } else if site_backup::is_pre_restore_backup(&entry.name) {
            Some("pre-restore")
        } else if site_backup::is_scheduled_backup(&entry.name) {
            Some("scheduled")
        } else {
            None
        };
        if let Some(reason) = protection {
            protected.push(ProtectedBackupView {
                name: entry.name,
                reason,
                created_at_ms: entry.created_at_ms,
            });
        } else {
            eligible.push(entry);
        }
    }
    let mut candidates = Vec::new();
    let mut cutoff_at_ms = None;
    if active {
        match config.mode {
            RetentionMode::Count => {
                for (index, entry) in eligible.into_iter().enumerate() {
                    if index >= limit as usize {
                        candidates.push(entry);
                    }
                }
            }
            RetentionMode::Days => {
                let window_ms = u64::from(limit).saturating_mul(DAY_MS);
                let cutoff = now_ms.saturating_sub(window_ms);
                cutoff_at_ms = Some(cutoff);
                for entry in eligible {
                    if entry.created_at_ms < cutoff {
                        candidates.push(entry);
                    }
                }
            }
        }
    }
    candidates.sort_by(|a, b| {
        a.created_at_ms
            .cmp(&b.created_at_ms)
            .then_with(|| a.name.cmp(&b.name))
    });
    let candidate_bytes = candidates.iter().map(|entry| entry.size_bytes).sum();
    RetentionPlanView {
        active,
        mode: config.mode,
        limit,
        cutoff_at_ms,
        candidates,
        protected,
        candidate_bytes,
    }
}

/// 执行清理：仅删除策略命中的普通备份；策略未启用/上限为 0 时拒绝，定时备份任务持锁时
/// 返回忙（不删任何文件）。每个候选删除前都重新校验仍在 backups 根目录下且为合法直系子目录。
pub fn execute_retention(
    data_dir: &Path,
    config: &BackupRetentionConfig,
) -> Result<RetentionCleanupReport, &'static str> {
    execute_retention_at(data_dir, config, site_backup::now_unix_ms())
}

pub fn execute_retention_at(
    data_dir: &Path,
    config: &BackupRetentionConfig,
    now_ms: u64,
) -> Result<RetentionCleanupReport, &'static str> {
    if validate_retention(config).is_err() {
        return Err("backup.retention-config");
    }
    if !config.is_active() {
        return Err("backup.retention-inactive");
    }
    let _lock =
        backup_schedule::acquire_schedule_lock(data_dir).map_err(|_| "backup.scheduled-busy")?;
    let plan = plan_retention(data_dir, config, now_ms);
    let root = site_backup::backups_dir(data_dir);
    let protected_count = plan.protected.len();
    let mut report = RetentionCleanupReport {
        removed: Vec::new(),
        removed_bytes: 0,
        protected_count,
        failed: Vec::new(),
    };
    for entry in plan.candidates {
        match site_backup::remove_backup_dir(&root, &entry.name) {
            Ok(()) => {
                report.removed.push(entry.name);
                report.removed_bytes = report.removed_bytes.saturating_add(entry.size_bytes);
            }
            Err("not-found") => {}
            Err(_) => report.failed.push(entry.name),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn write_backup(root: &Path, name: &str, created: u64, payload: &[u8]) {
        let dir = root.join("backups").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("manifest.json"),
            json!({
                "format": "hivepost-server-backup",
                "formatVersion": 2,
                "createdAtMs": created,
            })
            .to_string(),
        )
        .unwrap();
        fs::write(dir.join("kernel.hpbak"), payload).unwrap();
    }

    fn write_plan(data_dir: &Path, backup_name: &str) {
        let plan = site_backup::RestorePlan {
            schema: site_backup::RESTORE_PLAN_SCHEMA,
            backup_name: backup_name.to_string(),
            backup_created_at_ms: 1,
            requested_by: "owner".to_string(),
            requested_at_ms: 1,
            program_version: "0.4.0".to_string(),
        };
        site_backup::write_restore_plan(data_dir, &plan).unwrap();
    }

    fn names(entries: &[site_backup::BackupEntry]) -> Vec<String> {
        entries.iter().map(|entry| entry.name.clone()).collect()
    }

    #[test]
    fn retention_config_validates_and_reports_inactive_when_zero_or_disabled() {
        let default = BackupRetentionConfig::default();
        assert!(!default.enabled);
        assert_eq!(default.mode, RetentionMode::Count);
        assert_eq!(default.keep_count, DEFAULT_KEEP_COUNT);
        assert_eq!(default.keep_days, DEFAULT_KEEP_DAYS);
        validate_retention(&default).unwrap();
        assert!(!default.is_active());

        let value = serde_json::to_value(&default).unwrap();
        assert_eq!(
            value,
            json!({
                "enabled": false,
                "mode": "count",
                "keepCount": 7,
                "keepDays": 30
            })
        );
        let parsed: BackupRetentionConfig = serde_json::from_value(json!({
            "enabled": true,
            "mode": "days",
            "keepCount": 3,
            "keepDays": 14
        }))
        .unwrap();
        assert!(parsed.is_active());
        assert_eq!(parsed.effective_limit(), 14);
        validate_retention(&parsed).unwrap();

        let zero = BackupRetentionConfig {
            enabled: true,
            mode: RetentionMode::Count,
            keep_count: 0,
            keep_days: 14,
        };
        validate_retention(&zero).unwrap();
        assert!(!zero.is_active(), "0 份等同不自动清理");
        for bad in [
            BackupRetentionConfig {
                keep_count: MAX_KEEP_COUNT + 1,
                ..Default::default()
            },
            BackupRetentionConfig {
                keep_days: MAX_KEEP_DAYS + 1,
                ..Default::default()
            },
        ] {
            assert!(validate_retention(&bad).is_err());
        }
    }

    #[test]
    fn plan_count_mode_protects_special_backups_and_does_not_count_them() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("site");
        let data_dir = root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        write_backup(&root, "backup-100", 100, b"a");
        write_backup(&root, "backup-200", 200, b"bb");
        write_backup(&root, "uploaded-300", 300, b"ccc");
        write_backup(&root, "manual-named", 400, b"dddd");
        write_backup(&root, "scheduled-999", 999, b"s");
        write_backup(&root, "pre-restore-150", 150, b"p");
        write_backup(&root, "backup-plan", 50, b"plan");
        write_plan(&data_dir, "backup-plan");

        let config = BackupRetentionConfig {
            enabled: true,
            mode: RetentionMode::Count,
            keep_count: 2,
            keep_days: 30,
        };
        let plan = plan_retention(&data_dir, &config, 1_000);
        assert!(plan.active);
        assert_eq!(plan.limit, 2);
        // 普通备份按新到旧：manual-named(400)、uploaded-300(300) 保留 2 份；
        // 更旧的 backup-200、backup-100 进入待清理。
        assert_eq!(
            names(&plan.candidates),
            vec!["backup-100", "backup-200"],
            "待清理按最旧优先"
        );
        let protected_reasons: Vec<(&str, &str)> = plan
            .protected
            .iter()
            .map(|item| (item.name.as_str(), item.reason))
            .collect();
        assert!(protected_reasons.contains(&("scheduled-999", "scheduled")));
        assert!(protected_reasons.contains(&("pre-restore-150", "pre-restore")));
        assert!(protected_reasons.contains(&("backup-plan", "restore-plan")));
        assert!(plan.candidate_bytes > 0);
        assert_eq!(plan.cutoff_at_ms, None);

        // 关闭策略：无候选。
        let disabled = BackupRetentionConfig {
            enabled: false,
            ..config.clone()
        };
        let plan_off = plan_retention(&data_dir, &disabled, 1_000);
        assert!(!plan_off.active);
        assert!(plan_off.candidates.is_empty());
    }

    #[test]
    fn plan_days_mode_uses_age_cutoff_and_execute_removes_only_candidates() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("site");
        let data_dir = root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let now = 100 * DAY_MS;
        write_backup(&root, "backup-40d", now - 40 * DAY_MS, b"old1");
        write_backup(&root, "backup-10d", now - 10 * DAY_MS, b"old2");
        write_backup(&root, "backup-1d", now - DAY_MS, b"new1");
        write_backup(&root, "pre-restore-old", now - 90 * DAY_MS, b"pre");
        write_backup(&root, "scheduled-old", now - 90 * DAY_MS, b"sch");
        write_backup(&root, "backup-plan", now - 90 * DAY_MS, b"pln");
        write_plan(&data_dir, "backup-plan");

        let config = BackupRetentionConfig {
            enabled: true,
            mode: RetentionMode::Days,
            keep_count: 7,
            keep_days: 7,
        };
        let plan = plan_retention(&data_dir, &config, now);
        assert_eq!(plan.cutoff_at_ms, Some(now - 7 * DAY_MS));
        assert_eq!(
            names(&plan.candidates),
            vec!["backup-40d", "backup-10d"],
            "仅早于 7 天的普通备份命中"
        );
        let expected_bytes = plan.candidate_bytes;
        assert!(expected_bytes > 0);

        let report = execute_retention_at(&data_dir, &config, now).unwrap();
        assert_eq!(report.removed, vec!["backup-40d", "backup-10d"]);
        assert_eq!(report.removed_bytes, expected_bytes);
        assert!(report.failed.is_empty());
        assert_eq!(report.protected_count, 3);
        for kept in [
            "backup-1d",
            "pre-restore-old",
            "scheduled-old",
            "backup-plan",
        ] {
            assert!(root.join("backups").join(kept).is_dir(), "{kept} 应保留");
        }
        assert!(!root.join("backups/backup-40d").exists());
        assert!(!root.join("backups/backup-10d").exists());
        // 升级回滚点/备份根外目录不受影响。
        assert!(root.join("backups/.restore-plan.json").is_file());

        // 未启用/0 上限时拒绝执行且不删任何文件。
        let inactive = BackupRetentionConfig {
            enabled: true,
            mode: RetentionMode::Days,
            keep_days: 0,
            ..config.clone()
        };
        assert_eq!(
            execute_retention_at(&data_dir, &inactive, now).err(),
            Some("backup.retention-inactive")
        );
        assert!(root.join("backups/backup-1d").is_dir());

        // 定时备份任务持锁时拒绝清理。
        let guard = backup_schedule::acquire_schedule_lock(&data_dir).unwrap();
        assert_eq!(
            execute_retention_at(&data_dir, &config, now).err(),
            Some("backup.scheduled-busy")
        );
        drop(guard);
    }

    #[test]
    fn remove_backup_dir_rejects_traversal_symlinks_and_non_backups() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("site");
        let backups = root.join("backups");
        fs::create_dir_all(&backups).unwrap();
        fs::create_dir_all(root.join("victim")).unwrap();
        fs::write(root.join("victim/keep.txt"), b"keep").unwrap();
        write_backup(&root, "backup-1", 1, b"x");

        assert_eq!(
            site_backup::remove_backup_dir(&backups, "../victim"),
            Err("invalid-name")
        );
        assert_eq!(
            site_backup::remove_backup_dir(&backups, "missing"),
            Err("not-found")
        );
        // 无 manifest 的普通目录不算备份，拒绝删除。
        fs::create_dir_all(backups.join("not-a-backup")).unwrap();
        assert_eq!(
            site_backup::remove_backup_dir(&backups, "not-a-backup"),
            Err("not-found")
        );
        assert!(backups.join("not-a-backup").is_dir());
        // 符号链接指向备份根外：canonical 父目录不在备份根，拒绝。
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("victim"), backups.join("link-out")).unwrap();
            assert_eq!(
                site_backup::remove_backup_dir(&backups, "link-out"),
                Err("outside-root")
            );
            assert!(root.join("victim/keep.txt").is_file());
        }
        site_backup::remove_backup_dir(&backups, "backup-1").unwrap();
        assert!(!backups.join("backup-1").exists());
        assert!(root.join("victim/keep.txt").is_file());
    }
}
