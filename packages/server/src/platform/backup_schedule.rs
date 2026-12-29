//! 定时备份调度：ops 一次性执行器（`hivepost-server-ops backup-scheduled`）与控制台
//! 计划视图/部署片段生成。
//!
//! 定时任务由系统调度器（systemd timer / cron / Windows 任务计划）按控制台生成的配置
//! 周期调用 `backup-scheduled`：先取独占文件锁防重叠 → `create_backup` 写入
//! `backups/scheduled-<ms>/` → `verify_backup` 只读校验 → 写 `data/ops/backup-status.json`
//! → 成功后只清理超出保留份数的 `scheduled-*` 备份（绝不删手动/上传/恢复前备份，也不删
//! 恢复计划正在引用的备份）。失败也写失败状态（只含白名单错误码）并返回非零退出码。
//! 本模块不保存口令；口令只来自 `--password-file`。

use super::backup::{create_backup, verify_backup, CreateBackupOptions};
use super::backup_status::{record_backup_attempt, BackupAttemptRecord, BackupStatusSummary};
use super::site_backup;
use super::PlatformError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const DEFAULT_INTERVAL_HOURS: u32 = 24;
pub const DEFAULT_RETENTION: u32 = 7;
pub const MIN_INTERVAL_HOURS: u32 = 1;
pub const MAX_INTERVAL_HOURS: u32 = 168;
pub const MIN_RETENTION: u32 = 1;
pub const MAX_RETENTION: u32 = 30;
/// 定时备份名称前缀；保留清理只触碰这个前缀的备份。
pub const SCHEDULED_PREFIX: &str = "scheduled-";
pub const SCHEDULE_LOCK_FILE: &str = "backup-scheduled.lock";
const MAX_PRUNE_SCAN: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupScheduleConfig {
    pub enabled: bool,
    pub interval_hours: u32,
    pub retention: u32,
}

impl Default for BackupScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: DEFAULT_INTERVAL_HOURS,
            retention: DEFAULT_RETENTION,
        }
    }
}

pub fn validate_schedule(config: &BackupScheduleConfig) -> Result<(), String> {
    if !(MIN_INTERVAL_HOURS..=MAX_INTERVAL_HOURS).contains(&config.interval_hours) {
        return Err(format!(
            "备份间隔需为 {MIN_INTERVAL_HOURS}–{MAX_INTERVAL_HOURS} 小时"
        ));
    }
    if !(MIN_RETENTION..=MAX_RETENTION).contains(&config.retention) {
        return Err(format!("保留份数需为 {MIN_RETENTION}–{MAX_RETENTION} 份"));
    }
    Ok(())
}

pub fn schedule_limits() -> Value {
    json!({
        "minIntervalHours": MIN_INTERVAL_HOURS,
        "maxIntervalHours": MAX_INTERVAL_HOURS,
        "minRetention": MIN_RETENTION,
        "maxRetention": MAX_RETENTION,
        "defaultIntervalHours": DEFAULT_INTERVAL_HOURS,
        "defaultRetention": DEFAULT_RETENTION,
    })
}

/// 定时备份目录名（同一毫秒冲突时追加 `-1`、`-2`…）。
pub fn schedule_backup_name(attempt_at_ms: u64) -> String {
    format!("{SCHEDULED_PREFIX}{attempt_at_ms}")
}

fn allocate_scheduled_name(backups_root: &Path, attempt_at_ms: u64) -> Option<String> {
    let base = schedule_backup_name(attempt_at_ms);
    if !backups_root.join(&base).exists() {
        return Some(base);
    }
    for attempt in 1..=100u32 {
        let candidate = format!("{base}-{attempt}");
        if !backups_root.join(&candidate).exists() {
            return Some(candidate);
        }
    }
    None
}

/// 定时备份独占锁（进程退出自动释放；不依赖残留锁文件判断）。
pub struct ScheduleLock {
    _file: fs::File,
}

/// 获取 `data/ops/backup-scheduled.lock` 的独占锁；已被其他进程/任务持有时返回
/// `backup.scheduled-busy`。
pub fn acquire_schedule_lock(data_dir: &Path) -> Result<ScheduleLock, &'static str> {
    let dir = data_dir.join("ops");
    fs::create_dir_all(&dir).map_err(|_| "backup.lock-io")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let path = dir.join(SCHEDULE_LOCK_FILE);
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|_| "backup.lock-io")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    match file.try_lock() {
        Ok(()) => Ok(ScheduleLock { _file: file }),
        Err(fs::TryLockError::WouldBlock) => Err("backup.scheduled-busy"),
        Err(fs::TryLockError::Error(_)) => Err("backup.lock-io"),
    }
}

/// 清理超出 `retention` 份的旧 `scheduled-*` 备份（按清单创建时间倒序保留最新）。
/// 受保护：恢复计划引用的备份、任何非 `scheduled-` 前缀（手动/上传/恢复前）备份。
pub fn prune_scheduled_backups(
    data_dir: &Path,
    retention: u32,
) -> Result<Vec<String>, &'static str> {
    let root = site_backup::backups_dir(data_dir);
    let protected = site_backup::read_restore_plan(data_dir).map(|plan| plan.backup_name);
    let entries = site_backup::list_backups(data_dir, MAX_PRUNE_SCAN);
    let mut kept = 0usize;
    let mut removed = Vec::new();
    for entry in entries {
        if !entry.name.starts_with(SCHEDULED_PREFIX)
            || !site_backup::is_valid_backup_name(&entry.name)
        {
            continue;
        }
        if protected.as_deref() == Some(entry.name.as_str()) {
            continue;
        }
        if kept < retention as usize {
            kept += 1;
            continue;
        }
        let dir = root.join(&entry.name);
        if let Ok(canonical_root) = fs::canonicalize(&root) {
            if let Ok(canonical_dir) = fs::canonicalize(&dir) {
                if canonical_dir.parent() == Some(canonical_root.as_path())
                    && fs::remove_dir_all(&canonical_dir).is_ok()
                {
                    removed.push(entry.name);
                }
            }
        }
    }
    Ok(removed)
}

pub struct ScheduledBackupOptions<'a> {
    pub data_dir: &'a Path,
    pub plugins_dir: &'a Path,
    pub database_url: &'a str,
    pub password: &'a str,
    pub retention: u32,
    pub publisher_registry: Option<&'a Path>,
    pub host_platform_key: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduledBackupReport {
    pub ok: bool,
    pub backup_name: String,
    pub backup_id: String,
    pub created_at_ms: u64,
    pub verified: bool,
    pub duration_ms: u64,
    pub retention: u32,
    pub pruned: Vec<String>,
    pub status_written: bool,
}

fn scheduled_err(code: &'static str, message: impl Into<String>) -> PlatformError {
    PlatformError::new(code, message)
}

/// 执行一次定时备份（由系统定时任务调用）：锁 → 备份 → 校验 → 写状态 → 保留清理。
/// 失败时写失败状态（时间/耗时/白名单错误码）并返回错误；锁冲突不覆盖状态。
pub async fn run_scheduled_backup(
    opts: ScheduledBackupOptions<'_>,
) -> Result<ScheduledBackupReport, PlatformError> {
    if opts.password.is_empty() {
        return Err(scheduled_err("backup.scheduled-config", "备份口令不能为空"));
    }
    if !(MIN_RETENTION..=MAX_RETENTION).contains(&opts.retention) {
        return Err(scheduled_err(
            "backup.scheduled-config",
            format!("保留份数需为 {MIN_RETENTION}–{MAX_RETENTION} 份"),
        ));
    }
    let _guard = match acquire_schedule_lock(opts.data_dir) {
        Ok(guard) => guard,
        Err(code) => {
            return Err(scheduled_err(
                code,
                "已有定时备份任务正在运行，本次跳过（未改动备份状态）",
            ));
        }
    };
    let started = Instant::now();
    let attempt_at_ms = site_backup::now_unix_ms();
    let backups_root = site_backup::backups_dir(opts.data_dir);
    let Some(name) = (match fs::create_dir_all(&backups_root) {
        Ok(()) => allocate_scheduled_name(&backups_root, attempt_at_ms),
        Err(_) => None,
    }) else {
        let duration_ms = started.elapsed().as_millis() as u64;
        let status_written = record_backup_attempt(
            opts.data_dir,
            &BackupAttemptRecord {
                attempt_at_ms,
                ok: false,
                failure_code: Some("server-backup.io".to_string()),
                duration_ms: Some(duration_ms),
                ..Default::default()
            },
        )
        .is_ok();
        super::events::publish_event(
            opts.data_dir,
            "backup.scheduled.failed",
            json!({ "failureCode": "server-backup.io", "detail": "无法准备备份目录" }),
            attempt_at_ms,
        );
        return Err(scheduled_err(
            "server-backup.io",
            format!(
                "无法准备备份目录（状态{}）",
                if status_written {
                    "已记录"
                } else {
                    "写入失败"
                }
            ),
        ));
    };
    let out_dir = backups_root.join(&name);
    let mut created = false;
    let outcome: Result<(), PlatformError> = async {
        create_backup(CreateBackupOptions {
            data_dir: opts.data_dir,
            plugins_dir: opts.plugins_dir,
            publisher_registry: opts.publisher_registry,
            database_url: opts.database_url,
            password: opts.password,
            out_dir: &out_dir,
            host_platform_key: opts.host_platform_key,
        })
        .await?;
        created = true;
        verify_backup(&out_dir, opts.password)?;
        Ok(())
    }
    .await;
    let duration_ms = started.elapsed().as_millis() as u64;
    match outcome {
        Ok(()) => {
            let pruned = prune_scheduled_backups(opts.data_dir, opts.retention).unwrap_or_default();
            let status_written = record_backup_attempt(
                opts.data_dir,
                &BackupAttemptRecord {
                    attempt_at_ms,
                    ok: true,
                    backup_id: Some(name.clone()),
                    verified: Some(true),
                    duration_ms: Some(duration_ms),
                    failure_code: None,
                },
            )
            .is_ok();
            super::events::publish_event(
                opts.data_dir,
                "backup.scheduled.succeeded",
                json!({
                    "backupId": &name,
                    "durationMs": duration_ms,
                    "pruned": pruned.len(),
                }),
                attempt_at_ms,
            );
            Ok(ScheduledBackupReport {
                ok: true,
                backup_id: name.clone(),
                backup_name: name,
                created_at_ms: attempt_at_ms,
                verified: true,
                duration_ms,
                retention: opts.retention,
                pruned,
                status_written,
            })
        }
        Err(error) => {
            if created {
                let _ = fs::remove_dir_all(&out_dir);
            }
            let status_written = record_backup_attempt(
                opts.data_dir,
                &BackupAttemptRecord {
                    attempt_at_ms,
                    ok: false,
                    failure_code: Some(error.code.to_string()),
                    duration_ms: Some(duration_ms),
                    ..Default::default()
                },
            )
            .is_ok();
            super::events::publish_event(
                opts.data_dir,
                "backup.scheduled.failed",
                json!({ "failureCode": error.code, "detail": &error.message }),
                attempt_at_ms,
            );
            Err(scheduled_err(
                error.code,
                format!(
                    "{}（状态{}）",
                    error.message,
                    if status_written {
                        "已记录"
                    } else {
                        "写入失败"
                    }
                ),
            ))
        }
    }
}

/// 计划视图：下一次预计时间、是否逾期/疑似未运行、告警列表（供控制台备份卡展示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SchedulePlanView {
    pub next_due_at_ms: Option<u64>,
    pub overdue: bool,
    pub stale: bool,
    pub warnings: Vec<String>,
}

pub fn schedule_plan_view(
    now_ms: u64,
    config: &BackupScheduleConfig,
    status: &BackupStatusSummary,
) -> SchedulePlanView {
    let mut warnings = Vec::new();
    let mut next_due_at_ms = None;
    let mut overdue = false;
    let mut stale = false;
    let interval_ms = u64::from(config.interval_hours) * 3_600_000;
    if config.enabled {
        match status.last_attempt_at_ms {
            Some(last) => {
                let last = u64::try_from(last).unwrap_or(0);
                let due = last.saturating_add(interval_ms);
                next_due_at_ms = Some(due);
                overdue = now_ms > due;
                stale = now_ms > last.saturating_add(interval_ms.saturating_mul(2));
                if stale {
                    warnings.push(
                        "已启用定时备份但超过 2 个周期没有新的执行记录：请确认系统定时任务已按下方配置安装并运行。"
                            .to_string(),
                    );
                }
                if status.last_attempt_ok == Some(false) {
                    let suffix = status
                        .last_failure_code
                        .as_ref()
                        .map(|code| format!("（{code}）"))
                        .unwrap_or_default();
                    warnings.push(format!(
                        "最近一次定时备份失败{suffix}，请检查备份口令、数据库与站点状态。"
                    ));
                }
            }
            None => {
                warnings.push(
                    "已启用定时备份但还没有执行记录：请按下方配置安装系统定时任务，首次执行结果会显示在这里。"
                        .to_string(),
                );
            }
        }
    }
    SchedulePlanView {
        next_due_at_ms,
        overdue,
        stale,
        warnings,
    }
}

/// 控制台展示用：`hivepost-server-ops` 同目录可执行文件路径（找不到时退回裸命令名）。
pub fn ops_binary_path() -> PathBuf {
    let name = if cfg!(windows) {
        "hivepost-server-ops.exe"
    } else {
        "hivepost-server-ops"
    };
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

fn systemd_arg(raw: &str) -> String {
    let escaped = raw.replace('%', "%%");
    if escaped
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\\')
    {
        format!("\"{}\"", escaped.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        escaped
    }
}

fn shell_arg(raw: &str) -> String {
    if raw.is_empty() {
        return "''".to_string();
    }
    if raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./\\:@".contains(c))
    {
        raw.to_string()
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

fn windows_arg(raw: &str) -> String {
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || "\"&|<>^".contains(c))
    {
        format!("\"{}\"", raw.replace('"', "\\\""))
    } else {
        raw.to_string()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploySnippets {
    pub available: bool,
    pub reason: Option<String>,
    pub site_dir: Option<String>,
    pub ops_binary: String,
    pub password_file: Option<String>,
    pub systemd_service: Option<String>,
    pub systemd_timer: Option<String>,
    pub systemd_enable: Option<String>,
    pub cron: Option<String>,
    pub cron_note: Option<String>,
    pub schtasks: Option<String>,
    pub schtasks_note: Option<String>,
    pub notes: Vec<String>,
}

/// 生成可复制的定时任务部署片段（systemd timer / cron / Windows schtasks）。
/// 仅站点目录模式可生成（`--site-dir` 从 `config/hivepost.json` 读取数据库连接串）；
/// 口令文件路径为站点内约定占位（`config/backup-password`），片段与响应绝不包含口令。
pub fn deploy_snippets(
    config: &BackupScheduleConfig,
    site_dir: Option<&Path>,
    ops_binary: &Path,
) -> DeploySnippets {
    let ops_string = ops_binary.display().to_string();
    let mut notes = vec![
        "口令文件只保存在服务器本机（建议权限 600，仅运行定时任务的账号可读），不要写入控制台、脚本或版本库。".to_string(),
        "修改间隔或保留份数后，请同步更新已安装的定时任务参数。".to_string(),
        "定时任务只调用 hivepost-server-ops backup-scheduled：创建备份 → 校验 → 写入备份状态 → 只清理超出保留份数的 scheduled-* 备份。".to_string(),
    ];
    let Some(site) = site_dir else {
        return DeploySnippets {
            available: false,
            reason: Some(
                "仅站点目录模式（<site>/data）可生成一键部署配置；环境变量模式请自行用写好的命令行调用 backup-scheduled。"
                    .to_string(),
            ),
            site_dir: None,
            ops_binary: ops_string,
            password_file: None,
            systemd_service: None,
            systemd_timer: None,
            systemd_enable: None,
            cron: None,
            cron_note: None,
            schtasks: None,
            schtasks_note: None,
            notes,
        };
    };
    let password_path = site.join("config").join("backup-password");
    let site_string = site.display().to_string();
    let password_string = password_path.display().to_string();
    let retention = config.retention;

    let systemd_cmd = format!(
        "{} backup-scheduled --site-dir {} --password-file {} --retention {}",
        systemd_arg(&ops_string),
        systemd_arg(&site_string),
        systemd_arg(&password_string),
        retention
    );
    let systemd_service = format!(
        "[Unit]\nDescription=HivePost scheduled backup\n\n[Service]\nType=oneshot\nExecStart={systemd_cmd}\n"
    );
    let systemd_timer = format!(
        "[Unit]\nDescription=HivePost scheduled backup timer\n\n[Timer]\nOnBootSec=10min\nOnUnitActiveSec={}h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
        config.interval_hours
    );
    let systemd_enable =
        "sudo systemctl daemon-reload && sudo systemctl enable --now hivepost-backup.timer"
            .to_string();

    let cron_cmd = format!(
        "{} backup-scheduled --site-dir {} --password-file {} --retention {}",
        shell_arg(&ops_string),
        shell_arg(&site_string),
        shell_arg(&password_string),
        retention
    );
    let cron_spec = if config.interval_hours <= 24 && 24u32.is_multiple_of(config.interval_hours) {
        if config.interval_hours == 24 {
            Some("0 0 * * *".to_string())
        } else {
            Some(format!("0 */{} * * *", config.interval_hours))
        }
    } else {
        None
    };
    let (cron, cron_note) = match cron_spec {
        Some(spec) => (Some(format!("{spec} {cron_cmd}")), None),
        None => (
            None,
            Some(
                "cron 无法直接表达该间隔：请使用 systemd timer，或选择能整除 24 的小时间隔（1/2/3/4/6/8/12/24）。"
                    .to_string(),
            ),
        ),
    };

    let schtasks_cmd = format!(
        "{} backup-scheduled --site-dir {} --password-file {} --retention {}",
        windows_arg(&ops_string),
        windows_arg(&site_string),
        windows_arg(&password_string),
        retention
    );
    let schtasks_schedule =
        if config.interval_hours < 24 && 24u32.is_multiple_of(config.interval_hours) {
            Some(format!(
                "/SC HOURLY /MO {} /ST 00:00",
                config.interval_hours
            ))
        } else if config.interval_hours.is_multiple_of(24) {
            Some(format!(
                "/SC DAILY /MO {} /ST 03:00",
                config.interval_hours / 24
            ))
        } else {
            None
        };
    let (schtasks, schtasks_note) = match schtasks_schedule {
        Some(schedule) => (
            Some(format!(
                "schtasks /Create /TN \"HivePost Backup\" /RU SYSTEM {schedule} /TR \"{}\"",
                schtasks_cmd.replace('"', "\\\"")
            )),
            None,
        ),
        None => (
            None,
            Some(
                "Windows 任务计划无法直接表达该间隔：请选择 1/2/3/4/6/8/12/24/48/72/168 小时等可分档间隔。"
                    .to_string(),
            ),
        ),
    };

    if site.join("config").is_dir() && !password_path.exists() {
        notes.push(format!(
            "部署前请先在服务器上创建口令文件：{}（内容为备份口令/保险柜口令，单行）。",
            password_string
        ));
    }

    DeploySnippets {
        available: true,
        reason: None,
        site_dir: Some(site_string),
        ops_binary: ops_string,
        password_file: Some(password_string),
        systemd_service: Some(systemd_service),
        systemd_timer: Some(systemd_timer),
        systemd_enable: Some(systemd_enable),
        cron,
        cron_note,
        schtasks,
        schtasks_note,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn write_backup(root: &Path, name: &str, created: u64) {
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
    }

    #[test]
    fn schedule_config_roundtrips_and_validates_bounds() {
        let default = BackupScheduleConfig::default();
        assert!(!default.enabled);
        assert_eq!(default.interval_hours, DEFAULT_INTERVAL_HOURS);
        assert_eq!(default.retention, DEFAULT_RETENTION);
        validate_schedule(&default).unwrap();
        let value = serde_json::to_value(&default).unwrap();
        assert_eq!(
            value,
            json!({ "enabled": false, "intervalHours": 24, "retention": 7 })
        );
        let parsed: BackupScheduleConfig = serde_json::from_value(json!({
            "enabled": true, "intervalHours": 12, "retention": 3
        }))
        .unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.interval_hours, 12);
        validate_schedule(&parsed).unwrap();

        for (interval, retention) in [(0, 7), (169, 7), (24, 0), (24, 31)] {
            let bad = BackupScheduleConfig {
                enabled: true,
                interval_hours: interval,
                retention,
            };
            assert!(
                validate_schedule(&bad).is_err(),
                "应拒绝 interval={interval} retention={retention}"
            );
        }
        validate_schedule(&BackupScheduleConfig {
            enabled: true,
            interval_hours: 1,
            retention: 1,
        })
        .unwrap();
        validate_schedule(&BackupScheduleConfig {
            enabled: true,
            interval_hours: 168,
            retention: 30,
        })
        .unwrap();
    }

    #[test]
    fn plan_view_reports_next_due_stale_failure_and_never_ran() {
        let config = BackupScheduleConfig {
            enabled: true,
            interval_hours: 12,
            retention: 7,
        };
        let hour: i64 = 3_600_000;
        let now = 100 * hour as u64;

        // 从未执行：无下一次时间、不标 stale，但提示尚无记录。
        let never = schedule_plan_view(now, &config, &BackupStatusSummary::default());
        assert_eq!(never.next_due_at_ms, None);
        assert!(!never.overdue);
        assert!(!never.stale);
        assert_eq!(never.warnings.len(), 1);
        assert!(never.warnings[0].contains("还没有执行记录"));

        // 最近成功在 12h 内：下次 = 最近 + 间隔，无告警。
        let status = BackupStatusSummary {
            configured: true,
            last_attempt_at_ms: Some(95 * hour),
            last_attempt_ok: Some(true),
            last_success_at_ms: Some(95 * hour),
            last_failure_at_ms: None,
            last_failure_code: None,
            backup_id: Some("scheduled-1".to_string()),
            verified: Some(true),
            duration_ms: Some(10),
        };
        let fresh = schedule_plan_view(now, &config, &status);
        assert_eq!(fresh.next_due_at_ms, Some(107 * hour as u64));
        assert!(!fresh.overdue);
        assert!(!fresh.stale);
        assert!(fresh.warnings.is_empty());

        // 超过 1 个周期：逾期但未到 stale；同时最近一次失败给出失败码告警。
        let overdue_status = BackupStatusSummary {
            last_attempt_at_ms: Some(80 * hour),
            last_attempt_ok: Some(false),
            last_failure_code: Some("server-backup.password".to_string()),
            last_success_at_ms: Some(60 * hour),
            ..status.clone()
        };
        let overdue = schedule_plan_view(now, &config, &overdue_status);
        assert_eq!(overdue.next_due_at_ms, Some(92 * hour as u64));
        assert!(overdue.overdue);
        assert!(!overdue.stale);
        assert_eq!(overdue.warnings.len(), 1);
        assert!(overdue.warnings[0].contains("server-backup.password"));

        // 超过 2 个周期：stale 告警 + 失败告警。
        let stale_status = BackupStatusSummary {
            last_attempt_at_ms: Some(75 * hour),
            ..overdue_status
        };
        let stale = schedule_plan_view(now, &config, &stale_status);
        assert!(stale.stale);
        assert_eq!(stale.warnings.len(), 2);
        assert!(stale.warnings[0].contains("2 个周期"));

        // 未启用：即使长期无记录也不告警。
        let disabled = BackupScheduleConfig {
            enabled: false,
            ..config
        };
        let off = schedule_plan_view(now, &disabled, &BackupStatusSummary::default());
        assert_eq!(off.next_due_at_ms, None);
        assert!(off.warnings.is_empty());
    }

    #[test]
    fn prune_only_touches_old_scheduled_backups_and_respects_plan() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("site");
        let data_dir = root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        write_backup(&root, "scheduled-500", 500);
        write_backup(&root, "scheduled-400", 400);
        write_backup(&root, "scheduled-300", 300);
        write_backup(&root, "scheduled-200", 200);
        write_backup(&root, "backup-150", 150);
        write_backup(&root, "uploaded-140", 140);
        write_backup(&root, "pre-restore-130", 130);
        fs::create_dir_all(root.join("backups/not-a-backup")).unwrap();

        // 保留 2 份：删最旧两份 scheduled-*，其它前缀与无清单目录不动。
        let removed = prune_scheduled_backups(&data_dir, 2).unwrap();
        assert_eq!(removed, vec!["scheduled-300", "scheduled-200"]);
        for kept in [
            "scheduled-500",
            "scheduled-400",
            "backup-150",
            "uploaded-140",
            "pre-restore-130",
        ] {
            assert!(root.join("backups").join(kept).is_dir(), "{kept} 应保留");
        }
        assert!(root.join("backups/not-a-backup").is_dir());

        // 恢复计划引用旧备份：即使超出保留份数也不删除，且不占保留名额。
        write_backup(&root, "scheduled-100", 100);
        let plan = site_backup::RestorePlan {
            schema: site_backup::RESTORE_PLAN_SCHEMA,
            backup_name: "scheduled-400".to_string(),
            backup_created_at_ms: 400,
            requested_by: "owner".to_string(),
            requested_at_ms: 1,
            program_version: "0.3.2".to_string(),
        };
        site_backup::write_restore_plan(&data_dir, &plan).unwrap();
        let removed = prune_scheduled_backups(&data_dir, 2).unwrap();
        // scheduled-500 保留（名额 1）；scheduled-400 受保护跳过且不占名额；scheduled-100 占名额 2。
        assert!(removed.is_empty(), "{removed:?}");
        assert!(root.join("backups/scheduled-400").is_dir());
        assert!(root.join("backups/scheduled-500").is_dir());
        assert!(root.join("backups/scheduled-100").is_dir());

        // 再加一份新备份：超出 2 份的最旧 scheduled-100 被删，受保护的 scheduled-400 仍在。
        write_backup(&root, "scheduled-600", 600);
        let removed = prune_scheduled_backups(&data_dir, 2).unwrap();
        assert_eq!(removed, vec!["scheduled-100"]);
        assert!(root.join("backups/scheduled-400").is_dir());
        assert!(root.join("backups/scheduled-600").is_dir());
    }

    #[test]
    fn schedule_lock_is_exclusive_and_allocates_unique_names() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let guard = acquire_schedule_lock(&data_dir).unwrap();
        assert_eq!(
            acquire_schedule_lock(&data_dir).err(),
            Some("backup.scheduled-busy")
        );
        drop(guard);
        let guard = acquire_schedule_lock(&data_dir).unwrap();
        drop(guard);

        let root = tmp.path().join("site");
        let backups = root.join("backups");
        fs::create_dir_all(&backups).unwrap();
        assert_eq!(
            allocate_scheduled_name(&backups, 42).as_deref(),
            Some("scheduled-42")
        );
        fs::create_dir_all(backups.join("scheduled-42")).unwrap();
        assert_eq!(
            allocate_scheduled_name(&backups, 42).as_deref(),
            Some("scheduled-42-1")
        );
        fs::create_dir_all(backups.join("scheduled-42-1")).unwrap();
        assert_eq!(
            allocate_scheduled_name(&backups, 42).as_deref(),
            Some("scheduled-42-2")
        );
        assert!(site_backup::is_valid_backup_name("scheduled-42-1"));
    }

    #[test]
    fn deploy_snippets_are_platform_specific_and_never_contain_secrets() {
        let tmp = tempdir().unwrap();
        let site = tmp.path().join("my site");
        fs::create_dir_all(site.join("config")).unwrap();
        let ops = Path::new("/opt/hivepost/hivepost-server-ops");
        let config = BackupScheduleConfig {
            enabled: true,
            interval_hours: 12,
            retention: 5,
        };
        let deploy = deploy_snippets(&config, Some(&site), ops);
        assert!(deploy.available);
        assert_eq!(deploy.ops_binary, "/opt/hivepost/hivepost-server-ops");
        let password = deploy.password_file.clone().unwrap();
        assert!(password.ends_with("backup-password"));
        let service = deploy.systemd_service.clone().unwrap();
        assert!(service.contains("ExecStart=/opt/hivepost/hivepost-server-ops backup-scheduled"));
        assert!(
            service.contains("--site-dir \""),
            "含空格路径应加引号：{service}"
        );
        assert!(service.contains("--retention 5"));
        let timer = deploy.systemd_timer.clone().unwrap();
        assert!(timer.contains("OnUnitActiveSec=12h"));
        assert!(timer.contains("Persistent=true"));
        assert!(deploy
            .systemd_enable
            .as_deref()
            .unwrap()
            .contains("hivepost-backup.timer"));
        let cron = deploy.cron.clone().unwrap();
        assert!(cron.starts_with("0 */12 * * * "), "{cron}");
        assert!(cron.contains("--retention 5"));
        let schtasks = deploy.schtasks.clone().unwrap();
        assert!(schtasks.contains("/SC HOURLY /MO 12"), "{schtasks}");
        assert!(schtasks.contains("/TN \"HivePost Backup\""));
        // 提示里给出占位口令文件路径（不包含任何口令内容）。
        assert!(deploy
            .notes
            .iter()
            .any(|note| note.contains("backup-password")));
        let text = serde_json::to_string(&deploy).unwrap();
        assert!(!text.contains("password="));

        // 间隔不可直接表达：cron/schtasks 给说明而不是错误配置；24 倍数走 DAILY。
        let odd = deploy_snippets(
            &BackupScheduleConfig {
                enabled: true,
                interval_hours: 5,
                retention: 2,
            },
            Some(&site),
            ops,
        );
        assert!(odd.cron.is_none());
        assert!(odd.cron_note.is_some());
        assert!(odd.schtasks.is_none());
        assert!(odd.schtasks_note.is_some());
        let weekly = deploy_snippets(
            &BackupScheduleConfig {
                enabled: true,
                interval_hours: 168,
                retention: 7,
            },
            Some(&site),
            ops,
        );
        assert!(weekly.cron.is_none());
        assert!(weekly.schtasks.clone().unwrap().contains("/SC DAILY /MO 7"));
        let daily = deploy_snippets(
            &BackupScheduleConfig {
                enabled: true,
                interval_hours: 24,
                retention: 7,
            },
            Some(&site),
            ops,
        );
        assert!(daily.cron.unwrap().starts_with("0 0 * * * "));
        assert!(daily.schtasks.unwrap().contains("/SC DAILY /MO 1"));

        // 非站点目录模式：不生成片段并说明原因。
        let env_mode = deploy_snippets(&config, None, ops);
        assert!(!env_mode.available);
        assert!(env_mode.reason.is_some());
        assert!(env_mode.systemd_service.is_none());
    }
}
