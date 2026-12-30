//! 通用宿主任务调度（外部定时器驱动，无常驻守护进程）：内置任务注册表、统一运行记录
//! `data/ops/task-runs.json`、到期判断与 `hivepost-server-ops task-run` 执行入口。
//!
//! 当前内置任务：
//! - `backup.scheduled`：沿用控制台「设置 → 备份」的计划与保留份数，执行一次定时备份；
//! - `notifications.compact`：把通知日志整理为最近 200 条（每天一次）。
//!
//! 每次任务运行都会写入运行记录并发布 `task.succeeded` / `task.failed` 事件；
//! 备份失败事件经事件总线触发通知订阅者（失败邮件）。

use super::{backup_schedule, console, events, notify, site_backup, PlatformError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const TASK_RUNS_REL: &str = "ops/task-runs.json";
const TASK_RUNS_SCHEMA: u32 = 1;
pub const TASK_BACKUP_SCHEDULED: &str = "backup.scheduled";
pub const TASK_NOTIFICATIONS_COMPACT: &str = "notifications.compact";
pub const TASK_AGENT_SCHEDULED: &str = "agent.scheduled";
pub const TASK_UPDATE_AUTO: &str = "update.auto";
const COMPACT_INTERVAL_HOURS: u32 = 24;

struct TaskDescriptor {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    needs_password: bool,
}

const TASKS: &[TaskDescriptor] = &[
    TaskDescriptor {
        id: TASK_BACKUP_SCHEDULED,
        title: "定时备份",
        description: "按控制台「设置 → 备份」的计划创建并校验加密整站备份，写入备份状态并按保留份数清理旧的 scheduled-* 备份。",
        needs_password: true,
    },
    TaskDescriptor {
        id: TASK_NOTIFICATIONS_COMPACT,
        title: "通知日志整理",
        description: "把系统通知日志整理为最近 200 条，避免长期运行后无限增长。",
        needs_password: false,
    },
    TaskDescriptor {
        id: TASK_AGENT_SCHEDULED,
        title: "Agent 定时任务",
        description: "执行到期的 Agent 定时任务定义：在各自专属对话中运行模型与工具调用闭环（受工具审批策略约束），运行与事件统一记录。",
        needs_password: false,
    },
    TaskDescriptor {
        id: TASK_UPDATE_AUTO,
        title: "自动安全更新",
        description: "实例管理员显式开启自动安全更新且处于维护窗口时，检查 security 通道官方签名清单，复用全量门控、升级锁、升级前回滚点、暂存/解包/应用与健康检查，只自动安装 security 通道安全更新；应用成功后写入切换请求，由服务端自动切换发布并重启（容器/systemd 形态保持 manual-deploy 提示）。",
        needs_password: false,
    },
];

fn runs_path(data_dir: &Path) -> PathBuf {
    data_dir.join(TASK_RUNS_REL)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TaskRunState {
    pub last_attempt_at_ms: u64,
    pub last_outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_finished_at_ms: Option<u64>,
    pub last_duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TaskRunsFile {
    #[serde(default = "default_schema")]
    schema: u32,
    #[serde(default)]
    tasks: BTreeMap<String, TaskRunState>,
}

impl Default for TaskRunsFile {
    fn default() -> Self {
        Self {
            schema: TASK_RUNS_SCHEMA,
            tasks: BTreeMap::new(),
        }
    }
}

fn default_schema() -> u32 {
    TASK_RUNS_SCHEMA
}

fn load_task_runs(data_dir: &Path) -> TaskRunsFile {
    let Ok(raw) = fs::read_to_string(runs_path(data_dir)) else {
        return TaskRunsFile::default();
    };
    let Ok(parsed) = serde_json::from_str::<TaskRunsFile>(&raw) else {
        return TaskRunsFile::default();
    };
    if parsed.schema != TASK_RUNS_SCHEMA {
        return TaskRunsFile::default();
    }
    parsed
}

fn save_task_runs(data_dir: &Path, runs: &TaskRunsFile) -> Result<(), String> {
    let dir = data_dir.join("ops");
    fs::create_dir_all(&dir).map_err(|error| format!("无法准备任务状态目录：{error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let path = runs_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let mut payload = runs.clone();
    payload.schema = TASK_RUNS_SCHEMA;
    let body = serde_json::to_string_pretty(&payload)
        .map_err(|error| format!("序列化任务状态失败：{error}"))?;
    fs::write(&tmp, body).map_err(|error| format!("写入任务状态失败：{error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|error| format!("替换任务状态失败：{error}"))?;
    Ok(())
}

struct TaskScheduleInfo {
    enabled: bool,
    interval_hours: Option<u32>,
    retention: Option<u32>,
    last_attempt_from_status: Option<u64>,
}

fn task_schedule(data_dir: &Path, task_id: &str) -> TaskScheduleInfo {
    match task_id {
        TASK_BACKUP_SCHEDULED => {
            let schedule = console::saved_backup_schedule(data_dir);
            let status = super::backup_status::load_backup_status(data_dir);
            let status_last = if status.configured {
                status
                    .last_attempt_at_ms
                    .and_then(|value| u64::try_from(value).ok())
            } else {
                None
            };
            TaskScheduleInfo {
                enabled: schedule.enabled,
                interval_hours: Some(schedule.interval_hours),
                retention: Some(schedule.retention),
                last_attempt_from_status: status_last,
            }
        }
        TASK_NOTIFICATIONS_COMPACT => TaskScheduleInfo {
            enabled: true,
            interval_hours: Some(COMPACT_INTERVAL_HOURS),
            retention: None,
            last_attempt_from_status: None,
        },
        TASK_AGENT_SCHEDULED => TaskScheduleInfo {
            enabled: super::agent::has_enabled_scheduled_tasks(data_dir),
            // 宿主每小时检查一次，每个 Agent 定时任务自己的间隔在 runner 内按 lastRunAtMs 判断。
            interval_hours: Some(1),
            retention: None,
            last_attempt_from_status: None,
        },
        TASK_UPDATE_AUTO => TaskScheduleInfo {
            enabled: console::saved_update_settings(data_dir).auto_security_enabled,
            // 每小时检查一次；是否处于维护窗口在 task_due / run_task 内单独判断。
            interval_hours: Some(1),
            retention: None,
            last_attempt_from_status: None,
        },
        _ => TaskScheduleInfo {
            enabled: false,
            interval_hours: None,
            retention: None,
            last_attempt_from_status: None,
        },
    }
}

fn effective_last_attempt(data_dir: &Path, task_id: &str, runs: &TaskRunsFile) -> Option<u64> {
    let from_runs = runs
        .tasks
        .get(task_id)
        .map(|state| state.last_attempt_at_ms);
    let from_status = task_schedule(data_dir, task_id).last_attempt_from_status;
    match (from_runs, from_status) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (left, right) => left.or(right),
    }
}

fn update_auto_window_allows(data_dir: &Path, now_ms: u64) -> bool {
    let settings = console::saved_update_settings(data_dir);
    super::updates::maintenance_window_allows(&settings.maintenance_window, now_ms)
}

fn task_due(data_dir: &Path, task_id: &str, runs: &TaskRunsFile, now_ms: u64) -> bool {
    let info = task_schedule(data_dir, task_id);
    if !info.enabled {
        return false;
    }
    if task_id == TASK_UPDATE_AUTO && !update_auto_window_allows(data_dir, now_ms) {
        return false;
    }
    let Some(hours) = info.interval_hours else {
        return false;
    };
    match effective_last_attempt(data_dir, task_id, runs) {
        None => true,
        Some(last) => now_ms >= last.saturating_add(u64::from(hours) * 3_600_000),
    }
}

fn task_skip_reason(
    data_dir: &Path,
    task_id: &str,
    _runs: &TaskRunsFile,
    _now_ms: u64,
) -> &'static str {
    if !task_schedule(data_dir, task_id).enabled {
        "disabled"
    } else if task_id == TASK_UPDATE_AUTO {
        let settings = console::saved_update_settings(data_dir);
        if !super::updates::maintenance_window_allows(&settings.maintenance_window, _now_ms) {
            return "outside-maintenance-window";
        }
        "not_due"
    } else {
        "not_due"
    }
}

fn next_due_at_ms(data_dir: &Path, task_id: &str, runs: &TaskRunsFile, now_ms: u64) -> Option<u64> {
    let info = task_schedule(data_dir, task_id);
    if !info.enabled {
        return None;
    }
    let hours = info.interval_hours?;
    match effective_last_attempt(data_dir, task_id, runs) {
        Some(last) => Some(last.saturating_add(u64::from(hours) * 3_600_000)),
        None => Some(now_ms),
    }
}

/// 任务执行上下文（站点目录模式或 `--data-dir` + `--database-url` 模式）。
pub struct TaskRunContext<'a> {
    pub data_dir: &'a Path,
    pub plugins_dir: &'a Path,
    pub database_url: &'a str,
    pub password: Option<&'a str>,
    pub publisher_registry: Option<&'a Path>,
    pub host_platform_key: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskRunReport {
    pub task_id: String,
    pub ran: bool,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub run_recorded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

impl TaskRunReport {
    fn skipped(task_id: &str, reason: &str) -> Self {
        Self {
            task_id: task_id.to_string(),
            ran: false,
            ok: true,
            skipped_reason: Some(reason.to_string()),
            duration_ms: 0,
            summary: None,
            error_code: None,
            error: None,
            run_recorded: false,
            detail: None,
        }
    }

    fn failed_before_run(task_id: &str, code: &str, message: &str) -> Self {
        Self {
            task_id: task_id.to_string(),
            ran: false,
            ok: false,
            skipped_reason: None,
            duration_ms: 0,
            summary: None,
            error_code: Some(code.to_string()),
            error: Some(message.to_string()),
            run_recorded: false,
            detail: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskRunBatchReport {
    pub now_ms: u64,
    pub ok: bool,
    pub tasks: Vec<TaskRunReport>,
}

/// 执行单个任务：校验启用状态与口令要求 → 运行 → 记录运行状态并发布任务事件。
pub async fn run_task(ctx: &TaskRunContext<'_>, task_id: &str) -> TaskRunReport {
    let Some(descriptor) = TASKS.iter().find(|task| task.id == task_id) else {
        return TaskRunReport::failed_before_run(
            task_id,
            "task.not-found",
            "未知任务 id（可用任务：backup.scheduled、notifications.compact、agent.scheduled、update.auto）",
        );
    };
    let schedule = task_schedule(ctx.data_dir, task_id);
    if !schedule.enabled {
        return TaskRunReport::skipped(task_id, "disabled");
    }
    if task_id == TASK_UPDATE_AUTO
        && !update_auto_window_allows(ctx.data_dir, site_backup::now_unix_ms())
    {
        return TaskRunReport::skipped(task_id, "outside-maintenance-window");
    }
    if descriptor.needs_password && ctx.password.map(str::is_empty).unwrap_or(true) {
        return TaskRunReport::failed_before_run(
            task_id,
            "task.password-required",
            "该任务需要 --password-file（内容为备份口令），当前未提供或为空",
        );
    }

    let started = Instant::now();
    let attempt_at_ms = site_backup::now_unix_ms();
    let outcome: Result<(String, Option<Value>), PlatformError> = match task_id {
        TASK_BACKUP_SCHEDULED => {
            let backup_schedule = console::saved_backup_schedule(ctx.data_dir);
            backup_schedule::run_scheduled_backup(backup_schedule::ScheduledBackupOptions {
                data_dir: ctx.data_dir,
                plugins_dir: ctx.plugins_dir,
                database_url: ctx.database_url,
                password: ctx.password.unwrap_or(""),
                retention: backup_schedule.retention,
                publisher_registry: ctx.publisher_registry,
                host_platform_key: ctx.host_platform_key,
            })
            .await
            .map(|report| {
                let detail = serde_json::to_value(&report).ok();
                (format!("已创建并校验备份 {}", report.backup_id), detail)
            })
        }
        TASK_NOTIFICATIONS_COMPACT => notify::compact_notifications(ctx.data_dir)
            .map(|removed| {
                (
                    format!("已整理通知日志（移除 {removed} 条旧记录）"),
                    Some(json!({ "removed": removed })),
                )
            })
            .map_err(|message| PlatformError::new("task.notifications-compact", message)),
        TASK_AGENT_SCHEDULED => super::agent::run_scheduled_in_ops(ctx).await,
        TASK_UPDATE_AUTO => super::updates::run_auto_security_in_ops(ctx).await,
        _ => Err(PlatformError::new("task.not-found", "未知任务")),
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let finished_at_ms = site_backup::now_unix_ms();
    let (ok, summary, error_code, error_message, detail) = match outcome {
        Ok((summary, detail)) => (true, Some(summary), None, None, detail),
        Err(error) => (
            false,
            None,
            Some(error.code.to_string()),
            Some(error.message),
            None,
        ),
    };
    let mut runs = load_task_runs(ctx.data_dir);
    runs.tasks.insert(
        task_id.to_string(),
        TaskRunState {
            last_attempt_at_ms: attempt_at_ms,
            last_outcome: if ok { "success" } else { "failed" }.to_string(),
            last_finished_at_ms: Some(finished_at_ms),
            last_duration_ms: duration_ms,
            last_error_code: error_code.clone(),
            last_summary: summary.clone(),
        },
    );
    let run_recorded = save_task_runs(ctx.data_dir, &runs).is_ok();
    if ok {
        events::publish_event(
            ctx.data_dir,
            "task.succeeded",
            json!({ "taskId": task_id, "durationMs": duration_ms }),
            finished_at_ms,
        );
    } else {
        events::publish_event(
            ctx.data_dir,
            "task.failed",
            json!({
                "taskId": task_id,
                "durationMs": duration_ms,
                "errorCode": error_code.clone(),
            }),
            finished_at_ms,
        );
    }
    TaskRunReport {
        task_id: task_id.to_string(),
        ran: true,
        ok,
        skipped_reason: None,
        duration_ms,
        summary,
        error_code,
        error: error_message,
        run_recorded,
        detail,
    }
}

/// 批量入口：`task_id` 指定单个任务（默认立即执行，`due_only` 为真时仅到期才执行）；
/// 未指定时按注册表顺序执行所有到期任务。
pub async fn run_tasks(
    ctx: &TaskRunContext<'_>,
    task_id: Option<&str>,
    due_only: bool,
) -> Result<TaskRunBatchReport, PlatformError> {
    let now_ms = site_backup::now_unix_ms();
    let runs = load_task_runs(ctx.data_dir);
    let mut reports = Vec::new();
    if let Some(task_id) = task_id {
        if !TASKS.iter().any(|task| task.id == task_id) {
            return Err(PlatformError::new(
                "task.not-found",
                format!("未知任务：{task_id}（可用：backup.scheduled、notifications.compact、agent.scheduled、update.auto）"),
            ));
        }
        if due_only {
            if !task_due(ctx.data_dir, task_id, &runs, now_ms) {
                let reason = task_skip_reason(ctx.data_dir, task_id, &runs, now_ms);
                reports.push(TaskRunReport::skipped(task_id, reason));
            } else {
                reports.push(run_task(ctx, task_id).await);
            }
        } else {
            reports.push(run_task(ctx, task_id).await);
        }
    } else {
        for descriptor in TASKS {
            let info = task_schedule(ctx.data_dir, descriptor.id);
            if !info.enabled {
                reports.push(TaskRunReport::skipped(descriptor.id, "disabled"));
            } else if task_due(ctx.data_dir, descriptor.id, &runs, now_ms) {
                reports.push(run_task(ctx, descriptor.id).await);
            } else {
                let reason = task_skip_reason(ctx.data_dir, descriptor.id, &runs, now_ms);
                reports.push(TaskRunReport::skipped(descriptor.id, reason));
            }
        }
    }
    let ok = reports
        .iter()
        .all(|report| report.ok || report.skipped_reason.is_some());
    Ok(TaskRunBatchReport {
        now_ms,
        ok,
        tasks: reports,
    })
}

fn display_arg(raw: &str) -> String {
    if raw.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", raw.replace('"', "\\\""))
    } else {
        raw.to_string()
    }
}

/// 控制台任务视图：内置任务、计划、最近运行、到期状态、统一外部定时器命令与最近事件。
pub fn tasks_view(data_dir: &Path, now_ms: u64) -> Value {
    let runs = load_task_runs(data_dir);
    let backup_status = super::backup_status::load_backup_status(data_dir);
    let mut tasks = Vec::new();
    for descriptor in TASKS {
        let info = task_schedule(data_dir, descriptor.id);
        let last_run = runs.tasks.get(descriptor.id).cloned().or_else(|| {
            if descriptor.id == TASK_BACKUP_SCHEDULED && backup_status.configured {
                let at = backup_status
                    .last_attempt_at_ms
                    .and_then(|value| u64::try_from(value).ok())?;
                Some(TaskRunState {
                    last_attempt_at_ms: at,
                    last_outcome: if backup_status.last_attempt_ok == Some(true) {
                        "success"
                    } else {
                        "failed"
                    }
                    .to_string(),
                    last_finished_at_ms: None,
                    last_duration_ms: backup_status
                        .duration_ms
                        .and_then(|value| u64::try_from(value).ok())
                        .unwrap_or(0),
                    last_error_code: backup_status.last_failure_code.clone(),
                    last_summary: Some("来自定时备份状态记录".to_string()),
                })
            } else {
                None
            }
        });
        tasks.push(json!({
            "id": descriptor.id,
            "title": descriptor.title,
            "description": descriptor.description,
            "needsPassword": descriptor.needs_password,
            "enabled": info.enabled,
            "intervalHours": info.interval_hours,
            "retention": info.retention,
            "due": task_due(data_dir, descriptor.id, &runs, now_ms),
            "nextDueAtMs": next_due_at_ms(data_dir, descriptor.id, &runs, now_ms),
            "lastRun": last_run,
        }));
    }
    let ops_binary = backup_schedule::ops_binary_path();
    let site_dir = site_backup::site_root_from_data_dir(data_dir);
    let due_command = match site_dir.as_deref() {
        Some(site) => {
            let site_string = site.display().to_string();
            let password_path = site.join("config").join("backup-password");
            format!(
                "{} task-run --site-dir {} --password-file {} --due-only",
                display_arg(&ops_binary.display().to_string()),
                display_arg(&site_string),
                display_arg(&password_path.display().to_string())
            )
        }
        None => format!(
            "{} task-run --data-dir {} --database-url <url> --password-file <path> --due-only",
            display_arg(&ops_binary.display().to_string()),
            display_arg(&data_dir.display().to_string())
        ),
    };
    json!({
        "tasks": tasks,
        "deploy": {
            "dueCommand": due_command,
            "notes": [
                "外部系统定时器（systemd timer / cron / Windows 任务计划）每小时或按需调用一次 task-run --due-only 即可，到期判断由宿主完成。",
                "口令文件只保存在服务器本机（建议权限 600），不要写入控制台、脚本或版本库。",
                "修改控制台「设置 → 备份」的间隔或保留份数后无需改写定时器命令。",
                "Agent 定时任务（agent.scheduled）由同一 task-run 每小时检查：有启用的定时任务时按各自间隔判断到期并在专属对话中运行；模型需已配置，工具调用受 Agent 工具审批策略约束（等待审批的运行会让该任务在下次检查时跳过直到处理完成）。",
                "自动安全更新（update.auto）仅当实例管理员显式开启后启用：只检查 security 通道官方签名清单，且仅在维护窗口内执行（窗口未启用时不限时间）；复用全量门控、升级锁、升级前自动回滚点、暂存/解包/应用与健康检查，应用成功后原子写入切换请求（data/ops/upgrade-switch-request.json），由运行中的服务端 watcher 校验后自动切换发布并重启（新进程启动收尾到 restarted）；容器/systemd 形态不原地改文件，保持 manual-deploy 提示。"
            ]
        },
        "recentEvents": events::recent_events(data_dir, 10),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn test_context<'a>(data_dir: &'a Path) -> TaskRunContext<'a> {
        TaskRunContext {
            data_dir,
            plugins_dir: Path::new("."),
            database_url: "postgres://unused@127.0.0.1:1/unused?sslmode=disable",
            password: None,
            publisher_registry: None,
            host_platform_key: None,
        }
    }

    #[test]
    fn due_calculation_respects_enabled_flag_and_intervals() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        let mut runs = TaskRunsFile::default();
        // 通知日志整理默认启用：首次到期，运行后 24h 内不再到期。
        assert!(task_due(data, TASK_NOTIFICATIONS_COMPACT, &runs, 10_000));
        runs.tasks.insert(
            TASK_NOTIFICATIONS_COMPACT.to_string(),
            TaskRunState {
                last_attempt_at_ms: 10_000,
                last_outcome: "success".into(),
                last_finished_at_ms: Some(10_100),
                last_duration_ms: 100,
                last_error_code: None,
                last_summary: Some("ok".into()),
            },
        );
        assert!(!task_due(
            data,
            TASK_NOTIFICATIONS_COMPACT,
            &runs,
            10_000 + 3_600_000
        ));
        assert!(task_due(
            data,
            TASK_NOTIFICATIONS_COMPACT,
            &runs,
            10_000 + COMPACT_INTERVAL_HOURS as u64 * 3_600_000
        ));
        // 定时备份默认关闭：不到期；启用后无记录即到期。
        assert!(!task_due(data, TASK_BACKUP_SCHEDULED, &runs, 10_000));
        fs::create_dir_all(data.join("console")).unwrap();
        fs::write(
            data.join("console/settings.json"),
            r#"{"schema":1,"backupSchedule":{"enabled":true,"intervalHours":6,"retention":3}}"#,
        )
        .unwrap();
        assert!(task_due(data, TASK_BACKUP_SCHEDULED, &runs, 10_000));
        assert_eq!(
            next_due_at_ms(data, TASK_BACKUP_SCHEDULED, &runs, 10_000),
            Some(10_000)
        );
        // 备份状态文件里的最近尝试也参与到期判断（兼容旧 backup-scheduled 运行记录）。
        let hours = 6u64 * 3_600_000;
        fs::create_dir_all(data.join("ops")).unwrap();
        fs::write(
            data.join("ops/backup-status.json"),
            json!({
                "format": "hivepost-backup-status",
                "schema": 1,
                "lastAttemptAtMs": 10_000 + hours - 1,
                "lastAttemptOk": true,
            })
            .to_string(),
        )
        .unwrap();
        assert!(!task_due(
            data,
            TASK_BACKUP_SCHEDULED,
            &runs,
            10_000 + hours
        ));
        assert_eq!(
            next_due_at_ms(data, TASK_BACKUP_SCHEDULED, &runs, 10_000 + hours),
            Some(10_000 + hours * 2 - 1)
        );
    }

    #[tokio::test]
    async fn compact_task_removes_old_notifications_records_run_and_event() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        for index in 0..205 {
            notify::notify_event(data, "test.event", "主题", "正文", 1000 + index);
        }
        let ctx = test_context(data);
        // 显式指定任务立即执行。
        let report = run_tasks(&ctx, Some(TASK_NOTIFICATIONS_COMPACT), false)
            .await
            .unwrap();
        assert!(report.ok);
        assert_eq!(report.tasks.len(), 1);
        let task = &report.tasks[0];
        assert!(task.ran && task.ok && task.run_recorded);
        assert!(task.summary.as_deref().unwrap().contains("移除 5 条旧记录"));
        let log_text = fs::read_to_string(notify::log_path(data)).unwrap();
        let stored_lines: Vec<&str> = log_text.lines().collect();
        assert_eq!(stored_lines.len(), 200);
        let recent = notify::recent_notifications(data, 50);
        assert_eq!(recent.len(), 50);
        assert_eq!(recent[0]["atMs"], 1000 + 204);
        assert_eq!(recent[49]["atMs"], 1000 + 155);
        // 运行记录与事件均已落盘。
        let runs = load_task_runs(data);
        let state = runs.tasks.get(TASK_NOTIFICATIONS_COMPACT).unwrap();
        assert_eq!(state.last_outcome, "success");
        let events = events::recent_events(data, 10);
        assert!(events.iter().any(|event| event["kind"] == "task.succeeded"
            && event["payload"]["taskId"] == TASK_NOTIFICATIONS_COMPACT));
        // 再次按到期执行：未到 24h 跳过且不重复发事件。
        let again = run_tasks(&ctx, Some(TASK_NOTIFICATIONS_COMPACT), true)
            .await
            .unwrap();
        assert!(again.ok);
        assert_eq!(again.tasks[0].skipped_reason.as_deref(), Some("not_due"));
        let events_after = events::recent_events(data, 10);
        assert_eq!(
            events_after
                .iter()
                .filter(|event| event["kind"] == "task.succeeded")
                .count(),
            1
        );
        // 未知任务报错。
        assert_eq!(
            run_tasks(&ctx, Some("no.such"), false)
                .await
                .unwrap_err()
                .code,
            "task.not-found"
        );
        // 定时备份默认关闭 → 跳过 disabled。
        let batch = run_tasks(&ctx, None, true).await.unwrap();
        assert!(batch.ok);
        let backup = batch
            .tasks
            .iter()
            .find(|item| item.task_id == TASK_BACKUP_SCHEDULED)
            .unwrap();
        assert_eq!(backup.skipped_reason.as_deref(), Some("disabled"));
    }

    #[tokio::test]
    async fn backup_task_without_password_reports_config_error() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        fs::create_dir_all(data.join("console")).unwrap();
        fs::write(
            data.join("console/settings.json"),
            r#"{"schema":1,"backupSchedule":{"enabled":true,"intervalHours":24,"retention":7}}"#,
        )
        .unwrap();
        let ctx = test_context(data);
        let report = run_task(&ctx, TASK_BACKUP_SCHEDULED).await;
        assert!(!report.ok);
        assert!(!report.ran);
        assert_eq!(report.error_code.as_deref(), Some("task.password-required"));
        assert!(report.skipped_reason.is_none());
    }

    #[test]
    fn tasks_view_lists_builtin_tasks_and_due_command() {
        let tmp = tempdir().unwrap();
        let data = tmp.path();
        let view = tasks_view(data, 1000);
        let tasks = view["tasks"].as_array().unwrap();
        assert_eq!(tasks.len(), 4);
        for task in tasks {
            assert!(task["id"].is_string());
            assert!(task["title"].is_string());
            assert!(task["description"].is_string());
            assert!(task["needsPassword"].is_boolean());
            assert!(task["enabled"].is_boolean());
            assert!(task["due"].is_boolean());
        }
        let backup = tasks
            .iter()
            .find(|task| task["id"] == TASK_BACKUP_SCHEDULED)
            .unwrap();
        assert_eq!(backup["enabled"], false);
        assert_eq!(backup["due"], false);
        assert_eq!(backup["intervalHours"], 24);
        assert_eq!(backup["retention"], 7);
        let compact = tasks
            .iter()
            .find(|task| task["id"] == TASK_NOTIFICATIONS_COMPACT)
            .unwrap();
        assert_eq!(compact["enabled"], true);
        assert_eq!(compact["due"], true);
        assert_eq!(compact["needsPassword"], false);
        let agent_task = tasks
            .iter()
            .find(|task| task["id"] == TASK_AGENT_SCHEDULED)
            .unwrap();
        assert_eq!(agent_task["enabled"], false);
        let update_task = tasks
            .iter()
            .find(|task| task["id"] == TASK_UPDATE_AUTO)
            .unwrap();
        assert_eq!(update_task["enabled"], false, "自动安全更新默认关闭");
        assert_eq!(update_task["intervalHours"], 1);
        assert_eq!(agent_task["due"], false);
        assert_eq!(agent_task["needsPassword"], false);
        assert_eq!(agent_task["intervalHours"], 1);
        assert!(view["deploy"]["dueCommand"]
            .as_str()
            .unwrap()
            .contains("task-run --data-dir"));
        assert!(view["deploy"]["notes"].as_array().unwrap().len() >= 2);
    }
}
