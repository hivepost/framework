//! 声明式后台任务（ADR 0045）。
//!
//! 内核只做声明、状态机与事实记录：真实模型调用、调度器、网络传输与常驻进程
//! 留给宿主。每个后台任务在插件清单 `backgroundJobs` 中声明，必须用户可见
//! （`title` / `purpose` 纯文本必填）、可暂停、有公开资源上限，并声明一个六条
//! 权限范围之一的 `permission`。

use serde::{Deserialize, Serialize};

use crate::error::KernelError;
use crate::manifest::PERMISSION_SCOPES;

/// 每个插件最多声明的后台任务数。
pub const MAX_BACKGROUND_JOBS_PER_PLUGIN: usize = 8;

/// 单次运行时间上限（毫秒）：默认 30s，允许 1s–5min。
pub const DEFAULT_BACKGROUND_JOB_RUNTIME_MS: u64 = 30_000;
pub const MIN_BACKGROUND_JOB_RUNTIME_MS: u64 = 1_000;
pub const MAX_BACKGROUND_JOB_RUNTIME_MS: u64 = 300_000;

/// 每小时最多启动次数：默认 6，允许 1–60。
pub const DEFAULT_BACKGROUND_JOB_RUNS_PER_HOUR: u32 = 6;
pub const MIN_BACKGROUND_JOB_RUNS_PER_HOUR: u32 = 1;
pub const MAX_BACKGROUND_JOB_RUNS_PER_HOUR: u32 = 60;

/// 单次运行输出上限（字节）：默认 64 KiB，允许 1 KiB–1 MiB。
pub const DEFAULT_BACKGROUND_JOB_OUTPUT_BYTES: u64 = 65_536;
pub const MIN_BACKGROUND_JOB_OUTPUT_BYTES: u64 = 1_024;
pub const MAX_BACKGROUND_JOB_OUTPUT_BYTES: u64 = 1_048_576;

/// 启动次数限流窗口：1 小时。
pub const BACKGROUND_JOB_RATE_WINDOW_MS: u64 = 3_600_000;

/// 逐任务授权有效期：默认 24 小时，允许 1 秒–7 天（ADR 0047）。
pub const DEFAULT_JOB_AUTHORIZATION_TTL_MS: u64 = 86_400_000;
pub const MIN_JOB_AUTHORIZATION_TTL_MS: u64 = 1_000;
pub const MAX_JOB_AUTHORIZATION_TTL_MS: u64 = 604_800_000;

/// 逐任务授权运行次数预算：默认 10 次，允许 1–100 次（公开硬上限）。
pub const DEFAULT_JOB_AUTHORIZATION_MAX_RUNS: u32 = 10;
pub const MIN_JOB_AUTHORIZATION_MAX_RUNS: u32 = 1;
pub const MAX_JOB_AUTHORIZATION_MAX_RUNS: u32 = 100;

fn default_max_runtime_ms() -> u64 {
    DEFAULT_BACKGROUND_JOB_RUNTIME_MS
}

fn default_max_runs_per_hour() -> u32 {
    DEFAULT_BACKGROUND_JOB_RUNS_PER_HOUR
}

fn default_max_output_bytes() -> u64 {
    DEFAULT_BACKGROUND_JOB_OUTPUT_BYTES
}

/// 插件清单 `backgroundJobs[]` 的声明形状（严格的未知字段拒绝，不能藏隐藏开关）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackgroundJobSpec {
    /// 任务 id：小写字母、数字、连字符，1–48 字符，首尾不能是连字符。
    pub id: String,
    /// 用户可见标题（1–60 字符纯文本）。
    pub title: String,
    /// 用户可见用途说明（1–200 字符纯文本）。
    pub purpose: String,
    /// 任务依赖的权限范围（六条之一，必须在插件 `permissions` 中声明并以永久档授予）。
    pub permission: String,
    /// 单次运行时间上限（毫秒，1000–300000）。
    #[serde(default = "default_max_runtime_ms")]
    pub max_runtime_ms: u64,
    /// 每小时最多启动次数（1–60）。
    #[serde(default = "default_max_runs_per_hour")]
    pub max_runs_per_hour: u32,
    /// 单次运行输出上限（字节，1024–1048576）。
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
}

pub fn is_valid_job_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 48 {
        return false;
    }
    let bytes = id.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn clean_plain_text(raw: &str, field: &str, max_chars: usize) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} 不能为空"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{field} 不能包含控制字符或换行"));
    }
    if trimmed.chars().count() > max_chars {
        return Err(format!("{field} 不能超过 {max_chars} 字符"));
    }
    Ok(())
}

impl BackgroundJobSpec {
    /// 校验单个任务声明；错误文本即清单校验失败原因。
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_job_id(&self.id) {
            return Err(
                "backgroundJobs.id 只能是小写字母、数字、连字符，1–48 字符，且不能以连字符开头/结尾"
                    .into(),
            );
        }
        clean_plain_text(&self.title, "backgroundJobs.title", 60)?;
        clean_plain_text(&self.purpose, "backgroundJobs.purpose", 200)?;
        if !PERMISSION_SCOPES.contains(&self.permission.as_str()) {
            return Err(format!(
                "backgroundJobs.permission 必须是六条权限范围之一，收到：{}",
                self.permission
            ));
        }
        if !(MIN_BACKGROUND_JOB_RUNTIME_MS..=MAX_BACKGROUND_JOB_RUNTIME_MS)
            .contains(&self.max_runtime_ms)
        {
            return Err(format!(
                "backgroundJobs.maxRuntimeMs 需在 {MIN_BACKGROUND_JOB_RUNTIME_MS}–{MAX_BACKGROUND_JOB_RUNTIME_MS} 之间"
            ));
        }
        if !(MIN_BACKGROUND_JOB_RUNS_PER_HOUR..=MAX_BACKGROUND_JOB_RUNS_PER_HOUR)
            .contains(&self.max_runs_per_hour)
        {
            return Err(format!(
                "backgroundJobs.maxRunsPerHour 需在 {MIN_BACKGROUND_JOB_RUNS_PER_HOUR}–{MAX_BACKGROUND_JOB_RUNS_PER_HOUR} 之间"
            ));
        }
        if !(MIN_BACKGROUND_JOB_OUTPUT_BYTES..=MAX_BACKGROUND_JOB_OUTPUT_BYTES)
            .contains(&self.max_output_bytes)
        {
            return Err(format!(
                "backgroundJobs.maxOutputBytes 需在 {MIN_BACKGROUND_JOB_OUTPUT_BYTES}–{MAX_BACKGROUND_JOB_OUTPUT_BYTES} 之间"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundRunStatus {
    Running,
    Finished,
    Failed,
}

impl BackgroundRunStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Finished => "finished",
            Self::Failed => "failed",
        }
    }
}

/// 一次任务运行的元信息视图（不含载荷/输出正文）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundRunView {
    pub run_id: String,
    pub plugin_id: String,
    pub job_id: String,
    pub status: BackgroundRunStatus,
    pub started_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    pub duration_ms: Option<u64>,
    pub output_bytes: Option<u64>,
    pub error: Option<String>,
}

/// 逐任务授权视图：按任务而非插件授权，带到期与运行次数预算（ADR 0047）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundJobAuthorizationView {
    pub plugin_id: String,
    pub job_id: String,
    pub permission: String,
    pub granted_by: String,
    pub granted_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_runs: u32,
    pub runs_used: u32,
    /// 仅在未撤销、未过期且 `runsUsed < maxRuns` 时为真。
    pub active: bool,
    pub revoked_by: Option<String>,
    pub revoked_at_ms: Option<u64>,
    pub revoked_reason: Option<String>,
}

/// 用户可见的后台任务视图：标题/用途/上限/权限/暂停状态/活动运行/最近一次运行/任务授权。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundJobView {
    pub plugin_id: String,
    pub job_id: String,
    pub title: String,
    pub purpose: String,
    pub permission: String,
    pub max_runtime_ms: u64,
    pub max_runs_per_hour: u32,
    pub max_output_bytes: u64,
    pub paused: bool,
    pub active_run_id: Option<String>,
    pub last_run: Option<BackgroundRunView>,
    pub runs_last_hour: u32,
    pub authorization: Option<BackgroundJobAuthorizationView>,
}

pub fn resolve_job_authorization_ttl(raw: Option<u64>) -> Result<u64, KernelError> {
    let ttl = raw.unwrap_or(DEFAULT_JOB_AUTHORIZATION_TTL_MS);
    if !(MIN_JOB_AUTHORIZATION_TTL_MS..=MAX_JOB_AUTHORIZATION_TTL_MS).contains(&ttl) {
        return Err(KernelError::Validation(format!(
            "job authorization ttlMs 需在 {MIN_JOB_AUTHORIZATION_TTL_MS}–{MAX_JOB_AUTHORIZATION_TTL_MS} 之间（1 秒–7 天）"
        )));
    }
    Ok(ttl)
}

pub fn resolve_job_authorization_max_runs(raw: Option<u32>) -> Result<u32, KernelError> {
    let max_runs = raw.unwrap_or(DEFAULT_JOB_AUTHORIZATION_MAX_RUNS);
    if !(MIN_JOB_AUTHORIZATION_MAX_RUNS..=MAX_JOB_AUTHORIZATION_MAX_RUNS).contains(&max_runs) {
        return Err(KernelError::Validation(format!(
            "job authorization maxRuns 需在 {MIN_JOB_AUTHORIZATION_MAX_RUNS}–{MAX_JOB_AUTHORIZATION_MAX_RUNS} 之间"
        )));
    }
    Ok(max_runs)
}

/// 与内核无关的纯校验辅助：生成确定性的运行 id（按事实日志顺序）。
pub fn run_id_for_seq(seq: u64) -> String {
    format!("jrun-{seq:06}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_spec_defaults_and_unknown_field_rejection() {
        let spec: BackgroundJobSpec = serde_json::from_str(
            r#"{"id":"reindex","title":"重建索引","purpose":"整理我的记忆索引","permission":"read-local"}"#,
        )
        .unwrap();
        assert_eq!(spec.max_runtime_ms, DEFAULT_BACKGROUND_JOB_RUNTIME_MS);
        assert_eq!(spec.max_runs_per_hour, DEFAULT_BACKGROUND_JOB_RUNS_PER_HOUR);
        assert_eq!(spec.max_output_bytes, DEFAULT_BACKGROUND_JOB_OUTPUT_BYTES);
        assert!(spec.validate().is_ok());

        let hidden = serde_json::from_str::<BackgroundJobSpec>(
            r#"{"id":"x","title":"任务","purpose":"用途","permission":"read-local","hidden":true}"#,
        );
        assert!(hidden.is_err());
    }

    #[test]
    fn job_spec_ranges_and_text_rules() {
        let mut spec = BackgroundJobSpec {
            id: "sync-index".into(),
            title: "同步索引".into(),
            purpose: "把已授权的资料整理成可检索索引".into(),
            permission: "read-local".into(),
            max_runtime_ms: 30_000,
            max_runs_per_hour: 6,
            max_output_bytes: 65_536,
        };
        assert!(spec.validate().is_ok());

        spec.id = "-bad".into();
        assert!(spec.validate().unwrap_err().contains("backgroundJobs.id"));
        spec.id = "reindex".into();
        spec.title = "  ".into();
        assert!(spec.validate().unwrap_err().contains("title"));
        spec.title = "标题\n注入".into();
        assert!(spec.validate().unwrap_err().contains("控制字符"));
        spec.title = "标题".into();
        spec.permission = "admin".into();
        assert!(spec.validate().unwrap_err().contains("permission"));
        spec.permission = "read-local".into();
        spec.max_runtime_ms = MIN_BACKGROUND_JOB_RUNTIME_MS - 1;
        assert!(spec.validate().unwrap_err().contains("maxRuntimeMs"));
        spec.max_runtime_ms = MAX_BACKGROUND_JOB_RUNTIME_MS + 1;
        assert!(spec.validate().unwrap_err().contains("maxRuntimeMs"));
        spec.max_runtime_ms = 30_000;
        spec.max_runs_per_hour = MAX_BACKGROUND_JOB_RUNS_PER_HOUR + 1;
        assert!(spec.validate().unwrap_err().contains("maxRunsPerHour"));
        spec.max_runs_per_hour = 6;
        spec.max_output_bytes = MAX_BACKGROUND_JOB_OUTPUT_BYTES + 1;
        assert!(spec.validate().unwrap_err().contains("maxOutputBytes"));
    }

    #[test]
    fn job_authorization_limits_are_public_and_bounded() {
        assert_eq!(
            resolve_job_authorization_ttl(None).unwrap(),
            DEFAULT_JOB_AUTHORIZATION_TTL_MS
        );
        assert_eq!(
            resolve_job_authorization_ttl(Some(MIN_JOB_AUTHORIZATION_TTL_MS)).unwrap(),
            MIN_JOB_AUTHORIZATION_TTL_MS
        );
        assert_eq!(
            resolve_job_authorization_ttl(Some(MAX_JOB_AUTHORIZATION_TTL_MS)).unwrap(),
            MAX_JOB_AUTHORIZATION_TTL_MS
        );
        assert!(resolve_job_authorization_ttl(Some(MIN_JOB_AUTHORIZATION_TTL_MS - 1)).is_err());
        assert!(resolve_job_authorization_ttl(Some(MAX_JOB_AUTHORIZATION_TTL_MS + 1)).is_err());
        assert_eq!(resolve_job_authorization_max_runs(None).unwrap(), 10);
        assert_eq!(resolve_job_authorization_max_runs(Some(1)).unwrap(), 1);
        assert_eq!(resolve_job_authorization_max_runs(Some(100)).unwrap(), 100);
        assert!(resolve_job_authorization_max_runs(Some(0)).is_err());
        assert!(resolve_job_authorization_max_runs(Some(101)).is_err());
    }
}
