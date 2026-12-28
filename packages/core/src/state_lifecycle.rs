//! 状态生命周期（初始化 / 版本升级对齐 / 修复重建）的报告类型与版本标记常量。
//!
//! - 初始化与升级对齐由 `Kernel::new` / `Kernel::align_state` 自动完成，只追加事实不改写历史；
//! - 修复只做「安全的派生/孤儿清理」，任何涉及用户数据的改动都不自动执行；
//! - 数据状态版本高于当前程序（降级打开）时拒绝打开，避免静默忽略未知事实。

use serde::Serialize;

/// 当前程序支持的状态版本。任何会改变持久状态形状 / 默认项 / 对齐步骤的改动都应递增它。
pub const STATE_VERSION: u64 = 1;

/// 对齐成功标记事实（由宿主追加；payload: fromVersion / toVersion / fresh / steps）。
pub const STATE_ALIGNED_FACT: &str = "host.state.aligned";
/// 修复记录事实（仅在实际执行修复动作后追加；payload: actions / remaining）。
pub const STATE_REPAIRED_FACT: &str = "host.state.repaired";
/// 升级时补齐新增默认插件的记录事实（payload: defaultPlugins / added / installed / enabled / skipped）。
pub const DEFAULTS_RECONCILED_FACT: &str = "host.defaults.reconciled";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StateIssue {
    /// 稳定问题码：`orphan-pending-dir` / `orphan-plugin-dir` / `installed-files-mismatch` /
    /// `projection-rebuild-failed` 等。
    pub code: String,
    /// `info` | `warn` | `error`
    pub severity: String,
    /// 是否属于可自动安全修复（只清派生/孤儿，不动用户数据）。
    pub repairable: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StateCheckReport {
    /// 当前程序支持的状态版本。
    pub state_version: u64,
    /// 数据最近一次对齐到的状态版本；从未对齐（旧数据）为 `None`。
    pub data_version: Option<u64>,
    /// `ok` | `needs-align` | `issues`
    pub status: String,
    /// 仍需执行的对齐步骤 id（`align_state` 会自动跑完）。
    pub alignment_steps: Vec<String>,
    pub issues: Vec<StateIssue>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StateRepairReport {
    /// 是否已实际执行修复（dry-run 为 false）。
    pub applied: bool,
    /// `apply=false`：可自动执行的修复项；`apply=true`：已执行的修复动作。
    pub actions: Vec<String>,
    /// 不可自动修复、需要人工核对的问题。
    pub skipped: Vec<String>,
}

/// 运行对齐后的检查：是否一切正常（供 CLI / 后续界面复用）。
pub fn report_is_clean(report: &StateCheckReport) -> bool {
    report.status == "ok" && report.issues.is_empty()
}

/// 从事实日志读取最近一次对齐到的状态版本（无标记的旧数据返回 None）。
pub fn data_state_version(facts: &[crate::event_log::Fact]) -> Option<u64> {
    facts
        .iter()
        .rev()
        .find(|fact| fact.kind == STATE_ALIGNED_FACT)
        .and_then(|fact| {
            fact.payload
                .get("toVersion")
                .and_then(serde_json::Value::as_u64)
        })
}

/// 状态审计扩展点（ADR 0116）：产品域可注入领域事实/闭包一致性检查，
/// `check_state()` 将各域报告的问题聚合到统一报告；默认无注入时只跑核心检查。
pub trait StateAudit: Send + Sync {
    fn check(
        &self,
        data_dir: &std::path::Path,
        facts: &[crate::event_log::Fact],
    ) -> Vec<StateIssue>;

    /// 领域可安全自动修复项（默认无）；返回值格式与核心修复动作一致，由 `repair_state` 归集。
    fn repair(&self, _data_dir: &std::path::Path, _apply: bool) -> Vec<String> {
        Vec::new()
    }
}
