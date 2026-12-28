//! 发布者注册表快照与审核台最小版（ADR 0074 / P1-A）：
//! - 注册表快照：只读返回当前有效注册表与规范 JSON SHA-256（不含本机路径）；
//! - 审核提交：对一个插件包目录做 L0 预检并把摘要 / 预检结论记入事实（不安装、不改包）；
//! - 审核决定：仅预检无阻断项的提交可通过；通过时尽可能把评测记录（结论「已审核」）
//!   写入文件型发布者注册表 `evaluations[]`，并把决定与产物哈希写入事实审计。

use crate::acceptance::{AssetReport, Status, STANDARD_VERSION};
use crate::publisher::PublisherRegistry;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewFailureView {
    pub rule: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewChecksView {
    pub standard_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    pub pass: usize,
    pub fail: usize,
    pub warn: usize,
    pub manual: usize,
    pub pending: usize,
    #[serde(default)]
    pub failures: Vec<ReviewFailureView>,
}

impl ReviewChecksView {
    pub fn from_report(report: &AssetReport) -> Self {
        let mut pass = 0usize;
        let mut warn = 0usize;
        let mut manual = 0usize;
        let mut pending = 0usize;
        let mut failures = Vec::new();
        for finding in &report.findings {
            match finding.status {
                Status::Pass => pass += 1,
                Status::Fail => failures.push(ReviewFailureView {
                    rule: finding.rule.clone(),
                    message: finding.message.clone(),
                }),
                Status::Warn => warn += 1,
                Status::Manual => manual += 1,
                Status::Pending => pending += 1,
            }
        }
        Self {
            standard_version: STANDARD_VERSION.to_string(),
            risk: report.risk.clone(),
            pass,
            fail: failures.len(),
            warn,
            manual,
            pending,
            failures,
        }
    }

    pub fn eligible(&self) -> bool {
        self.fail == 0
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewSubmissionView {
    pub submission_id: String,
    /// `pending` | `approved` | `rejected`
    pub status: String,
    pub plugin_id: String,
    pub plugin_name: String,
    pub version: String,
    pub artifact_sha256: String,
    pub path: String,
    pub submitted_by: String,
    pub submitted_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub checks: ReviewChecksView,
    pub eligible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<String>,
    /// 通过时是否把评测记录写入发布者注册表（未配置文件型注册表为 false，只落本机事实）。
    pub evaluation_recorded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluation: Option<Value>,
}

/// 发布者注册表只读快照（`GET /api/registry` / 控制台「发布者」页 / 同步 CLI 共用）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySnapshotView {
    pub configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<PublisherRegistry>,
}
