//! 代理动作闸（ADR 0041）。
//!
//! 数据访问权 ≠ 行动权：权限运行时管「插件能不能碰这类东西」，动作闸管
//! 「这一次代理/插件/模型输出提议的动作能不能执行」。
//!
//! 第一版切片只落内核状态机与事实形状，不执行任何动作、不接模型：
//! - `ActorContext` 记录 用户 → 代理运行 id → 插件，并带来源（user/plugin/model/web）
//!   与委派链；模型、网页、插件输出一律按不可信输入处理；
//! - 动作类型与六条权限范围一一对应（不新增第二套词表），请求必须已被权限运行时放行；
//! - 每次动作都要宿主显式批准（单次、过期作废），批准后由宿主执行并回写结果；
//! - 事实只记元信息（意图、目标、载荷摘要、时间），不接收也不记录载荷正文/密钥；
//! - 急停会冻结闸门并作废所有待确认/已批准未执行的动作。

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::KernelError;
use crate::manifest::{PermissionTier, PERMISSION_SCOPES};

pub const DEFAULT_ACTION_TTL_MS: u64 = 120_000;
pub const MAX_ACTION_TTL_MS: u64 = 300_000;
pub const MIN_ACTION_TTL_MS: u64 = 1;
pub const MAX_DELEGATION_DEPTH: usize = 4;
pub const MAX_ACTION_ID_CHARS: usize = 64;
/// 待执行载荷上限（ADR 0056）：256 KiB（UTF-8 字节）。
pub const MAX_ACTION_PAYLOAD_BYTES: usize = 256 * 1024;

/// 动作提议来源。除 `user` 外都按不可信输入处理：只能经动作闸提交结构化请求，
/// 绝不把模型/网页/插件输出直接当宿主调用。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ActionSource {
    User,
    Plugin,
    Model,
    Web,
}

impl ActionSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Plugin => "plugin",
            Self::Model => "model",
            Self::Web => "web",
        }
    }

    pub fn is_untrusted(&self) -> bool {
        !matches!(self, Self::User)
    }
}

/// 谁在提议/执行动作：用户 → 代理运行 → 插件；`delegation_chain` 首项为用户、
/// 末项为当前代理运行 id，最多 4 层，给后续子代理委派留扩展点。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActorContext {
    pub user_id: String,
    pub agent_run_id: String,
    pub plugin_id: String,
    pub source: ActionSource,
    pub delegation_chain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionRequest {
    pub actor: ActorContext,
    pub plugin_id: String,
    /// 动作类型，与六条权限范围一一对应（read-local / write-local-file /
    /// write-public-ledger / export-external / network / device-hardware）。
    pub kind: String,
    /// 给人看的意图（宿主确认框展示；不回显秘密）。
    pub intent: String,
    /// 动作目标（联网地址、文件相对路径、硬件类型或数据范围说明）。
    pub target: String,
    /// 载荷内容摘要（可选，sha256 hex）；载荷正文不进动作闸与事实日志。
    #[serde(default)]
    pub payload_sha256: Option<String>,
    /// 请求有效期（毫秒，1–300000，默认 120000）。
    #[serde(default)]
    pub ttl_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    PendingConfirmation,
    Approved,
    Denied,
    Executed,
    Failed,
    Reversed,
}

impl ActionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingConfirmation => "pending_confirmation",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Executed => "executed",
            Self::Failed => "failed",
            Self::Reversed => "reversed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActionReceipt {
    /// 相对数据目录的落盘路径（如 `host-outbox/<pluginId>/notes/...`）。
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActionView {
    pub action_id: String,
    pub status: ActionStatus,
    pub actor: ActorContext,
    pub plugin_id: String,
    pub kind: String,
    pub permission: String,
    pub intent: String,
    pub target: String,
    /// 内核按动作类型与目标生成的可读后果说明（宿主确认框展示）。
    pub consequence: String,
    pub payload_sha256: Option<String>,
    /// 已托管载荷的字节数（ADR 0056，仅元信息，不含正文）。
    #[serde(default)]
    pub payload_bytes: Option<u64>,
    pub source_untrusted: bool,
    pub requires_confirmation: bool,
    pub tier: String,
    pub requested_at_ms: u64,
    pub expires_at_ms: u64,
    pub decided_at_ms: Option<u64>,
    pub decided_by: Option<String>,
    pub decision_reason: Option<String>,
    pub completed_at_ms: Option<u64>,
    pub failure: Option<String>,
    /// 参考执行器落盘回执（ADR 0056，仅路径/字节数/摘要）。
    #[serde(default)]
    pub receipt: Option<ActionReceipt>,
    pub reversed_at_ms: Option<u64>,
    pub reversal_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActionGateStatus {
    pub frozen: bool,
    pub pending_confirmation: usize,
    pub approved: usize,
    pub executed: usize,
    pub denied: usize,
    pub failed: usize,
    pub reversed: usize,
    pub total: usize,
}

pub fn clean_text(raw: &str, field: &str, max_chars: usize) -> Result<String, KernelError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(KernelError::Validation(format!("{field} 不能为空")));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(KernelError::Validation(format!(
            "{field} 不能包含控制字符或换行"
        )));
    }
    if trimmed.chars().count() > max_chars {
        return Err(KernelError::Validation(format!(
            "{field} 不能超过 {max_chars} 字符"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_actor(actor: &ActorContext, expected_plugin_id: &str) -> Result<(), KernelError> {
    clean_text(&actor.user_id, "actor.userId", 64)?;
    clean_text(&actor.agent_run_id, "actor.agentRunId", 64)?;
    clean_text(&actor.plugin_id, "actor.pluginId", 64)?;
    if actor.plugin_id != expected_plugin_id {
        return Err(KernelError::Validation(
            "actor.pluginId 必须与请求的 pluginId 一致".into(),
        ));
    }
    let chain = &actor.delegation_chain;
    if chain.len() < 2 || chain.len() > MAX_DELEGATION_DEPTH {
        return Err(KernelError::Validation(format!(
            "actor.delegationChain 长度需在 2–{MAX_DELEGATION_DEPTH}"
        )));
    }
    for item in chain {
        clean_text(item, "actor.delegationChain", 64)?;
    }
    if chain.first().map(String::as_str) != Some(actor.user_id.as_str()) {
        return Err(KernelError::Validation(
            "actor.delegationChain 首项必须是 userId".into(),
        ));
    }
    if chain.last().map(String::as_str) != Some(actor.agent_run_id.as_str()) {
        return Err(KernelError::Validation(
            "actor.delegationChain 末项必须是 agentRunId".into(),
        ));
    }
    Ok(())
}

pub fn validate_kind(kind: &str) -> Result<(), KernelError> {
    if !PERMISSION_SCOPES.contains(&kind) {
        return Err(KernelError::Validation(format!(
            "未知动作类型（需与六条权限范围一致）：{kind}"
        )));
    }
    Ok(())
}

pub fn validate_payload_sha(raw: Option<&str>) -> Result<Option<String>, KernelError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(KernelError::Validation(
            "payloadSha256 需为 64 位十六进制摘要".into(),
        ));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

pub fn resolve_ttl_ms(raw: Option<u64>) -> Result<u64, KernelError> {
    let ttl = raw.unwrap_or(DEFAULT_ACTION_TTL_MS);
    if !(MIN_ACTION_TTL_MS..=MAX_ACTION_TTL_MS).contains(&ttl) {
        return Err(KernelError::Validation(format!(
            "ttlMs 需在 {MIN_ACTION_TTL_MS}–{MAX_ACTION_TTL_MS} 之间"
        )));
    }
    Ok(ttl)
}

/// 可读后果说明：只用动作类型与目标生成，不回显任何载荷内容。
pub fn consequence(kind: &str, target: &str, operator: Option<&str>) -> String {
    let who = operator
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| format!("（运营者：{v}）"))
        .unwrap_or_default();
    match kind {
        "read-local" => format!("读取本机数据：{target}"),
        "write-local-file" => format!("写入本机文件：{target}"),
        "write-public-ledger" => format!("写入跨产品公账{who}：{target}"),
        "export-external" => format!("导出到本机外部位置：{target}"),
        "network" => format!("联网访问：{target}"),
        "device-hardware" => format!("调用本机硬件：{target}"),
        _ => format!("执行动作：{target}"),
    }
}

pub fn tier_str(tier: PermissionTier) -> &'static str {
    tier.as_str()
}

pub fn requested_payload(
    action_id: &str,
    actor: &ActorContext,
    kind: &str,
    intent: &str,
    target: &str,
    consequence: &str,
    payload_sha256: Option<&str>,
    tier: &str,
    expires_at_ms: u64,
) -> serde_json::Value {
    json!({
        "actionId": action_id,
        "actor": actor,
        "pluginId": actor.plugin_id,
        "kind": kind,
        "permission": kind,
        "intent": intent,
        "target": target,
        "consequence": consequence,
        "payloadSha256": payload_sha256,
        "sourceUntrusted": actor.source.is_untrusted(),
        "requiresConfirmation": true,
        "tier": tier,
        "expiresAtMs": expires_at_ms,
    })
}
