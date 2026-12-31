//! 桌面桥契约 v1（Agent 本地能力与保险柜解密执行路由）：
//! - 桌面节点在控制台配对（生成只回显一次的节点令牌，仅存 SHA-256），由节点进程以
//!   Bearer 令牌调用 `POST /api/agent-bridge/v1/register` 声明本地能力（含 `vault: true` 的保险柜能力），
//!   再轮询 `POST /api/agent-bridge/v1/poll` 领取已批准的本地任务，执行后
//!   `POST /api/agent-bridge/v1/jobs/{job_id}/result` 提交结果（`completed`/`failed`）；
//! - Agent 运行时把已注册节点的每个能力暴露为工具 `desktop__<nodeId>__<capabilityId>`；模型调用时
//!   宿主登记桥任务（`pending_confirmation`，始终需控制台人工批准，不参与 `auto-read-host`），
//!   批准后入队由节点领取；结果回填模型后走原有运行闭环；
//! - 保险柜契约：`vault: true` 的本地能力由桌面节点在本地解密并执行，服务端不下发也拿不到保险柜密钥/明文；
//!   节点只回传**脱敏摘要对象**（宿主强制结果必须是 JSON 对象），完整数据留在桌面端。状态文件
//!   `data/ops/agent-bridge.json`（0600、原子写、限长）只存任务摘要/输入输出哈希与字节数；
//!   平台审计仅记 `agent.bridge.*` 元信息（节点 id、任务 id、能力、哈希/字节数），不记输入/结果正文。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::capability::{validate_input, CapabilityCaller};
use hivepost_core::digest::content_sha256_hex;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

const STATE_REL: &str = "ops/agent-bridge.json";
const STATE_SCHEMA: u32 = 1;
const MAX_STATE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_NODES: usize = 8;
const MAX_CAPABILITIES_PER_NODE: usize = 16;
const MAX_JOBS: usize = 40;
const DEFAULT_JOB_TTL_MS: u64 = 10 * 60 * 1000;
const MAX_INPUT_BYTES: usize = 16 * 1024;
const MAX_RESULT_BYTES: usize = 16 * 1024;
const MAX_TOOL_RESULT_BYTES: usize = 12 * 1024;
const MAX_PREVIEW_CHARS: usize = 300;
const MAX_NODE_NAME_CHARS: usize = 60;
const CONTRACT_VERSION: u32 = 1;

pub fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/agent/bridge", get(bridge_view))
        .route("/api/console/agent/bridge/nodes", post(node_create))
        .route(
            "/api/console/agent/bridge/nodes/{node_id}",
            axum::routing::delete(node_delete),
        )
        .route("/api/console/agent/bridge/jobs/{job_id}", get(job_detail))
        .route(
            "/api/console/agent/bridge/jobs/{job_id}/approve",
            post(job_approve),
        )
        .route(
            "/api/console/agent/bridge/jobs/{job_id}/deny",
            post(job_deny),
        )
}

pub fn node_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/agent-bridge/v1/register", post(node_register))
        .route("/api/agent-bridge/v1/poll", post(node_poll))
        .route(
            "/api/agent-bridge/v1/jobs/{job_id}/result",
            post(node_result),
        )
}

/* -------------------- 持久化状态 -------------------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeCapability {
    id: String,
    title: String,
    purpose: String,
    side_effect: String,
    #[serde(default)]
    vault: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeNode {
    node_id: String,
    name: String,
    token_sha256: String,
    #[serde(default)]
    capabilities: Vec<BridgeCapability>,
    created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registered_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_seen_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeJob {
    job_id: String,
    node_id: String,
    tool_name: String,
    capability_id: String,
    #[serde(default)]
    vault: bool,
    /// `pending_confirmation` | `queued` | `claimed` | `completed` | `failed` | `denied` | `expired`
    status: String,
    caller: CapabilityCaller,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    created_at_ms: u64,
    expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decided_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claimed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input_sha256: Option<String>,
    #[serde(default)]
    input_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result_sha256: Option<String>,
    #[serde(default)]
    result_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BridgeState {
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    next_seq: u64,
    #[serde(default)]
    nodes: Vec<BridgeNode>,
    #[serde(default)]
    jobs: Vec<BridgeJob>,
}

pub struct AgentBridgeStore {
    path: PathBuf,
    state: BridgeState,
    disk_signature: Option<(u128, u64)>,
}

fn now_ms() -> u64 {
    super::site_backup::now_unix_ms()
}

fn truncate_chars(raw: &str, max: usize) -> String {
    raw.chars().take(max).collect()
}

fn file_signature(path: &Path) -> Option<(u128, u64)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((modified.as_nanos(), meta.len()))
}

fn read_state_from_disk(path: &Path) -> BridgeState {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_STATE_BYTES => fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BridgeState>(&bytes).ok())
            .filter(|state| state.schema == STATE_SCHEMA)
            .unwrap_or_default(),
        _ => BridgeState::default(),
    }
}

impl AgentBridgeStore {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(STATE_REL);
        let state = read_state_from_disk(&path);
        let disk_signature = file_signature(&path);
        Self {
            path,
            state,
            disk_signature,
        }
    }

    fn reload_if_changed(&mut self) {
        let signature = file_signature(&self.path);
        if signature != self.disk_signature {
            self.state = read_state_from_disk(&self.path);
            self.disk_signature = signature;
        }
    }

    fn save(&mut self) {
        let Some(parent) = self.path.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        self.state.schema = STATE_SCHEMA;
        let Ok(body) = serde_json::to_vec(&self.state) else {
            return;
        };
        let tmp = self.path.with_extension("json.tmp");
        if fs::write(&tmp, &body).is_err() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if fs::rename(&tmp, &self.path).is_ok() {
            self.disk_signature = file_signature(&self.path);
        }
    }

    fn expire_jobs(&mut self) -> bool {
        let now = now_ms();
        let mut changed = false;
        for job in &mut self.state.jobs {
            let active = matches!(
                job.status.as_str(),
                "pending_confirmation" | "queued" | "claimed"
            );
            if active && now > job.expires_at_ms {
                job.status = "expired".to_string();
                job.failure = Some("bridge.expired".to_string());
                job.failure_message = Some("桌面桥任务已过期".to_string());
                job.completed_at_ms = Some(now);
                job.input = None;
                job.result = None;
                changed = true;
            }
        }
        changed
    }

    fn prune_jobs(&mut self) {
        while self.state.jobs.len() > MAX_JOBS {
            let removable = self.state.jobs.iter().position(|job| {
                !matches!(
                    job.status.as_str(),
                    "pending_confirmation" | "queued" | "claimed"
                )
            });
            match removable {
                Some(index) => {
                    self.state.jobs.remove(index);
                }
                None => break,
            }
        }
    }
}

pub fn load_store(data_dir: &Path) -> Arc<Mutex<AgentBridgeStore>> {
    Arc::new(Mutex::new(AgentBridgeStore::load(data_dir)))
}

fn lock_bridge(state: &PlatformWebState) -> Result<MutexGuard<'_, AgentBridgeStore>, Response> {
    let mut guard = state.bridge.lock().map_err(|_| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bridge.unavailable",
            "Agent 桌面桥状态锁不可用",
        )
    })?;
    guard.reload_if_changed();
    Ok(guard)
}

fn require_admin(session: &PlatformSession, message: &str) -> Result<(), Response> {
    if session.instance_admin {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            message,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
async fn audit_bridge(
    state: &PlatformWebState,
    actor_id: Option<&str>,
    actor_type: &str,
    request_id: Option<&str>,
    action: &str,
    outcome: &str,
    target_type: Option<&str>,
    target_id: Option<&str>,
    detail: Value,
) {
    state
        .auth
        .record_instance_audit(
            actor_id,
            actor_type,
            action,
            outcome,
            request_id,
            target_type,
            target_id,
            detail,
        )
        .await;
}

/* -------------------- 视图与内部状态操作 -------------------- */

fn job_view(job: &BridgeJob) -> Value {
    json!({
        "jobId": job.job_id,
        "nodeId": job.node_id,
        "toolName": job.tool_name,
        "capabilityId": job.capability_id,
        "vault": job.vault,
        "status": job.status,
        "caller": job.caller,
        "reason": job.reason,
        "createdAtMs": job.created_at_ms,
        "expiresAtMs": job.expires_at_ms,
        "decidedAtMs": job.decided_at_ms,
        "decidedBy": job.decided_by,
        "claimedAtMs": job.claimed_at_ms,
        "completedAtMs": job.completed_at_ms,
        "inputSha256": job.input_sha256,
        "inputBytes": job.input_bytes,
        "resultSha256": job.result_sha256,
        "resultBytes": job.result_bytes,
        "failure": job.failure,
        "failureMessage": job.failure_message,
    })
}

fn node_view(node: &BridgeNode) -> Value {
    json!({
        "nodeId": node.node_id,
        "name": node.name,
        "registered": node.registered_at_ms.is_some(),
        "registeredAtMs": node.registered_at_ms,
        "lastSeenAtMs": node.last_seen_at_ms,
        "createdAtMs": node.created_at_ms,
        "capabilities": node.capabilities.iter().map(|cap| json!({
            "id": cap.id,
            "title": cap.title,
            "purpose": cap.purpose,
            "sideEffect": cap.side_effect,
            "vault": cap.vault,
            "toolName": format!("desktop__{}__{}", node.node_id, cap.id),
        })).collect::<Vec<_>>(),
    })
}

fn error_content(code: &str, message: &str) -> String {
    json!({ "error": code, "message": truncate_chars(message, MAX_PREVIEW_CHARS) }).to_string()
}

fn tool_result_content(output: &Value) -> String {
    let text = serde_json::to_string(output).unwrap_or_else(|_| "null".to_string());
    if text.len() <= MAX_TOOL_RESULT_BYTES {
        return text;
    }
    let preview: String = text.chars().take(MAX_TOOL_RESULT_BYTES / 3).collect();
    json!({ "truncated": true, "preview": preview }).to_string()
}

/// 桌面节点能力对应的工具描述（供 Agent 工具目录与模型工具定义使用）。
pub struct DesktopToolSpec {
    pub tool_name: String,
    pub node_id: String,
    pub capability_id: String,
    pub title: String,
    pub purpose: String,
    pub input: Value,
    pub side_effect: String,
    pub vault: bool,
}

pub fn desktop_tool_specs(store: &AgentBridgeStore) -> Vec<DesktopToolSpec> {
    let mut specs = Vec::new();
    for node in &store.state.nodes {
        if node.registered_at_ms.is_none() {
            continue;
        }
        for cap in &node.capabilities {
            specs.push(DesktopToolSpec {
                tool_name: format!("desktop__{}__{}", node.node_id, cap.id),
                node_id: node.node_id.clone(),
                capability_id: cap.id.clone(),
                title: cap.title.clone(),
                purpose: cap.purpose.clone(),
                input: cap
                    .input
                    .clone()
                    .unwrap_or_else(|| json!({ "type": "object" })),
                side_effect: cap.side_effect.clone(),
                vault: cap.vault,
            });
        }
    }
    specs
}

pub enum BridgeRegistration {
    Job { job_id: String },
    Error { code: String, message: String },
}

/// Agent 模型调用桌面能力：登记待确认桥任务（输入做 schema 校验；始终需控制台人工批准）。
pub fn request_job(
    store: &Arc<Mutex<AgentBridgeStore>>,
    node_id: &str,
    capability_id: &str,
    tool_name: &str,
    raw_input: Value,
    caller: CapabilityCaller,
    reason: Option<&str>,
) -> BridgeRegistration {
    let mut guard = match store.lock() {
        Ok(guard) => guard,
        Err(_) => {
            return BridgeRegistration::Error {
                code: "bridge.unavailable".to_string(),
                message: "Agent 桌面桥状态锁不可用".to_string(),
            }
        }
    };
    if guard.expire_jobs() {
        guard.save();
    }
    let Some(node_index) = guard
        .state
        .nodes
        .iter()
        .position(|node| node.node_id == node_id)
    else {
        return BridgeRegistration::Error {
            code: "capability.not-found".to_string(),
            message: format!("桌面节点不存在或已撤销：{node_id}"),
        };
    };
    let node = &guard.state.nodes[node_index];
    let Some(capability) = node
        .capabilities
        .iter()
        .find(|cap| cap.id == capability_id)
        .cloned()
    else {
        return BridgeRegistration::Error {
            code: "capability.not-found".to_string(),
            message: format!("桌面能力不存在或未注册：{capability_id}"),
        };
    };
    if node.registered_at_ms.is_none() {
        return BridgeRegistration::Error {
            code: "capability.not-found".to_string(),
            message: "桌面节点尚未完成注册".to_string(),
        };
    }
    let input = if raw_input.is_null() {
        json!({})
    } else {
        raw_input
    };
    if !input.is_object() {
        return BridgeRegistration::Error {
            code: "capability.input-invalid".to_string(),
            message: "桌面能力输入必须是 JSON 对象".to_string(),
        };
    }
    let input_bytes = match serde_json::to_vec(&input) {
        Ok(bytes) => bytes,
        Err(_) => {
            return BridgeRegistration::Error {
                code: "capability.input-invalid".to_string(),
                message: "桌面能力输入无法序列化".to_string(),
            }
        }
    };
    if input_bytes.len() > MAX_INPUT_BYTES {
        return BridgeRegistration::Error {
            code: "capability.input-too-large".to_string(),
            message: format!(
                "桌面能力输入 {} 字节，超过上限 {MAX_INPUT_BYTES} 字节",
                input_bytes.len()
            ),
        };
    }
    let schema = capability
        .input
        .clone()
        .unwrap_or_else(|| json!({ "type": "object" }));
    if let Err(message) = validate_input(&schema, &input) {
        return BridgeRegistration::Error {
            code: "capability.input-invalid".to_string(),
            message: format!("输入不符合桌面能力 {capability_id} 的 input schema：{message}"),
        };
    }
    let reason = match reason.map(str::trim).filter(|value| !value.is_empty()) {
        Some(raw) if raw.chars().count() > 200 => {
            return BridgeRegistration::Error {
                code: "capability.shape".to_string(),
                message: "调用说明不能超过 200 字符".to_string(),
            }
        }
        Some(raw) => Some(raw.to_string()),
        None => None,
    };
    let now = now_ms();
    guard.state.schema = STATE_SCHEMA;
    guard.state.next_seq = guard.state.next_seq.saturating_add(1);
    let job_id = format!("bridge-{:06}", guard.state.next_seq);
    let input_sha256 = content_sha256_hex(&input_bytes);
    let input_len = input_bytes.len() as u64;
    let state = &mut guard.state;
    state.jobs.push(BridgeJob {
        job_id: job_id.clone(),
        node_id: node_id.to_string(),
        tool_name: tool_name.to_string(),
        capability_id: capability.id.clone(),
        vault: capability.vault,
        status: "pending_confirmation".to_string(),
        caller,
        reason,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(DEFAULT_JOB_TTL_MS),
        decided_at_ms: None,
        decided_by: None,
        claimed_at_ms: None,
        completed_at_ms: None,
        input: Some(input),
        input_sha256: Some(input_sha256),
        input_bytes: input_len,
        result: None,
        result_sha256: None,
        result_bytes: 0,
        failure: None,
        failure_message: None,
    });
    guard.prune_jobs();
    guard.save();
    BridgeRegistration::Job { job_id }
}

/// 读取桥任务结果：仍在等待（待批准/排队/已领取）返回 `None`，已结束返回回填模型的工具结果文本。
pub fn resolve_job(store: &Arc<Mutex<AgentBridgeStore>>, job_id: &str) -> Option<String> {
    let mut guard = store.lock().ok()?;
    let mut changed = guard.expire_jobs();
    let job = guard
        .state
        .jobs
        .iter_mut()
        .find(|job| job.job_id == job_id)?;
    let content = match job.status.as_str() {
        "completed" => {
            let content = tool_result_content(job.result.as_ref().unwrap_or(&Value::Null));
            // 结果正文只保留到本次回填模型，之后仅留哈希与字节数。
            if job.result.take().is_some() {
                changed = true;
            }
            Some(content)
        }
        "failed" => Some(error_content(
            "agent.bridge-failed",
            job.failure_message.as_deref().unwrap_or("桌面节点执行失败"),
        )),
        "denied" => Some(error_content(
            "capability.denied",
            "用户拒绝了该桌面能力调用",
        )),
        "expired" => Some(error_content("agent.bridge-expired", "桌面桥任务已过期")),
        _ => None,
    };
    if changed {
        guard.save();
    }
    content
}

/// 运行取消时终止桥任务：待确认/排队/领取中的任务置为拒绝并清理输入。
pub fn cancel_job(store: &Arc<Mutex<AgentBridgeStore>>, job_id: &str, by: &str) {
    let Ok(mut guard) = store.lock() else {
        return;
    };
    let mut changed = false;
    if let Some(job) = guard.state.jobs.iter_mut().find(|job| job.job_id == job_id) {
        if matches!(
            job.status.as_str(),
            "pending_confirmation" | "queued" | "claimed"
        ) {
            job.status = "denied".to_string();
            job.decided_at_ms = Some(now_ms());
            job.decided_by = Some(by.to_string());
            job.failure = Some("run-cancelled".to_string());
            job.input = None;
            changed = true;
        }
    }
    if changed {
        guard.save();
    }
}

/* -------------------- 控制台 API（实例管理员） -------------------- */

fn bridge_view_json(store: &AgentBridgeStore) -> Value {
    let mut jobs: Vec<&BridgeJob> = store.state.jobs.iter().collect();
    jobs.sort_by_key(|job| std::cmp::Reverse(job.created_at_ms));
    json!({
        "contractVersion": CONTRACT_VERSION,
        "nodes": store.state.nodes.iter().map(node_view).collect::<Vec<_>>(),
        "jobs": jobs.into_iter().take(50).map(job_view).collect::<Vec<_>>(),
        "endpoints": {
            "register": "/api/agent-bridge/v1/register",
            "poll": "/api/agent-bridge/v1/poll",
            "result": "/api/agent-bridge/v1/jobs/{jobId}/result",
        },
        "limits": {
            "maxNodes": MAX_NODES,
            "maxCapabilitiesPerNode": MAX_CAPABILITIES_PER_NODE,
            "maxInputBytes": MAX_INPUT_BYTES,
            "maxResultBytes": MAX_RESULT_BYTES,
            "jobTtlMs": DEFAULT_JOB_TTL_MS,
        },
    })
}

/// 成员侧只读桌面桥视图：节点配置与任务元信息由实例管理员维护，成员只读。
pub(crate) fn member_view_json(state: &PlatformWebState) -> Value {
    match state.bridge.lock() {
        Ok(mut store) => {
            store.reload_if_changed();
            bridge_view_json(&store)
        }
        Err(_) => json!({
            "contractVersion": CONTRACT_VERSION,
            "nodes": [],
            "jobs": [],
            "endpoints": {
                "register": "/api/agent-bridge/v1/register",
                "poll": "/api/agent-bridge/v1/poll",
                "result": "/api/agent-bridge/v1/jobs/{jobId}/result",
            },
            "limits": {
                "maxNodes": MAX_NODES,
                "maxCapabilitiesPerNode": MAX_CAPABILITIES_PER_NODE,
                "maxInputBytes": MAX_INPUT_BYTES,
                "maxResultBytes": MAX_RESULT_BYTES,
                "jobTtlMs": DEFAULT_JOB_TTL_MS,
            },
        }),
    }
}

type BridgeDecisionError = (StatusCode, &'static str, String);

fn decide_job_inner(
    state: &PlatformWebState,
    job_id: &str,
    approve: bool,
    actor: &str,
) -> Result<(Value, String), BridgeDecisionError> {
    let mut store = state.bridge.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "bridge.unavailable",
            "Agent 桌面桥状态锁不可用".to_string(),
        )
    })?;
    store.reload_if_changed();
    if store.expire_jobs() {
        store.save();
    }
    let node_ok = store
        .state
        .jobs
        .iter()
        .find(|job| job.job_id == job_id)
        .map(|job| {
            store.state.nodes.iter().any(|node| {
                node.node_id == job.node_id
                    && node
                        .capabilities
                        .iter()
                        .any(|cap| cap.id == job.capability_id)
            })
        })
        .unwrap_or(false);
    let Some(job) = store.state.jobs.iter_mut().find(|job| job.job_id == job_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            "bridge.not-found",
            "桌面桥任务不存在".to_string(),
        ));
    };
    if job.status != "pending_confirmation" {
        return Err((
            StatusCode::CONFLICT,
            "bridge.state",
            format!("桌面桥任务不在待确认状态：{}", job.status),
        ));
    }
    let now = now_ms();
    if approve {
        if !node_ok {
            job.status = "failed".to_string();
            job.failure = Some("bridge.node-unavailable".to_string());
            job.failure_message = Some("桌面节点或能力已不可用".to_string());
            job.completed_at_ms = Some(now);
            job.input = None;
            let error = (
                StatusCode::CONFLICT,
                "bridge.node-unavailable",
                "桌面节点或能力已不可用，任务已标记失败".to_string(),
            );
            store.save();
            return Err(error);
        }
        job.status = "queued".to_string();
        job.decided_at_ms = Some(now);
        job.decided_by = Some(actor.to_string());
    } else {
        job.status = "denied".to_string();
        job.decided_at_ms = Some(now);
        job.decided_by = Some(actor.to_string());
        job.failure = Some("user-denied".to_string());
        job.input = None;
    }
    let view = job_view(job);
    let node_id = job.node_id.clone();
    store.save();
    Ok((view, node_id))
}

/// 成员侧审批/拒绝绑定到本人待审批运行中的桌面桥任务（调用方已校验对话归属与待审批项）。
pub(crate) fn decide_job_for_member(
    state: &PlatformWebState,
    job_id: &str,
    approve: bool,
    actor: &str,
) -> Result<Value, BridgeDecisionError> {
    decide_job_inner(state, job_id, approve, actor).map(|(view, _)| view)
}

async fn bridge_view(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可查看 Agent 桌面桥") {
        return response;
    }
    let store = match lock_bridge(&state) {
        Ok(store) => store,
        Err(response) => return response,
    };
    Json(bridge_view_json(&store)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeCreateRequest {
    name: String,
}

async fn node_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<NodeCreateRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可管理 Agent 桌面节点")
    {
        return response;
    }
    let name = request.name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NODE_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "bridge.node",
            format!("节点名称需为 1–{MAX_NODE_NAME_CHARS} 个字符且不含控制字符"),
        );
    }
    let mut token_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut token_bytes);
    let token = format!("hbnode_{}", hex::encode(token_bytes));
    let token_sha256 = content_sha256_hex(token.as_bytes());
    let (node_id, view) = {
        let mut store = match lock_bridge(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        if store.state.nodes.len() >= MAX_NODES {
            return json_error(
                StatusCode::CONFLICT,
                "bridge.node-limit",
                format!("桌面节点最多 {MAX_NODES} 个，请先撤销旧节点"),
            );
        }
        store.state.schema = STATE_SCHEMA;
        store.state.next_seq = store.state.next_seq.saturating_add(1);
        let node_id = format!("node-{:06}", store.state.next_seq);
        let now = now_ms();
        let node = BridgeNode {
            node_id: node_id.clone(),
            name: name.to_string(),
            token_sha256,
            capabilities: Vec::new(),
            created_at_ms: now,
            registered_at_ms: None,
            last_seen_at_ms: None,
        };
        let view = node_view(&node);
        store.state.nodes.push(node);
        store.save();
        (node_id, view)
    };
    audit_bridge(
        &state,
        Some(&session.account_id),
        "account",
        Some(&request_ctx.request_id),
        "agent.bridge.node.create",
        "success",
        Some("bridge_node"),
        Some(&node_id),
        json!({ "nodeId": node_id, "name": name }),
    )
    .await;
    Json(json!({
        "node": view,
        "token": token,
        "tokenNotice": "节点令牌只回显这一次，请立即保存到桌面节点配置中",
    }))
    .into_response()
}

async fn node_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(node_id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可管理 Agent 桌面节点")
    {
        return response;
    }
    {
        let mut store = match lock_bridge(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(index) = store
            .state
            .nodes
            .iter()
            .position(|node| node.node_id == node_id)
        else {
            return json_error(StatusCode::NOT_FOUND, "bridge.not-found", "桌面节点不存在");
        };
        store.state.nodes.remove(index);
        let now = now_ms();
        for job in &mut store.state.jobs {
            let active = job.node_id == node_id
                && matches!(
                    job.status.as_str(),
                    "pending_confirmation" | "queued" | "claimed"
                );
            if active {
                job.status = "failed".to_string();
                job.failure = Some("bridge.node-revoked".to_string());
                job.failure_message = Some("桌面节点已撤销".to_string());
                job.completed_at_ms = Some(now);
                job.input = None;
                job.result = None;
            }
        }
        store.save();
    }
    audit_bridge(
        &state,
        Some(&session.account_id),
        "account",
        Some(&request_ctx.request_id),
        "agent.bridge.node.delete",
        "success",
        Some("bridge_node"),
        Some(&node_id),
        json!({ "nodeId": node_id }),
    )
    .await;
    let store = match lock_bridge(&state) {
        Ok(store) => store,
        Err(response) => return response,
    };
    Json(json!({ "deleted": true, "bridge": bridge_view_json(&store) })).into_response()
}

async fn job_detail(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可查看 Agent 桌面桥任务")
    {
        return response;
    }
    let mut store = match lock_bridge(&state) {
        Ok(store) => store,
        Err(response) => return response,
    };
    if store.expire_jobs() {
        store.save();
    }
    let Some(job) = store.state.jobs.iter().find(|job| job.job_id == job_id) else {
        return json_error(
            StatusCode::NOT_FOUND,
            "bridge.not-found",
            "桌面桥任务不存在",
        );
    };
    let mut body = json!({ "job": job_view(job) });
    if let Some(input) = &job.input {
        body["input"] = input.clone();
    }
    Json(body).into_response()
}

async fn job_approve(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可审批 Agent 桌面桥任务")
    {
        return response;
    }
    let (view, node_id) = match decide_job_inner(&state, &job_id, true, &session.username) {
        Ok(value) => value,
        Err((status, code, message)) => return json_error(status, code, &message),
    };
    audit_bridge(
        &state,
        Some(&session.account_id),
        "account",
        Some(&request_ctx.request_id),
        "agent.bridge.approve",
        "success",
        Some("bridge_job"),
        Some(&job_id),
        json!({ "jobId": job_id, "nodeId": node_id }),
    )
    .await;
    Json(json!({ "job": view })).into_response()
}

async fn job_deny(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可审批 Agent 桌面桥任务")
    {
        return response;
    }
    let (view, node_id) = match decide_job_inner(&state, &job_id, false, &session.username) {
        Ok(value) => value,
        Err((status, code, message)) => return json_error(status, code, &message),
    };
    audit_bridge(
        &state,
        Some(&session.account_id),
        "account",
        Some(&request_ctx.request_id),
        "agent.bridge.deny",
        "success",
        Some("bridge_job"),
        Some(&job_id),
        json!({ "jobId": job_id, "nodeId": node_id }),
    )
    .await;
    Json(json!({ "job": view })).into_response()
}

/* -------------------- 桌面节点 API（Bearer 节点令牌） -------------------- */

fn presented_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// 以节点令牌定位节点；失败统一 401 不泄露节点是否存在。
fn authenticate_node(store: &mut AgentBridgeStore, headers: &HeaderMap) -> Result<usize, Response> {
    let Some(token) = presented_token(headers) else {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "bridge.auth",
            "桌面节点请求需要有效的 Bearer 节点令牌",
        ));
    };
    let hash = content_sha256_hex(token.as_bytes());
    let Some(index) = store
        .state
        .nodes
        .iter()
        .position(|node| node.token_sha256 == hash)
    else {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "bridge.auth",
            "桌面节点请求需要有效的 Bearer 节点令牌",
        ));
    };
    Ok(index)
}

fn parse_optional_json(body: &Bytes) -> Result<Value, Response> {
    let text = std::str::from_utf8(body)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "bridge.shape", "请求体不是 UTF-8"))?;
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str::<Value>(text).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "bridge.shape",
            "请求体不是合法 JSON",
        )
    })
}

fn valid_capability_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 40
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

fn validate_capabilities(raw: &Value) -> Result<Vec<BridgeCapability>, String> {
    let Some(list) = raw.as_array() else {
        return Err("capabilities 需为数组".to_string());
    };
    if list.len() > MAX_CAPABILITIES_PER_NODE {
        return Err(format!(
            "每个节点最多声明 {MAX_CAPABILITIES_PER_NODE} 个能力"
        ));
    }
    let mut capabilities = Vec::new();
    for item in list {
        let Some(object) = item.as_object() else {
            return Err("capabilities 每项需为对象".to_string());
        };
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "id" | "title" | "purpose" | "sideEffect" | "vault" | "input"
            ) {
                return Err(format!("capabilities 含未知字段：{key}"));
            }
        }
        let id = object
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !valid_capability_id(id) {
            return Err(format!(
                "能力 id 只能是小写字母/数字/连字符，1–40 字符，首尾不能是连字符：{id}"
            ));
        }
        if capabilities
            .iter()
            .any(|cap: &BridgeCapability| cap.id == id)
        {
            return Err(format!("能力 id 重复：{id}"));
        }
        let title = object
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if title.is_empty() || title.chars().count() > 60 || title.chars().any(char::is_control) {
            return Err(format!("能力 {id} 的 title 需为 1–60 字符且不含控制字符"));
        }
        let purpose = object
            .get("purpose")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if purpose.is_empty()
            || purpose.chars().count() > 200
            || purpose.chars().any(char::is_control)
        {
            return Err(format!(
                "能力 {id} 的 purpose 需为 1–200 字符且不含控制字符"
            ));
        }
        let side_effect = object
            .get("sideEffect")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !matches!(side_effect, "read" | "local-write" | "external") {
            return Err(format!(
                "能力 {id} 的 sideEffect 只能是 read / local-write / external"
            ));
        }
        let vault = match object.get("vault") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return Err(format!("能力 {id} 的 vault 需为布尔值")),
        };
        let input = match object.get("input") {
            None | Some(Value::Null) => None,
            Some(Value::Object(_)) => Some(object.get("input").cloned().unwrap_or(Value::Null)),
            Some(_) => return Err(format!("能力 {id} 的 input 需为 JSON Schema 对象")),
        };
        if let Some(schema) = &input {
            let size = serde_json::to_vec(schema)
                .map(|bytes| bytes.len())
                .unwrap_or(0);
            if size > 4096 {
                return Err(format!("能力 {id} 的 input schema 过大（上限 4096 字节）"));
            }
        }
        capabilities.push(BridgeCapability {
            id: id.to_string(),
            title: title.to_string(),
            purpose: purpose.to_string(),
            side_effect: side_effect.to_string(),
            vault,
            input,
        });
    }
    Ok(capabilities)
}

async fn node_register(
    State(state): State<PlatformWebState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let payload = match parse_optional_json(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    if !payload.is_object() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "bridge.shape",
            "请求体需为 JSON 对象",
        );
    }
    let Some(object) = payload.as_object() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "bridge.shape",
            "请求体需为 JSON 对象",
        );
    };
    for key in object.keys() {
        if key != "capabilities" {
            return json_error(
                StatusCode::BAD_REQUEST,
                "bridge.shape",
                format!("含未知字段：{key}"),
            );
        }
    }
    let capabilities =
        match validate_capabilities(object.get("capabilities").unwrap_or(&Value::Null)) {
            Ok(capabilities) => capabilities,
            Err(message) => {
                return json_error(StatusCode::BAD_REQUEST, "bridge.capabilities", message)
            }
        };
    let (node_id, capability_count) = {
        let mut store = match lock_bridge(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let index = match authenticate_node(&mut store, &headers) {
            Ok(index) => index,
            Err(response) => return response,
        };
        let now = now_ms();
        let node = &mut store.state.nodes[index];
        node.capabilities = capabilities;
        node.registered_at_ms = Some(now);
        node.last_seen_at_ms = Some(now);
        let node_id = node.node_id.clone();
        let count = node.capabilities.len();
        store.save();
        (node_id, count)
    };
    audit_bridge(
        &state,
        None,
        "system",
        None,
        "agent.bridge.node.register",
        "success",
        Some("bridge_node"),
        Some(&node_id),
        json!({ "nodeId": node_id, "capabilities": capability_count }),
    )
    .await;
    Json(json!({
        "ok": true,
        "nodeId": node_id,
        "contractVersion": CONTRACT_VERSION,
        "capabilities": capability_count,
        "pollIntervalMs": 2000,
    }))
    .into_response()
}

async fn node_poll(State(state): State<PlatformWebState>, headers: HeaderMap) -> Response {
    let job = {
        let mut store = match lock_bridge(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        if store.expire_jobs() {
            store.save();
        }
        let index = match authenticate_node(&mut store, &headers) {
            Ok(index) => index,
            Err(response) => return response,
        };
        if store.state.nodes[index].registered_at_ms.is_none() {
            return json_error(
                StatusCode::CONFLICT,
                "bridge.not-registered",
                "请先调用 register 声明本地能力",
            );
        }
        let now = now_ms();
        let node_id = store.state.nodes[index].node_id.clone();
        store.state.nodes[index].last_seen_at_ms = Some(now);
        let job_index = store
            .state
            .jobs
            .iter()
            .position(|job| job.node_id == node_id && job.status == "queued");
        match job_index {
            Some(job_index) => {
                let job = &mut store.state.jobs[job_index];
                job.status = "claimed".to_string();
                job.claimed_at_ms = Some(now);
                let value = json!({
                    "jobId": job.job_id,
                    "nodeId": job.node_id,
                    "toolName": job.tool_name,
                    "capabilityId": job.capability_id,
                    "vault": job.vault,
                    "input": job.input.clone().unwrap_or(Value::Null),
                    "createdAtMs": job.created_at_ms,
                    "expiresAtMs": job.expires_at_ms,
                    "resultEndpoint": format!("/api/agent-bridge/v1/jobs/{}/result", job.job_id),
                });
                store.save();
                Some(value)
            }
            None => {
                store.save();
                None
            }
        }
    };
    Json(json!({ "job": job.unwrap_or(Value::Null) })).into_response()
}

async fn node_result(
    State(state): State<PlatformWebState>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let payload = match parse_optional_json(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(object) = payload.as_object() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "bridge.shape",
            "请求体需为 JSON 对象",
        );
    };
    for key in object.keys() {
        if !matches!(key.as_str(), "status" | "result" | "error") {
            return json_error(
                StatusCode::BAD_REQUEST,
                "bridge.shape",
                format!("含未知字段：{key}"),
            );
        }
    }
    let status = object.get("status").and_then(Value::as_str).unwrap_or("");
    if status != "completed" && status != "failed" {
        return json_error(
            StatusCode::BAD_REQUEST,
            "bridge.result",
            "status 只能是 completed 或 failed",
        );
    }
    let result_value = object.get("result").cloned().unwrap_or(Value::Null);
    let error_message = object
        .get("error")
        .and_then(Value::as_object)
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| truncate_chars(value, MAX_PREVIEW_CHARS));
    {
        let mut store = match lock_bridge(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        if store.expire_jobs() {
            store.save();
        }
        let node_index = match authenticate_node(&mut store, &headers) {
            Ok(index) => index,
            Err(response) => return response,
        };
        let node_id = store.state.nodes[node_index].node_id.clone();
        store.state.nodes[node_index].last_seen_at_ms = Some(now_ms());
        let Some(job_index) = store.state.jobs.iter().position(|job| job.job_id == job_id) else {
            return json_error(
                StatusCode::NOT_FOUND,
                "bridge.not-found",
                "桌面桥任务不存在",
            );
        };
        if store.state.jobs[job_index].node_id != node_id {
            return json_error(
                StatusCode::NOT_FOUND,
                "bridge.not-found",
                "桌面桥任务不存在",
            );
        }
        if store.state.jobs[job_index].status != "claimed" {
            return json_error(
                StatusCode::CONFLICT,
                "bridge.state",
                format!(
                    "桌面桥任务不在已领取状态：{}",
                    store.state.jobs[job_index].status
                ),
            );
        }
        let now = now_ms();
        if status == "completed" {
            if store.state.jobs[job_index].vault && !result_value.is_object() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "bridge.result",
                    "保险柜能力只允许回传脱敏摘要对象，明文数据应留在桌面端",
                );
            }
            let bytes = match serde_json::to_vec(&result_value) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return json_error(StatusCode::BAD_REQUEST, "bridge.result", "结果无法序列化")
                }
            };
            if bytes.len() > MAX_RESULT_BYTES {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "bridge.result-too-large",
                    format!(
                        "结果 {} 字节，超过上限 {MAX_RESULT_BYTES} 字节",
                        bytes.len()
                    ),
                );
            }
            let sha = content_sha256_hex(&bytes);
            let job = &mut store.state.jobs[job_index];
            job.status = "completed".to_string();
            job.completed_at_ms = Some(now);
            job.input = None;
            job.result = Some(result_value);
            job.result_sha256 = Some(sha);
            job.result_bytes = bytes.len() as u64;
        } else {
            let job = &mut store.state.jobs[job_index];
            job.status = "failed".to_string();
            job.completed_at_ms = Some(now);
            job.input = None;
            job.result = None;
            job.failure = Some("bridge.node-error".to_string());
            job.failure_message =
                Some(error_message.unwrap_or_else(|| "桌面节点执行失败".to_string()));
        }
        store.save();
    }
    Json(json!({ "ok": true, "jobId": job_id, "status": status })).into_response()
}
