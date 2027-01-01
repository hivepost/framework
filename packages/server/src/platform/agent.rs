//! Agent 第一方系统应用最小运行时（对话 + 工具调用闭环）：
//! - 不写进内核特权路径：模型经宿主模型网关（`model_gateway`）调用；工具来自统一能力面
//!   （宿主内置只读工具 + 插件清单 `actions[]`），每次工具调用都先登记待确认（调用方 `source = model`、
//!   `client = agent`），由控制台人工批准执行后，Agent 才把工具结果回填给模型继续对话；
//! - 状态持久化在本机 `data/ops/agent.json`（0600、原子写、限长：最多 20 个对话、每对话 100 条消息）；
//!   消息正文与工具输出不写平台审计与日志，审计只记动作、对话/运行 id、工具名与用量元信息；
//! - 控制台接口均在会话守卫与实例管理员校验之后：网关设置（密钥只写不回显）/测试、对话增删查、
//!   发送消息驱动一轮运行、在工具审批/执行后继续运行。

use super::agent_context;
use super::auth::PlatformSession;
use super::config::DatabaseConfig;
use super::console;
use super::db::PlatformDb;
use super::host_tools;
use super::logging::RequestContext;
use super::model_gateway::{self, ChatRequest};
use super::web::PlatformWebState;
use super::workspace::json_error;
use super::PlatformError;
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::action::ActionSource;
use hivepost_core::capability::{CapabilityCaller, CapabilityInvocationRequest};
use hivepost_core::kernel::{HostProfile, Kernel};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

const STATE_REL: &str = "ops/agent.json";
const STATE_SCHEMA: u32 = 1;
const MAX_STATE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_CONVERSATIONS: usize = 20;
/// 状态文件中所有账号对话的总上限（每账号仍受 `MAX_CONVERSATIONS` 约束）。
const MAX_TOTAL_CONVERSATIONS: usize = 200;
pub const MAX_MESSAGES_PER_CONVERSATION: usize = 100;
const MAX_RUNS_PER_CONVERSATION: usize = 20;
const MAX_USER_MESSAGE_CHARS: usize = 4000;
const MAX_TITLE_CHARS: usize = 40;
pub const MAX_TURNS_PER_RUN: u32 = 6;
const MAX_TOOL_CALLS_PER_TURN: usize = 6;
const MAX_TOOL_ARGUMENTS_BYTES: usize = 16 * 1024;
const MAX_TOOL_RESULT_BYTES: usize = 12 * 1024;
const MAX_PREVIEW_CHARS: usize = 300;
const MAX_TOOL_CALL_ID_CHARS: usize = 64;
const DEFAULT_TITLE: &str = "新对话";
const TOOL_POLICY_MANUAL: &str = "manual";
const TOOL_POLICY_AUTO_READ_HOST: &str = "auto-read-host";
const AUTO_APPROVER: &str = "agent-policy";
pub const MAX_SCHEDULED_TASKS: usize = 8;
pub const MIN_SCHEDULED_INTERVAL_HOURS: u32 = 1;
pub const MAX_SCHEDULED_INTERVAL_HOURS: u32 = 168;
const MAX_SCHEDULED_TITLE_CHARS: usize = 60;
const MAX_SCHEDULED_PROMPT_CHARS: usize = 2000;

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/agent", get(agent_view))
        .route(
            "/api/console/agent/gateway",
            get(gateway_get).post(gateway_set),
        )
        .route("/api/console/agent/gateway/test", post(gateway_test))
        .route("/api/console/agent/policy", post(policy_update))
        .route("/api/console/agent/context", post(context_update))
        .route(
            "/api/console/agent/conversations",
            post(conversation_create),
        )
        .route(
            "/api/console/agent/conversations/{conversation_id}",
            get(conversation_get).delete(conversation_delete),
        )
        .route(
            "/api/console/agent/conversations/{conversation_id}/rename",
            post(conversation_rename),
        )
        .route(
            "/api/console/agent/conversations/{conversation_id}/messages",
            post(conversation_send),
        )
        .route(
            "/api/console/agent/conversations/{conversation_id}/runs/{run_id}/continue",
            post(run_continue),
        )
        .route(
            "/api/console/agent/conversations/{conversation_id}/runs/{run_id}/cancel",
            post(run_cancel),
        )
        .route(
            "/api/console/agent/conversations/{conversation_id}/runs/{run_id}/retry",
            post(run_retry),
        )
        .route("/api/console/agent/scheduled", post(scheduled_create))
        .route(
            "/api/console/agent/scheduled/{task_id}",
            post(scheduled_update).delete(scheduled_delete),
        )
        .route(
            "/api/console/agent/scheduled/{task_id}/run",
            post(scheduled_run_now),
        )
}

/// 成员侧 Agent 工作台 API（`/api/agent/*`）：
/// - 任意登录账号可用，仅能读写归属本人 `account_id` 的对话与运行（越权一律 404 `agent.not-found`）；
/// - 对话/运行/工具审批/取消/重试/流式回复/上下文检索复用同一运行时；
/// - 模型网关、工具策略、上下文来源、定时任务与桌面桥仍由实例管理员配置，成员只读不可改
///   （配置写接口显式返回 403 `agent.read-only`，控制台 `/api/console/agent*` 对成员保持 403）。
pub fn member_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/agent", get(member_agent_view))
        .route(
            "/api/agent/gateway",
            get(member_gateway_get)
                .post(member_read_only)
                .put(member_read_only)
                .delete(member_read_only),
        )
        .route("/api/agent/gateway/test", post(member_read_only))
        .route(
            "/api/agent/policy",
            get(member_policy_get)
                .post(member_read_only)
                .put(member_read_only)
                .delete(member_read_only),
        )
        .route(
            "/api/agent/context",
            get(member_context_get)
                .post(member_read_only)
                .put(member_read_only)
                .delete(member_read_only),
        )
        .route("/api/agent/tools", get(member_tools_get))
        .route(
            "/api/agent/scheduled",
            get(member_scheduled_get).post(member_read_only),
        )
        .route(
            "/api/agent/scheduled/{task_id}",
            post(member_read_only).delete(member_read_only),
        )
        .route(
            "/api/agent/scheduled/{task_id}/run",
            post(member_read_only),
        )
        .route("/api/agent/bridge", get(member_bridge_get))
        .route("/api/agent/bridge/nodes", post(member_read_only))
        .route(
            "/api/agent/bridge/nodes/{node_id}",
            axum::routing::delete(member_read_only),
        )
        .route(
            "/api/agent/bridge/jobs/{job_id}/approve",
            post(member_read_only),
        )
        .route(
            "/api/agent/bridge/jobs/{job_id}/deny",
            post(member_read_only),
        )
        .route("/api/agent/conversations", post(member_conversation_create))
        .route(
            "/api/agent/conversations/{conversation_id}",
            get(member_conversation_get).delete(member_conversation_delete),
        )
        .route(
            "/api/agent/conversations/{conversation_id}/rename",
            post(member_conversation_rename),
        )
        .route(
            "/api/agent/conversations/{conversation_id}/messages",
            post(member_conversation_send),
        )
        .route(
            "/api/agent/conversations/{conversation_id}/runs/{run_id}/continue",
            post(member_run_continue),
        )
        .route(
            "/api/agent/conversations/{conversation_id}/runs/{run_id}/cancel",
            post(member_run_cancel),
        )
        .route(
            "/api/agent/conversations/{conversation_id}/runs/{run_id}/retry",
            post(member_run_retry),
        )
        .route(
            "/api/agent/conversations/{conversation_id}/runs/{run_id}/pending/{invocation_id}/approve",
            post(member_pending_approve),
        )
        .route(
            "/api/agent/conversations/{conversation_id}/runs/{run_id}/pending/{invocation_id}/deny",
            post(member_pending_deny),
        )
}

/* -------------------- 持久化状态 -------------------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentToolCall {
    id: String,
    name: String,
    arguments: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentMessage {
    /// `user` | `assistant` | `tool`
    role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tool_calls: Vec<AgentToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_name: Option<String>,
    at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingInvocation {
    invocation_id: String,
    tool_call_id: String,
    tool_name: String,
    created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RunUsage {
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentRun {
    run_id: String,
    /// `running` | `waiting_approval` | `completed` | `failed`
    status: String,
    started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finished_at_ms: Option<u64>,
    #[serde(default)]
    turns: u32,
    #[serde(default)]
    pending: Vec<PendingInvocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_message: Option<String>,
    #[serde(default)]
    usage: RunUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retried_from: Option<String>,
    /// 本次运行装配的站点上下文元信息（只含来源/引用/摘要，不含片段正文）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    context: Option<agent_context::RunContextMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentConversation {
    id: String,
    title: String,
    /// 对话归属账号：成员工作台只读写 `account_id` 与当前会话账号一致的对话；
    /// 旧数据与系统定时任务对话可为空（仅控制台实例管理员可见）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
    created_at_ms: u64,
    updated_at_ms: u64,
    #[serde(default)]
    messages: Vec<AgentMessage>,
    #[serde(default)]
    runs: Vec<AgentRun>,
}

fn default_tool_policy() -> String {
    TOOL_POLICY_MANUAL.to_string()
}

fn default_context_max_chars() -> u32 {
    agent_context::DEFAULT_MAX_CONTEXT_CHARS as u32
}

fn normalized_policy(raw: &str) -> &'static str {
    if raw == TOOL_POLICY_AUTO_READ_HOST {
        TOOL_POLICY_AUTO_READ_HOST
    } else {
        TOOL_POLICY_MANUAL
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AgentState {
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    next_seq: u64,
    /// 工具审批策略：`manual`（默认，全部人工批准）| `auto-read-host`（仅宿主内置只读工具自动批准）。
    #[serde(default = "default_tool_policy")]
    tool_policy: String,
    /// 站点上下文来源白名单（默认空：不装配上下文）；见 `agent_context::CONTEXT_SOURCES`。
    #[serde(default)]
    context_sources: Vec<String>,
    /// 上下文装配字符上限（默认 4000，范围 500–8000）。
    #[serde(default = "default_context_max_chars")]
    context_max_chars: u32,
    #[serde(default)]
    conversations: Vec<AgentConversation>,
    #[serde(default)]
    scheduled_tasks: Vec<ScheduledAgentTask>,
}

/// Agent 定时任务定义（由宿主任务 `agent.scheduled` 驱动；每次到点在专属对话里运行一轮）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScheduledAgentTask {
    id: String,
    title: String,
    prompt: String,
    interval_hours: u32,
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_run_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_run_id: Option<String>,
    created_at_ms: u64,
    updated_at_ms: u64,
}

pub struct AgentStore {
    path: PathBuf,
    state: AgentState,
    /// 磁盘文件签名（修改时间纳秒 + 字节数）：检测 `hivepost-server-ops` 等其它进程的写入并在读取前重新加载。
    disk_signature: Option<(u128, u64)>,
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

fn read_state_from_disk(path: &Path) -> AgentState {
    let mut state = match fs::metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_STATE_BYTES => fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<AgentState>(&bytes).ok())
            .filter(|state| state.schema == STATE_SCHEMA)
            .unwrap_or_default(),
        _ => AgentState::default(),
    };
    state.tool_policy = normalized_policy(&state.tool_policy).to_string();
    state.context_sources = agent_context::normalize_stored_sources(state.context_sources);
    state.context_max_chars =
        agent_context::normalize_stored_max_chars(state.context_max_chars) as u32;
    state
}

fn now_ms() -> u64 {
    super::site_backup::now_unix_ms()
}

fn truncate_chars(raw: &str, max: usize) -> String {
    raw.chars().take(max).collect()
}

impl AgentStore {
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

    /// 其它进程（如 `hivepost-server-ops task-run`）改写了状态文件时，在本次访问前重新加载。
    fn reload_if_changed(&mut self) {
        let signature = file_signature(&self.path);
        if signature != self.disk_signature {
            self.state = read_state_from_disk(&self.path);
            self.disk_signature = signature;
        }
    }

    fn tool_policy_mode(&self) -> String {
        normalized_policy(&self.state.tool_policy).to_string()
    }

    fn context_config(&self) -> agent_context::ContextConfig {
        agent_context::ContextConfig {
            sources: self.state.context_sources.clone(),
            max_chars: self.state.context_max_chars as usize,
        }
    }

    fn save(&mut self) {
        let Some(parent) = self.path.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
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

    fn conversation_index(&self, conv_id: &str) -> Option<usize> {
        self.state
            .conversations
            .iter()
            .position(|conv| conv.id == conv_id)
    }

    fn run_index(&self, conv_id: &str, run_id: &str) -> Option<usize> {
        let conv_idx = self.conversation_index(conv_id)?;
        self.state.conversations[conv_idx]
            .runs
            .iter()
            .position(|run| run.run_id == run_id)
    }

    /// 追加一条消息；超过每对话上限时返回 `false` 且不修改状态。
    fn push_message(&mut self, conv_idx: usize, message: AgentMessage) -> bool {
        let conv = &mut self.state.conversations[conv_idx];
        if conv.messages.len() >= MAX_MESSAGES_PER_CONVERSATION {
            return false;
        }
        conv.messages.push(message);
        conv.updated_at_ms = now_ms();
        true
    }
}

fn lock_store(state: &PlatformWebState) -> Result<MutexGuard<'_, AgentStore>, Response> {
    let mut guard = state.agent.lock().map_err(|_| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "agent.unavailable",
            "Agent 状态锁不可用",
        )
    })?;
    guard.reload_if_changed();
    Ok(guard)
}

/// 供上下文检索模块读取当前上下文配置（不触发额外初始化）。
pub(crate) fn context_config_for(
    state: &PlatformWebState,
) -> Result<agent_context::ContextConfig, String> {
    let guard = state
        .agent
        .lock()
        .map_err(|_| "Agent 状态锁不可用".to_string())?;
    Ok(guard.context_config())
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

/// 审计详情补齐操作者与对话归属元信息（只增 id 字段，不碰消息/回复/工具正文）。
fn enrich_audit_detail(
    state: &PlatformWebState,
    actor_id: Option<&str>,
    mut detail: Value,
) -> Value {
    let Some(map) = detail.as_object_mut() else {
        return detail;
    };
    if let Some(actor) = actor_id {
        map.entry("actorAccountId".to_string())
            .or_insert_with(|| json!(actor));
    }
    if let Some(conv_id) = map
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        if !map.contains_key("ownerAccountId") {
            let owner = state.agent.lock().ok().and_then(|store| {
                store
                    .state
                    .conversations
                    .iter()
                    .find(|conv| conv.id == conv_id)
                    .map(|conv| conv.account_id.clone())
            });
            if let Some(owner) = owner {
                map.insert(
                    "ownerAccountId".to_string(),
                    owner.map(Value::String).unwrap_or(Value::Null),
                );
            }
        }
    }
    detail
}

#[allow(clippy::too_many_arguments)]
async fn audit_agent(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    outcome: &str,
    target_type: Option<&str>,
    target_id: Option<&str>,
    detail: Value,
) {
    let detail = enrich_audit_detail(state, Some(&session.account_id), detail);
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            action,
            outcome,
            Some(&request_ctx.request_id),
            target_type,
            target_id,
            detail,
        )
        .await;
}

/// 触发 Agent 运行的操作者身份：控制台实例管理员（account）或定时调度器（system）。
#[derive(Clone)]
struct AgentActor {
    account_id: Option<String>,
    username: String,
    actor_type: &'static str,
}

impl AgentActor {
    fn from_session(session: &PlatformSession) -> Self {
        Self {
            account_id: Some(session.account_id.clone()),
            username: session.username.clone(),
            actor_type: "account",
        }
    }

    fn scheduler() -> Self {
        Self {
            account_id: None,
            username: "agent-scheduler".to_string(),
            actor_type: "system",
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn audit_run(
    state: &PlatformWebState,
    actor: &AgentActor,
    request_id: Option<&str>,
    action: &str,
    outcome: &str,
    target_type: Option<&str>,
    target_id: Option<&str>,
    detail: Value,
) {
    let detail = enrich_audit_detail(state, actor.account_id.as_deref(), detail);
    state
        .auth
        .record_instance_audit(
            actor.account_id.as_deref(),
            actor.actor_type,
            action,
            outcome,
            request_id,
            target_type,
            target_id,
            detail,
        )
        .await;
}

/* -------------------- 工具目录（统一能力面） -------------------- */

#[derive(Clone)]
struct ToolSpec {
    name: String,
    plugin_id: String,
    action_id: String,
    host: bool,
    /// 桌面桥本地能力（`plugin_id = nodeId`、`action_id = capabilityId`）。
    bridge: bool,
    vault: bool,
    title: String,
    purpose: String,
    input: Value,
    side_effect: String,
    source_type: String,
}

fn tool_catalog(state: &PlatformWebState) -> Result<Vec<ToolSpec>, String> {
    let mut specs = Vec::new();
    for view in host_tools::action_views() {
        let action_id = view["actionId"].as_str().unwrap_or("").to_string();
        if action_id.is_empty() {
            continue;
        }
        specs.push(ToolSpec {
            name: format!("host__{action_id}"),
            plugin_id: host_tools::HOST_PLUGIN_ID.to_string(),
            action_id,
            host: true,
            bridge: false,
            vault: false,
            title: view["title"].as_str().unwrap_or("").to_string(),
            purpose: view["purpose"].as_str().unwrap_or("").to_string(),
            input: view["input"].clone(),
            side_effect: "read".to_string(),
            source_type: "builtin".to_string(),
        });
    }
    let catalog = {
        let kernel = state
            .kernel
            .lock()
            .map_err(|_| "内核状态锁不可用".to_string())?;
        kernel
            .capability_catalog()
            .map_err(|error| error.to_string())?
    };
    for action in catalog.actions {
        if !action.available || !action.executable {
            continue;
        }
        let name = format!("{}__{}", action.plugin_id, action.action_id);
        if specs.iter().any(|spec| spec.name == name) {
            continue;
        }
        specs.push(ToolSpec {
            name,
            plugin_id: action.plugin_id,
            action_id: action.action_id,
            host: false,
            bridge: false,
            vault: false,
            title: action.title,
            purpose: action.purpose,
            input: action.input,
            side_effect: action.side_effect,
            source_type: action.source_type,
        });
    }
    if let Ok(bridge) = state.bridge.lock() {
        for tool in super::agent_bridge::desktop_tool_specs(&bridge) {
            let name = tool.tool_name;
            if specs.iter().any(|spec| spec.name == name) {
                continue;
            }
            specs.push(ToolSpec {
                name,
                plugin_id: tool.node_id,
                action_id: tool.capability_id,
                host: false,
                bridge: true,
                vault: tool.vault,
                title: format!("桌面节点：{}", tool.title),
                purpose: tool.purpose,
                input: tool.input,
                side_effect: tool.side_effect,
                source_type: "desktop".to_string(),
            });
        }
    }
    Ok(specs)
}

/// 工具目录可见范围：控制台（实例管理员）可用全量工具；成员工作台只暴露成员安全子集（最小权限）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ToolScope {
    Admin,
    Member,
}

impl ToolScope {
    fn of(access: &ConversationAccess) -> Self {
        match access {
            ConversationAccess::Admin => Self::Admin,
            ConversationAccess::Owned(_) => Self::Member,
        }
    }
}

/// 成员范围可用的宿主内置只读工具白名单：仅 `context-search`（只检索管理员已启用的上下文来源，
/// 返回有界脱敏片段）。`system-health` / `audit-query` / `backup-status` / `users-list`
/// 均属实例级信息，仅控制台实例管理员可用，成员工作台不可见、不可调用、不可批准。
const MEMBER_HOST_TOOL_IDS: &[&str] = &["context-search"];

/// 成员范围工具规则（最小权限）：
/// - 宿主内置工具只保留 `MEMBER_HOST_TOOL_IDS`；
/// - 插件动作只保留只读动作（`sideEffect = read`），写动作与需确认动作仅控制台可用；
/// - 桌面桥本地能力不经成员工作台暴露（桥任务由实例管理员在控制台批准）。
fn member_tool_allowed(spec: &ToolSpec) -> bool {
    if spec.bridge || spec.vault {
        return false;
    }
    if spec.host {
        return MEMBER_HOST_TOOL_IDS.contains(&spec.action_id.as_str());
    }
    spec.side_effect == "read"
}

fn tool_catalog_for(state: &PlatformWebState, scope: ToolScope) -> Result<Vec<ToolSpec>, String> {
    let specs = tool_catalog(state)?;
    Ok(match scope {
        ToolScope::Admin => specs,
        ToolScope::Member => specs.into_iter().filter(member_tool_allowed).collect(),
    })
}

fn tool_catalog_view(specs: &[ToolSpec]) -> Vec<Value> {
    specs
        .iter()
        .map(|spec| {
            json!({
                "name": spec.name,
                "pluginId": spec.plugin_id,
                "actionId": spec.action_id,
                "title": spec.title,
                "purpose": spec.purpose,
                "sideEffect": spec.side_effect,
                "sourceType": spec.source_type,
                "host": spec.host,
                "bridge": spec.bridge,
                "vault": spec.vault,
            })
        })
        .collect()
}

fn tool_defs(specs: &[ToolSpec]) -> Vec<Value> {
    specs
        .iter()
        .map(|spec| {
            json!({
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": format!(
                        "{}：{}{}（每次调用都需要宿主用户在 HivePost 控制台批准后才会执行）",
                        spec.title,
                        spec.purpose,
                        if spec.vault {
                            "（保险柜能力：由桌面节点本地解密执行，只回传脱敏摘要）"
                        } else {
                            ""
                        }
                    ),
                    "parameters": spec.input,
                }
            })
        })
        .collect()
}

/* -------------------- 消息与工具结果转换 -------------------- */

fn build_model_messages_with_context(
    messages: &[AgentMessage],
    context_block: Option<&str>,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(messages.len() + usize::from(context_block.is_some()));
    if let Some(block) = context_block {
        out.push(json!({ "role": "system", "content": block }));
    }
    out.extend(build_model_messages(messages));
    out
}

/// 读取最近一条用户消息作为上下文检索查询（不落审计、不写状态）。
fn last_user_message(store: &AgentStore, conv_id: &str) -> Option<String> {
    let conv_idx = store.conversation_index(conv_id)?;
    store.state.conversations[conv_idx]
        .messages
        .iter()
        .rev()
        .find(|message| message.role == "user")
        .map(|message| message.content.clone())
}

fn build_model_messages(messages: &[AgentMessage]) -> Vec<Value> {
    messages
        .iter()
        .map(|message| match message.role.as_str() {
            "assistant" => {
                let mut object = Map::new();
                object.insert("role".into(), json!("assistant"));
                if message.tool_calls.is_empty() {
                    object.insert("content".into(), json!(message.content));
                } else {
                    object.insert(
                        "content".into(),
                        if message.content.is_empty() {
                            Value::Null
                        } else {
                            json!(message.content)
                        },
                    );
                    let calls: Vec<Value> = message
                        .tool_calls
                        .iter()
                        .map(|call| {
                            json!({
                                "id": call.id,
                                "type": "function",
                                "function": { "name": call.name, "arguments": call.arguments }
                            })
                        })
                        .collect();
                    object.insert("tool_calls".into(), json!(calls));
                }
                Value::Object(object)
            }
            "tool" => json!({
                "role": "tool",
                "tool_call_id": message.tool_call_id.clone().unwrap_or_default(),
                "content": message.content,
            }),
            _ => json!({ "role": "user", "content": message.content }),
        })
        .collect()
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

fn tool_status_content(
    status: &str,
    output: Option<&Value>,
    failure: Option<&str>,
) -> Option<String> {
    match status {
        "executed" => Some(match output {
            Some(value) => tool_result_content(value),
            None => "null".to_string(),
        }),
        "denied" => Some(error_content("capability.denied", "用户拒绝了该工具调用")),
        "failed" => Some(error_content(
            "capability.failed",
            failure.unwrap_or("工具执行失败"),
        )),
        _ => None,
    }
}

enum ToolRegistration {
    Pending(PendingInvocation),
    ImmediateError { code: String, message: String },
}

fn register_tool_call(
    state: &PlatformWebState,
    spec: Option<&ToolSpec>,
    call: &AgentToolCall,
    caller: &CapabilityCaller,
    run_id: &str,
) -> ToolRegistration {
    let Some(spec) = spec else {
        return ToolRegistration::ImmediateError {
            code: "capability.not-found".to_string(),
            message: format!("工具不存在或当前不可用：{}", truncate_chars(&call.name, 80)),
        };
    };
    if call.arguments.len() > MAX_TOOL_ARGUMENTS_BYTES {
        return ToolRegistration::ImmediateError {
            code: "capability.input-too-large".to_string(),
            message: "工具参数过大".to_string(),
        };
    }
    let trimmed = call.arguments.trim();
    let input = if trimmed.is_empty() {
        json!({})
    } else {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => Value::Object(map),
            Ok(_) => {
                return ToolRegistration::ImmediateError {
                    code: "capability.input-invalid".to_string(),
                    message: "工具参数必须是 JSON 对象".to_string(),
                }
            }
            Err(_) => {
                return ToolRegistration::ImmediateError {
                    code: "capability.input-invalid".to_string(),
                    message: "工具参数不是合法 JSON".to_string(),
                }
            }
        }
    };
    let reason = format!("agent run {run_id}");
    if spec.bridge {
        return match super::agent_bridge::request_job(
            &state.bridge,
            &spec.plugin_id,
            &spec.action_id,
            &spec.name,
            input,
            caller.clone(),
            Some(&reason),
        ) {
            super::agent_bridge::BridgeRegistration::Job { job_id } => {
                ToolRegistration::Pending(PendingInvocation {
                    invocation_id: job_id,
                    tool_call_id: call.id.clone(),
                    tool_name: spec.name.clone(),
                    created_at_ms: now_ms(),
                })
            }
            super::agent_bridge::BridgeRegistration::Error { code, message } => {
                ToolRegistration::ImmediateError { code, message }
            }
        };
    }
    if spec.host {
        match host_tools::request(
            &state.host_tools,
            &spec.action_id,
            input,
            caller.clone(),
            Some(&reason),
        ) {
            Ok(view) => {
                let invocation_id = view["invocationId"].as_str().unwrap_or("").to_string();
                if invocation_id.is_empty() {
                    return ToolRegistration::ImmediateError {
                        code: "capability.failed".to_string(),
                        message: "宿主工具未返回调用编号".to_string(),
                    };
                }
                ToolRegistration::Pending(PendingInvocation {
                    invocation_id,
                    tool_call_id: call.id.clone(),
                    tool_name: spec.name.clone(),
                    created_at_ms: now_ms(),
                })
            }
            Err(error) => ToolRegistration::ImmediateError {
                code: error.code.to_string(),
                message: truncate_chars(&error.message, MAX_PREVIEW_CHARS),
            },
        }
    } else {
        let request = CapabilityInvocationRequest {
            plugin_id: spec.plugin_id.clone(),
            action_id: spec.action_id.clone(),
            input,
            caller: caller.clone(),
            reason: Some(reason),
            ttl_ms: None,
        };
        let outcome = match state.kernel.lock() {
            Ok(mut kernel) => kernel.request_capability(request),
            Err(_) => {
                return ToolRegistration::ImmediateError {
                    code: "kernel.unavailable".to_string(),
                    message: "内核状态锁不可用".to_string(),
                }
            }
        };
        match outcome {
            Ok(invocation) => ToolRegistration::Pending(PendingInvocation {
                invocation_id: invocation.invocation_id,
                tool_call_id: call.id.clone(),
                tool_name: spec.name.clone(),
                created_at_ms: now_ms(),
            }),
            Err(error) => ToolRegistration::ImmediateError {
                code: error.code().unwrap_or("capability.failed").to_string(),
                message: truncate_chars(&error.to_string(), MAX_PREVIEW_CHARS),
            },
        }
    }
}

struct ResolvedTool {
    pending: PendingInvocation,
    content: String,
}

/// 读取待审批调用的最新状态：仍在等待返回 `None`；已结束则给出回填给模型的工具结果。
fn resolve_pending(state: &PlatformWebState, pending: &PendingInvocation) -> Option<ResolvedTool> {
    if pending.invocation_id.starts_with("bridge-") {
        return super::agent_bridge::resolve_job(&state.bridge, &pending.invocation_id).map(
            |content| ResolvedTool {
                pending: pending.clone(),
                content,
            },
        );
    }
    if pending.invocation_id.starts_with("tool-") {
        match host_tools::invocation_with_output(&state.host_tools, &pending.invocation_id) {
            Ok((view, output)) => {
                let status = view["status"].as_str().unwrap_or("");
                let failure = view.get("failure").and_then(Value::as_str);
                tool_status_content(status, output.as_ref(), failure).map(|content| ResolvedTool {
                    pending: pending.clone(),
                    content,
                })
            }
            Err(error) => Some(ResolvedTool {
                pending: pending.clone(),
                content: error_content("capability.not-found", &error.message),
            }),
        }
    } else {
        let detail = match state.kernel.lock() {
            Ok(kernel) => kernel.capability_invocation_detail(&pending.invocation_id),
            Err(_) => {
                return Some(ResolvedTool {
                    pending: pending.clone(),
                    content: error_content("kernel.unavailable", "内核状态锁不可用"),
                })
            }
        };
        match detail {
            Ok(detail) => {
                let status = detail.invocation.status.as_str();
                let failure = detail.invocation.failure.as_deref();
                tool_status_content(status, detail.output.as_ref(), failure).map(|content| {
                    ResolvedTool {
                        pending: pending.clone(),
                        content,
                    }
                })
            }
            Err(error) => Some(ResolvedTool {
                pending: pending.clone(),
                content: error_content(
                    error.code().unwrap_or("capability.not-found"),
                    &error.to_string(),
                ),
            }),
        }
    }
}

/* -------------------- 运行状态辅助 -------------------- */

fn mark_run_failed(
    state: &PlatformWebState,
    conv_id: &str,
    run_id: &str,
    code: &str,
    message: &str,
) -> Result<(), Response> {
    let mut store = lock_store(state)?;
    let Some(conv_idx) = store.conversation_index(conv_id) else {
        return Ok(());
    };
    let Some(run_idx) = store.run_index(conv_id, run_id) else {
        return Ok(());
    };
    let run = &mut store.state.conversations[conv_idx].runs[run_idx];
    run.status = "failed".to_string();
    run.error = Some(code.to_string());
    run.error_message = Some(truncate_chars(message, MAX_PREVIEW_CHARS));
    run.finished_at_ms = Some(now_ms());
    store.state.conversations[conv_idx].updated_at_ms = now_ms();
    store.save();
    Ok(())
}

/// 对话访问范围：控制台实例管理员可访问全部对话；成员工作台仅限归属本人 `account_id` 的对话。
#[derive(Clone, Debug, PartialEq, Eq)]
enum ConversationAccess {
    Admin,
    Owned(String),
}

impl ConversationAccess {
    fn find_index(&self, store: &AgentStore, conv_id: &str) -> Option<usize> {
        let index = store.conversation_index(conv_id)?;
        match self {
            Self::Admin => Some(index),
            Self::Owned(owner) => {
                let conv = &store.state.conversations[index];
                (conv.account_id.as_deref() == Some(owner.as_str())).then_some(index)
            }
        }
    }
}

/// 记录对话归属（`agent_conversations`，迁移 15）：成员 API 的 SQL 归属校验数据源。
async fn record_conversation_owner(
    state: &PlatformWebState,
    conversation_id: &str,
    account_id: &str,
) -> Result<(), Response> {
    let conversation_id = conversation_id.to_string();
    let account_id = account_id.to_string();
    state
        .db
        .run(move |client| {
            let conversation_id = conversation_id.clone();
            let account_id = account_id.clone();
            Box::pin(async move {
                client
                    .execute(
                        "INSERT INTO hivepost_platform.agent_conversations (id, account_id) \
                         VALUES ($1, $2) \
                         ON CONFLICT (id) DO UPDATE SET account_id = EXCLUDED.account_id",
                        &[&conversation_id, &account_id],
                    )
                    .await
            })
        })
        .await
        .map(|_| ())
        .map_err(|_| {
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "agent.db",
                "记录 Agent 对话归属失败",
            )
        })
}

/// 删除对话归属记录（对话被删除或按账号上限回收时调用；幂等，忽略缺失行）。
async fn remove_conversation_owner(state: &PlatformWebState, conversation_id: &str) {
    let conversation_id = conversation_id.to_string();
    let _ = state
        .db
        .run(move |client| {
            let conversation_id = conversation_id.clone();
            Box::pin(async move {
                client
                    .execute(
                        "DELETE FROM hivepost_platform.agent_conversations WHERE id = $1",
                        &[&conversation_id],
                    )
                    .await
            })
        })
        .await;
}

/// SQL 归属校验：对话必须归属当前账号才可访问（成员 API 每次读写前调用）。
async fn db_owns_conversation(
    state: &PlatformWebState,
    account_id: &str,
    conversation_id: &str,
) -> Result<bool, Response> {
    let account_id = account_id.to_string();
    let conversation_id = conversation_id.to_string();
    state
        .db
        .run(move |client| {
            let account_id = account_id.clone();
            let conversation_id = conversation_id.clone();
            Box::pin(async move {
                client
                    .query_opt(
                        "SELECT 1 FROM hivepost_platform.agent_conversations \
                         WHERE id = $1 AND account_id = $2",
                        &[&conversation_id, &account_id],
                    )
                    .await
                    .map(|row| row.is_some())
            })
        })
        .await
        .map_err(|_| {
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "agent.db",
                "校验 Agent 对话归属失败",
            )
        })
}

async fn db_owned_conversation_ids(
    state: &PlatformWebState,
    account_id: &str,
) -> Result<BTreeSet<String>, Response> {
    let account_id = account_id.to_string();
    let rows = state
        .db
        .run(move |client| {
            let account_id = account_id.clone();
            Box::pin(async move {
                client
                    .query(
                        "SELECT id FROM hivepost_platform.agent_conversations WHERE account_id = $1",
                        &[&account_id],
                    )
                    .await
            })
        })
        .await
        .map_err(|_| {
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "agent.db",
                "读取 Agent 对话归属失败",
            )
        })?;
    Ok(rows
        .into_iter()
        .map(|row| row.get::<_, String>(0))
        .collect())
}

async fn member_require_owned(
    state: &PlatformWebState,
    session: &PlatformSession,
    conversation_id: &str,
) -> Result<(), Response> {
    if db_owns_conversation(state, &session.account_id, conversation_id).await? {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::NOT_FOUND,
            "agent.not-found",
            "对话不存在",
        ))
    }
}

fn conversation_response_with(
    state: &PlatformWebState,
    conv_id: &str,
    access: &ConversationAccess,
) -> Response {
    let store = match lock_store(state) {
        Ok(store) => store,
        Err(response) => return response,
    };
    let Some(index) = access.find_index(&store, conv_id) else {
        return json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在");
    };
    let conv = &store.state.conversations[index];
    match serde_json::to_value(conv) {
        Ok(value) => Json(json!({ "conversation": value })).into_response(),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "agent.internal",
            "对话序列化失败",
        ),
    }
}

fn conversation_response(state: &PlatformWebState, conv_id: &str) -> Response {
    conversation_response_with(state, conv_id, &ConversationAccess::Admin)
}

fn conversation_summaries(store: &AgentStore, owned_ids: Option<&BTreeSet<String>>) -> Vec<Value> {
    let mut list: Vec<&AgentConversation> = store
        .state
        .conversations
        .iter()
        .filter(|conv| match owned_ids {
            Some(ids) => ids.contains(&conv.id) && conv.account_id.is_some(),
            None => true,
        })
        .collect();
    list.sort_by_key(|conv| std::cmp::Reverse(conv.updated_at_ms));
    list.into_iter()
        .map(|conv| {
            let last_run = conv.runs.last();
            json!({
                "id": conv.id,
                "title": conv.title,
                "accountId": conv.account_id,
                "createdAtMs": conv.created_at_ms,
                "updatedAtMs": conv.updated_at_ms,
                "messageCount": conv.messages.len(),
                "status": last_run.map(|run| run.status.clone()).unwrap_or_else(|| "idle".to_string()),
                "pendingCount": last_run.map(|run| run.pending.len()).unwrap_or(0),
            })
        })
        .collect()
}

fn scheduled_task_due(task: &ScheduledAgentTask, now_ms: u64) -> bool {
    if !task.enabled {
        return false;
    }
    match task.last_run_at_ms {
        None => true,
        Some(last) => now_ms >= last.saturating_add(u64::from(task.interval_hours) * 3_600_000),
    }
}

fn scheduled_next_due_at_ms(task: &ScheduledAgentTask) -> Option<u64> {
    if !task.enabled {
        return None;
    }
    Some(match task.last_run_at_ms {
        None => 0,
        Some(last) => last.saturating_add(u64::from(task.interval_hours) * 3_600_000),
    })
}

fn scheduled_task_view(store: &AgentStore, task: &ScheduledAgentTask, now_ms: u64) -> Value {
    let last_status = task.last_run_id.as_deref().and_then(|run_id| {
        let conv_id = task.conversation_id.as_deref()?;
        let conv = store
            .state
            .conversations
            .iter()
            .find(|conv| conv.id == conv_id)?;
        let run = conv.runs.iter().find(|run| run.run_id == run_id)?;
        Some(run.status.clone())
    });
    let next_due =
        scheduled_next_due_at_ms(task).map(|value| if value == 0 { now_ms } else { value });
    json!({
        "id": task.id,
        "title": task.title,
        "prompt": task.prompt,
        "intervalHours": task.interval_hours,
        "enabled": task.enabled,
        "conversationId": task.conversation_id,
        "lastRunAtMs": task.last_run_at_ms,
        "lastRunId": task.last_run_id,
        "lastStatus": last_status,
        "due": scheduled_task_due(task, now_ms),
        "nextDueAtMs": next_due,
        "createdAtMs": task.created_at_ms,
        "updatedAtMs": task.updated_at_ms,
    })
}

fn scheduled_tasks_view(store: &AgentStore, now_ms: u64) -> Vec<Value> {
    store
        .state
        .scheduled_tasks
        .iter()
        .map(|task| scheduled_task_view(store, task, now_ms))
        .collect()
}

/// 是否存在启用的 Agent 定时任务（供 `tasks.rs` 决定 `agent.scheduled` 是否启用）。
pub fn has_enabled_scheduled_tasks(data_dir: &Path) -> bool {
    AgentStore::load(data_dir)
        .state
        .scheduled_tasks
        .iter()
        .any(|task| task.enabled)
}

/* -------------------- 工具审批策略与事件发布 -------------------- */

fn host_auto_approve_tools(scope: ToolScope) -> Vec<String> {
    host_tools::action_views()
        .iter()
        .filter_map(|view| {
            let action_id = view["actionId"].as_str()?;
            if scope == ToolScope::Member && !MEMBER_HOST_TOOL_IDS.contains(&action_id) {
                return None;
            }
            Some(format!("host__{action_id}"))
        })
        .collect()
}

fn policy_view_with(mode: &str, scope: ToolScope) -> Value {
    let mode = normalized_policy(mode);
    json!({
        "mode": mode,
        "modes": [
            {
                "id": TOOL_POLICY_MANUAL,
                "title": "全部人工批准",
                "purpose": "每次工具调用都登记为待确认，由控制台人工批准后执行（默认）。",
            },
            {
                "id": TOOL_POLICY_AUTO_READ_HOST,
                "title": "自动批准宿主内置只读工具",
                "purpose": "宿主内置只读工具自动批准并立即执行，结果回填模型；插件动作与非只读工具仍须人工批准。",
            },
        ],
        "autoApprovedTools": host_auto_approve_tools(scope),
    })
}

fn policy_view(mode: &str) -> Value {
    policy_view_with(mode, ToolScope::Admin)
}

fn publish_agent_event(state: &PlatformWebState, kind: &str, payload: Value) {
    super::events::publish_event(&state.data_dir, kind, payload, now_ms());
}

async fn fail_run_with_audit(
    state: &PlatformWebState,
    actor: &AgentActor,
    request_id: Option<&str>,
    conv_id: &str,
    run_id: &str,
    code: &str,
    message: &str,
) -> Result<(), Response> {
    mark_run_failed(state, conv_id, run_id, code, message)?;
    publish_agent_event(
        state,
        "agent.run.failed",
        json!({ "conversationId": conv_id, "runId": run_id, "error": code }),
    );
    audit_run(
        state,
        actor,
        request_id,
        "agent.run.failed",
        "failure",
        Some("agent_run"),
        Some(run_id),
        json!({ "conversationId": conv_id, "runId": run_id, "error": code }),
    )
    .await;
    Ok(())
}

/* -------------------- 流式响应（NDJSON：start / delta / done / error） -------------------- */

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AgentStreamQuery {
    #[serde(default)]
    stream: Option<String>,
}

fn stream_requested(query: &AgentStreamQuery) -> bool {
    matches!(query.stream.as_deref(), Some("1" | "true"))
}

/// 运行流式增量句柄：模型增量文本只发送给当前流式响应（不写状态/审计正文），
/// 并通过检查运行状态实现中途取消。
#[derive(Clone)]
struct RunStreamHandle {
    delta_tx: tokio::sync::mpsc::Sender<String>,
    agent: Arc<Mutex<AgentStore>>,
    conversation_id: String,
    run_id: String,
}

impl RunStreamHandle {
    fn is_active(&self) -> bool {
        let Ok(store) = self.agent.lock() else {
            return false;
        };
        let Some(conv_idx) = store.conversation_index(&self.conversation_id) else {
            return false;
        };
        let Some(run_idx) = store.run_index(&self.conversation_id, &self.run_id) else {
            return false;
        };
        store.state.conversations[conv_idx].runs[run_idx].status == "running"
    }

    fn emit_delta(&self, text: &str) {
        if text.is_empty() {
            return;
        }
        let line = json!({
            "type": "delta",
            "conversationId": self.conversation_id,
            "runId": self.run_id,
            "text": text,
        })
        .to_string()
            + "\n";
        let _ = self.delta_tx.try_send(line);
    }

    async fn send_event(&self, value: Value) {
        let _ = self.delta_tx.send(value.to_string() + "\n").await;
    }
}

fn snapshot_conversation(state: &PlatformWebState, conversation_id: &str) -> Option<Value> {
    let mut store = state.agent.lock().ok()?;
    store.reload_if_changed();
    let conv = store
        .state
        .conversations
        .iter()
        .find(|conv| conv.id == conversation_id)?;
    serde_json::to_value(conv).ok()
}

fn ndjson_response(body: String) -> Response {
    match Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Accel-Buffering", "no")
        .body(Body::from(body))
    {
        Ok(response) => response,
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "agent.internal",
            "流式响应构建失败",
        ),
    }
}

fn conversation_stream_response(state: &PlatformWebState, conversation_id: &str) -> Response {
    match snapshot_conversation(state, conversation_id) {
        Some(conversation) => ndjson_response(
            json!({ "type": "done", "conversation": conversation }).to_string() + "\n",
        ),
        None => json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在"),
    }
}

async fn drive_run_streaming_response(
    state: PlatformWebState,
    actor: AgentActor,
    request_id: Option<String>,
    conversation_id: String,
    run_id: String,
    scope: ToolScope,
) -> Response {
    let (delta_tx, delta_rx) = tokio::sync::mpsc::channel::<String>(256);
    let task_handle = RunStreamHandle {
        delta_tx,
        agent: state.agent.clone(),
        conversation_id: conversation_id.clone(),
        run_id: run_id.clone(),
    };
    let task_state = state.clone();
    let task_conversation = conversation_id;
    let task_run = run_id;
    tokio::spawn(async move {
        task_handle
            .send_event(json!({
                "type": "start",
                "conversationId": task_conversation,
                "runId": task_run,
            }))
            .await;
        let result = drive_run(
            &task_state,
            &actor,
            request_id.as_deref(),
            &task_conversation,
            &task_run,
            Some(task_handle.clone()),
            scope,
        )
        .await;
        let event = match result {
            Ok(()) => match snapshot_conversation(&task_state, &task_conversation) {
                Some(conversation) => json!({ "type": "done", "conversation": conversation }),
                None => json!({
                    "type": "error",
                    "code": "agent.not-found",
                    "message": "对话不存在",
                }),
            },
            Err(_) => json!({
                "type": "error",
                "code": "agent.stream",
                "message": "流式运行响应失败，请刷新对话",
            }),
        };
        task_handle.send_event(event).await;
    });
    let stream = futures_util::stream::unfold(delta_rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|line| (Ok::<_, std::convert::Infallible>(line), rx))
    });
    match Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Accel-Buffering", "no")
        .body(Body::from_stream(stream))
    {
        Ok(response) => response,
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "agent.internal",
            "流式响应构建失败",
        ),
    }
}

/* -------------------- 模型 → 工具 → 回填主循环 -------------------- */

struct AutoApproval {
    call: AgentToolCall,
    invocation_id: String,
}

enum AutoOutcome {
    Executed {
        output: Option<Value>,
        output_sha256: Option<String>,
        output_bytes: Option<u64>,
    },
    Failed {
        code: String,
        message: String,
    },
}

async fn drive_run(
    state: &PlatformWebState,
    actor: &AgentActor,
    request_id: Option<&str>,
    conv_id: &str,
    run_id: &str,
    stream: Option<RunStreamHandle>,
    scope: ToolScope,
) -> Result<(), Response> {
    // 工具目录按范围收窄：成员对话只把成员安全子集交给模型，并只据此登记/自动批准调用。
    let specs = match tool_catalog_for(state, scope) {
        Ok(specs) => specs,
        Err(message) => {
            fail_run_with_audit(
                state,
                actor,
                request_id,
                conv_id,
                run_id,
                "agent.catalog-unavailable",
                &message,
            )
            .await?;
            return Ok(());
        }
    };
    // 站点上下文装配（默认未启用来源时完全跳过，不改变既有行为）：
    // 片段只临时放进本次模型请求的 system 消息，运行记录与控制台只保存引用元信息与摘要。
    let query = {
        let store = lock_store(state)?;
        last_user_message(&store, conv_id).unwrap_or_default()
    };
    let context_config = {
        let store = lock_store(state)?;
        store.context_config()
    };
    let context_block = if context_config.sources.is_empty() {
        None
    } else {
        match agent_context::assemble(state, &context_config, &query).await {
            Ok(assembled) => {
                let meta = assembled.meta;
                {
                    let mut store = lock_store(state)?;
                    if let Some(conv_idx) = store.conversation_index(conv_id) {
                        if let Some(run_idx) = store.run_index(conv_id, run_id) {
                            store.state.conversations[conv_idx].runs[run_idx].context =
                                Some(meta.clone());
                            store.save();
                        }
                    }
                }
                let refs: Vec<String> = meta
                    .items
                    .iter()
                    .map(|item| item.citation_ref.clone())
                    .collect();
                audit_run(
                    state,
                    actor,
                    request_id,
                    "agent.context.assemble",
                    "success",
                    Some("agent_run"),
                    Some(run_id),
                    json!({
                        "conversationId": conv_id,
                        "runId": run_id,
                        "sources": meta.sources,
                        "itemCount": meta.items.len(),
                        "refs": refs,
                        "chars": meta.chars,
                        "truncated": meta.truncated,
                        "digest": meta.digest,
                    }),
                )
                .await;
                assembled.block
            }
            Err(message) => {
                fail_run_with_audit(
                    state,
                    actor,
                    request_id,
                    conv_id,
                    run_id,
                    "agent.context-unavailable",
                    &message,
                )
                .await?;
                return Ok(());
            }
        }
    };
    loop {
        enum Snapshot {
            Done,
            MaxTurns,
            Ready(Vec<AgentMessage>),
        }
        let snapshot = {
            let store = lock_store(state)?;
            let Some(conv_idx) = store.conversation_index(conv_id) else {
                return Err(json_error(
                    StatusCode::NOT_FOUND,
                    "agent.not-found",
                    "对话不存在",
                ));
            };
            let Some(run_idx) = store.run_index(conv_id, run_id) else {
                return Err(json_error(
                    StatusCode::NOT_FOUND,
                    "agent.not-found",
                    "运行记录不存在",
                ));
            };
            let run = &store.state.conversations[conv_idx].runs[run_idx];
            if run.status != "running" {
                Snapshot::Done
            } else if run.turns >= MAX_TURNS_PER_RUN {
                Snapshot::MaxTurns
            } else {
                Snapshot::Ready(store.state.conversations[conv_idx].messages.clone())
            }
        };
        let messages = match snapshot {
            Snapshot::Done => return Ok(()),
            Snapshot::MaxTurns => {
                let message = format!("单次运行最多调用模型 {MAX_TURNS_PER_RUN} 次");
                fail_run_with_audit(
                    state,
                    actor,
                    request_id,
                    conv_id,
                    run_id,
                    "agent.max-turns",
                    &message,
                )
                .await?;
                return Ok(());
            }
            Snapshot::Ready(messages) => messages,
        };
        let Some(config) = console::saved_model_gateway_config(&state.data_dir) else {
            fail_run_with_audit(
                state,
                actor,
                request_id,
                conv_id,
                run_id,
                "agent.gateway-unconfigured",
                "请先配置模型网关（Base URL 与模型名称）",
            )
            .await?;
            return Ok(());
        };
        let request = ChatRequest {
            messages: build_model_messages_with_context(&messages, context_block.as_deref()),
            tools: tool_defs(&specs),
        };
        let outcome = match stream.as_ref() {
            Some(stream_handle) => {
                let handle = stream_handle.clone();
                let stream_config = config.clone();
                let stream_request = request.clone();
                let emitted = Arc::new(AtomicBool::new(false));
                let emitted_flag = emitted.clone();
                let first = tokio::task::spawn_blocking(move || {
                    let mut on_delta = |delta: &str| {
                        if !delta.is_empty() {
                            emitted_flag.store(true, Ordering::SeqCst);
                            handle.emit_delta(delta);
                        }
                    };
                    let mut keep_going = || handle.is_active();
                    model_gateway::chat_completion_streaming(
                        &stream_config,
                        &stream_request,
                        &mut on_delta,
                        &mut keep_going,
                    )
                })
                .await;
                match first {
                    Ok(Ok(response)) => Ok(Ok(response)),
                    // 尚未产生任何增量文本时的协议/请求错误回退一次非流式调用。
                    Ok(Err(error))
                        if !emitted.load(Ordering::SeqCst)
                            && matches!(error.code, "model.protocol" | "model.http") =>
                    {
                        tokio::task::spawn_blocking(move || {
                            model_gateway::chat_completion(&config, &request)
                        })
                        .await
                    }
                    other => other,
                }
            }
            None => {
                tokio::task::spawn_blocking(move || {
                    model_gateway::chat_completion(&config, &request)
                })
                .await
            }
        };
        let response = match outcome {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                fail_run_with_audit(
                    state,
                    actor,
                    request_id,
                    conv_id,
                    run_id,
                    error.code,
                    &error.message,
                )
                .await?;
                return Ok(());
            }
            Err(_) => {
                fail_run_with_audit(
                    state,
                    actor,
                    request_id,
                    conv_id,
                    run_id,
                    "agent.internal",
                    "模型调用任务异常终止",
                )
                .await?;
                return Ok(());
            }
        };

        let caller = CapabilityCaller {
            user_id: actor.username.clone(),
            client: "agent".to_string(),
            source: ActionSource::Model,
        };
        let mut tool_request_audits: Vec<Value> = Vec::new();
        let mut auto_tasks: Vec<AutoApproval> = Vec::new();
        let mut completed_usage: Option<(u32, u64, u64, u64)> = None;
        let mut waiting_info: Option<(usize, Vec<String>)> = None;
        let mut failure: Option<(String, String)> = None;
        let mut status_after = String::new();
        {
            let mut store = lock_store(state)?;
            let Some(conv_idx) = store.conversation_index(conv_id) else {
                return Err(json_error(
                    StatusCode::NOT_FOUND,
                    "agent.not-found",
                    "对话不存在",
                ));
            };
            let Some(run_idx) = store.run_index(conv_id, run_id) else {
                return Err(json_error(
                    StatusCode::NOT_FOUND,
                    "agent.not-found",
                    "运行记录不存在",
                ));
            };
            if store.state.conversations[conv_idx].runs[run_idx].status != "running" {
                return Ok(());
            }
            {
                let run = &mut store.state.conversations[conv_idx].runs[run_idx];
                run.turns = run.turns.saturating_add(1);
                run.usage.prompt_tokens = run
                    .usage
                    .prompt_tokens
                    .saturating_add(response.prompt_tokens);
                run.usage.completion_tokens = run
                    .usage
                    .completion_tokens
                    .saturating_add(response.completion_tokens);
                run.usage.total_tokens =
                    run.usage.total_tokens.saturating_add(response.total_tokens);
            }
            let turn = store.state.conversations[conv_idx].runs[run_idx].turns;
            let policy_mode = store.tool_policy_mode();
            let content = response.content.trim().to_string();
            if response.tool_calls.is_empty() {
                if content.is_empty() {
                    failure = Some((
                        "agent.empty-response".to_string(),
                        "模型未返回内容".to_string(),
                    ));
                } else if !store.push_message(
                    conv_idx,
                    AgentMessage {
                        role: "assistant".to_string(),
                        content,
                        tool_calls: Vec::new(),
                        tool_call_id: None,
                        tool_name: None,
                        at_ms: now_ms(),
                    },
                ) {
                    failure = Some((
                        "agent.conversation-full".to_string(),
                        "对话消息已达上限，请新建对话".to_string(),
                    ));
                } else {
                    let run = &mut store.state.conversations[conv_idx].runs[run_idx];
                    run.status = "completed".to_string();
                    run.finished_at_ms = Some(now_ms());
                    completed_usage = Some((
                        turn,
                        response.prompt_tokens,
                        response.completion_tokens,
                        response.total_tokens,
                    ));
                    status_after = "completed".to_string();
                }
            } else if response.tool_calls.len() > MAX_TOOL_CALLS_PER_TURN {
                failure = Some((
                    "agent.too-many-tool-calls".to_string(),
                    format!("单轮模型回复最多 {MAX_TOOL_CALLS_PER_TURN} 个工具调用"),
                ));
            } else {
                let mut normalized = Vec::new();
                for (index, call) in response.tool_calls.iter().enumerate() {
                    let raw_id = call.id.trim();
                    let id = if raw_id.is_empty() {
                        format!("call-{run_id}-{turn}-{index}")
                    } else {
                        truncate_chars(raw_id, MAX_TOOL_CALL_ID_CHARS)
                    };
                    normalized.push(AgentToolCall {
                        id,
                        name: truncate_chars(call.name.trim(), 96),
                        arguments: if call.arguments.trim().is_empty() {
                            "{}".to_string()
                        } else {
                            call.arguments.clone()
                        },
                    });
                }
                if !store.push_message(
                    conv_idx,
                    AgentMessage {
                        role: "assistant".to_string(),
                        content,
                        tool_calls: normalized.clone(),
                        tool_call_id: None,
                        tool_name: None,
                        at_ms: now_ms(),
                    },
                ) {
                    failure = Some((
                        "agent.conversation-full".to_string(),
                        "对话消息已达上限，请新建对话".to_string(),
                    ));
                } else {
                    for call in normalized {
                        let spec = specs.iter().find(|item| item.name == call.name);
                        let auto_eligible = policy_mode == TOOL_POLICY_AUTO_READ_HOST
                            && spec
                                .map(|item| {
                                    item.host
                                        && (scope == ToolScope::Admin
                                            || MEMBER_HOST_TOOL_IDS
                                                .contains(&item.action_id.as_str()))
                                })
                                .unwrap_or(false);
                        match register_tool_call(state, spec, &call, &caller, run_id) {
                            ToolRegistration::Pending(pending) => {
                                tool_request_audits.push(json!({
                                    "conversationId": conv_id,
                                    "runId": run_id,
                                    "invocationId": pending.invocation_id,
                                    "tool": pending.tool_name,
                                }));
                                if auto_eligible {
                                    let approved = host_tools::decide(
                                        &state.host_tools,
                                        &pending.invocation_id,
                                        true,
                                        AUTO_APPROVER,
                                        Some("auto-approved: auto-read-host"),
                                    );
                                    match approved {
                                        Ok(_) => auto_tasks.push(AutoApproval {
                                            call,
                                            invocation_id: pending.invocation_id,
                                        }),
                                        Err(_) => {
                                            // 自动批准失败时回退为人工待确认，不绕过统一能力面。
                                            store.state.conversations[conv_idx].runs[run_idx]
                                                .pending
                                                .push(pending);
                                        }
                                    }
                                } else {
                                    store.state.conversations[conv_idx].runs[run_idx]
                                        .pending
                                        .push(pending);
                                }
                            }
                            ToolRegistration::ImmediateError { code, message } => {
                                let pushed = store.push_message(
                                    conv_idx,
                                    AgentMessage {
                                        role: "tool".to_string(),
                                        content: error_content(&code, &message),
                                        tool_calls: Vec::new(),
                                        tool_call_id: Some(call.id),
                                        tool_name: Some(call.name),
                                        at_ms: now_ms(),
                                    },
                                );
                                if !pushed {
                                    failure = Some((
                                        "agent.conversation-full".to_string(),
                                        "对话消息已达上限，请新建对话".to_string(),
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                    if failure.is_none() && auto_tasks.is_empty() {
                        let pending = &store.state.conversations[conv_idx].runs[run_idx].pending;
                        if !pending.is_empty() {
                            waiting_info = Some((
                                pending.len(),
                                pending.iter().map(|item| item.tool_name.clone()).collect(),
                            ));
                            store.state.conversations[conv_idx].runs[run_idx].status =
                                "waiting_approval".to_string();
                            status_after = "waiting_approval".to_string();
                        } else if turn >= MAX_TURNS_PER_RUN {
                            failure = Some((
                                "agent.max-turns".to_string(),
                                format!("单次运行最多调用模型 {MAX_TURNS_PER_RUN} 次"),
                            ));
                        } else {
                            status_after = "running".to_string();
                        }
                    } else if failure.is_none() {
                        // 自动批准的宿主只读工具待异步执行，运行保持 running。
                        status_after = "running".to_string();
                    }
                }
            }
            if let Some((code, message)) = &failure {
                let run = &mut store.state.conversations[conv_idx].runs[run_idx];
                run.status = "failed".to_string();
                run.finished_at_ms = Some(now_ms());
                run.error = Some(code.clone());
                run.error_message = Some(truncate_chars(message, MAX_PREVIEW_CHARS));
                status_after = "failed".to_string();
            }
            store.state.conversations[conv_idx].updated_at_ms = now_ms();
            store.save();
        }
        for detail in tool_request_audits {
            let invocation_id = detail["invocationId"].as_str().map(str::to_string);
            audit_run(
                state,
                actor,
                request_id,
                "agent.tool.request",
                "success",
                Some("capability"),
                invocation_id.as_deref(),
                detail,
            )
            .await;
        }
        if let Some((turns, prompt, completion, total)) = completed_usage {
            audit_run(
                state,
                actor,
                request_id,
                "agent.run.completed",
                "success",
                Some("agent_run"),
                Some(run_id),
                json!({
                    "conversationId": conv_id,
                    "runId": run_id,
                    "turns": turns,
                    "promptTokens": prompt,
                    "completionTokens": completion,
                    "totalTokens": total,
                }),
            )
            .await;
            publish_agent_event(
                state,
                "agent.run.completed",
                json!({
                    "conversationId": conv_id,
                    "runId": run_id,
                    "turns": turns,
                    "promptTokens": prompt,
                    "completionTokens": completion,
                    "totalTokens": total,
                }),
            );
        }
        if let Some((pending_count, tools)) = &waiting_info {
            publish_agent_event(
                state,
                "agent.run.waiting_approval",
                json!({
                    "conversationId": conv_id,
                    "runId": run_id,
                    "pendingCount": pending_count,
                    "tools": tools,
                }),
            );
        }
        if let Some((code, _)) = &failure {
            audit_run(
                state,
                actor,
                request_id,
                "agent.run.failed",
                "failure",
                Some("agent_run"),
                Some(run_id),
                json!({ "conversationId": conv_id, "runId": run_id, "error": code }),
            )
            .await;
            publish_agent_event(
                state,
                "agent.run.failed",
                json!({ "conversationId": conv_id, "runId": run_id, "error": code }),
            );
        }
        if status_after != "running" {
            return Ok(());
        }
        if auto_tasks.is_empty() {
            continue;
        }

        // 自动批准（仅宿主内置只读工具）：宿主执行后把结果回填为工具消息，再决定继续或等待其它待确认调用。
        let mut auto_results: Vec<(AutoApproval, AutoOutcome)> = Vec::new();
        for task in auto_tasks {
            let executed = host_tools::execute(state, &task.invocation_id, AUTO_APPROVER).await;
            let outcome = match executed {
                Ok(result) => AutoOutcome::Executed {
                    output: result.output,
                    output_sha256: result.output_sha256,
                    output_bytes: result.output_bytes,
                },
                Err(error) => AutoOutcome::Failed {
                    code: error.code.to_string(),
                    message: error.message,
                },
            };
            auto_results.push((task, outcome));
        }
        let mut auto_audits: Vec<(&'static str, Value)> = Vec::new();
        let mut auto_failure: Option<(String, String)> = None;
        let mut auto_waiting: Option<(usize, Vec<String>)> = None;
        let mut auto_status = String::new();
        {
            let mut store = lock_store(state)?;
            let Some(conv_idx) = store.conversation_index(conv_id) else {
                return Err(json_error(
                    StatusCode::NOT_FOUND,
                    "agent.not-found",
                    "对话不存在",
                ));
            };
            let Some(run_idx) = store.run_index(conv_id, run_id) else {
                return Err(json_error(
                    StatusCode::NOT_FOUND,
                    "agent.not-found",
                    "运行记录不存在",
                ));
            };
            if store.state.conversations[conv_idx].runs[run_idx].status != "running" {
                return Ok(());
            }
            for (task, outcome) in auto_results {
                let (content, audit_outcome, detail) = match outcome {
                    AutoOutcome::Executed {
                        output,
                        output_sha256,
                        output_bytes,
                    } => {
                        let content = match &output {
                            Some(value) => tool_result_content(value),
                            None => "null".to_string(),
                        };
                        (
                            content,
                            "success",
                            json!({
                                "conversationId": conv_id,
                                "runId": run_id,
                                "invocationId": task.invocation_id,
                                "tool": task.call.name,
                                "policy": TOOL_POLICY_AUTO_READ_HOST,
                                "outputSha256": output_sha256,
                                "outputBytes": output_bytes,
                            }),
                        )
                    }
                    AutoOutcome::Failed { code, message } => (
                        error_content(&code, &message),
                        "failure",
                        json!({
                            "conversationId": conv_id,
                            "runId": run_id,
                            "invocationId": task.invocation_id,
                            "tool": task.call.name,
                            "policy": TOOL_POLICY_AUTO_READ_HOST,
                            "failure": code,
                        }),
                    ),
                };
                auto_audits.push((audit_outcome, detail));
                let pushed = store.push_message(
                    conv_idx,
                    AgentMessage {
                        role: "tool".to_string(),
                        content,
                        tool_calls: Vec::new(),
                        tool_call_id: Some(task.call.id),
                        tool_name: Some(task.call.name),
                        at_ms: now_ms(),
                    },
                );
                if !pushed {
                    auto_failure = Some((
                        "agent.conversation-full".to_string(),
                        "对话消息已达上限，请新建对话".to_string(),
                    ));
                    break;
                }
            }
            if auto_failure.is_none() {
                let pending = &store.state.conversations[conv_idx].runs[run_idx].pending;
                if !pending.is_empty() {
                    auto_waiting = Some((
                        pending.len(),
                        pending.iter().map(|item| item.tool_name.clone()).collect(),
                    ));
                    store.state.conversations[conv_idx].runs[run_idx].status =
                        "waiting_approval".to_string();
                    auto_status = "waiting_approval".to_string();
                } else {
                    let turn = store.state.conversations[conv_idx].runs[run_idx].turns;
                    if turn >= MAX_TURNS_PER_RUN {
                        auto_failure = Some((
                            "agent.max-turns".to_string(),
                            format!("单次运行最多调用模型 {MAX_TURNS_PER_RUN} 次"),
                        ));
                    } else {
                        auto_status = "running".to_string();
                    }
                }
            }
            if let Some((code, message)) = &auto_failure {
                let run = &mut store.state.conversations[conv_idx].runs[run_idx];
                run.status = "failed".to_string();
                run.finished_at_ms = Some(now_ms());
                run.error = Some(code.clone());
                run.error_message = Some(truncate_chars(message, MAX_PREVIEW_CHARS));
                auto_status = "failed".to_string();
            }
            store.state.conversations[conv_idx].updated_at_ms = now_ms();
            store.save();
        }
        for (outcome, detail) in auto_audits {
            let invocation_id = detail["invocationId"].as_str().map(str::to_string);
            audit_run(
                state,
                actor,
                request_id,
                "agent.tool.auto_approved",
                outcome,
                Some("capability"),
                invocation_id.as_deref(),
                detail,
            )
            .await;
        }
        if let Some((code, _)) = &auto_failure {
            audit_run(
                state,
                actor,
                request_id,
                "agent.run.failed",
                "failure",
                Some("agent_run"),
                Some(run_id),
                json!({ "conversationId": conv_id, "runId": run_id, "error": code }),
            )
            .await;
            publish_agent_event(
                state,
                "agent.run.failed",
                json!({ "conversationId": conv_id, "runId": run_id, "error": code }),
            );
        }
        if let Some((pending_count, tools)) = &auto_waiting {
            publish_agent_event(
                state,
                "agent.run.waiting_approval",
                json!({
                    "conversationId": conv_id,
                    "runId": run_id,
                    "pendingCount": pending_count,
                    "tools": tools,
                }),
            );
        }
        if auto_status != "running" {
            return Ok(());
        }
    }
}

/* -------------------- HTTP 处理：总览与模型网关 -------------------- */

async fn agent_view(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可使用 Agent") {
        return response;
    }
    let specs = match tool_catalog(&state) {
        Ok(specs) => specs,
        Err(message) => {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "agent.catalog", message)
        }
    };
    let config = console::saved_model_gateway_config(&state.data_dir);
    let (conversations, policy_mode, scheduled_tasks, context_config) = match lock_store(&state) {
        Ok(store) => (
            conversation_summaries(&store, None),
            store.tool_policy_mode(),
            scheduled_tasks_view(&store, now_ms()),
            store.context_config(),
        ),
        Err(response) => return response,
    };
    Json(json!({
        "gateway": model_gateway::settings_view(config.as_ref()),
        "toolPolicy": policy_view(&policy_mode),
        "context": context_config.view(),
        "tools": tool_catalog_view(&specs),
        "conversations": conversations,
        "scheduledTasks": scheduled_tasks,
        "notices": super::notices::summary(&state.data_dir, 20),
        "limits": {
            "maxConversations": MAX_CONVERSATIONS,
            "maxMessagesPerConversation": MAX_MESSAGES_PER_CONVERSATION,
            "maxTurnsPerRun": MAX_TURNS_PER_RUN,
            "maxScheduledTasks": MAX_SCHEDULED_TASKS,
            "minScheduledIntervalHours": MIN_SCHEDULED_INTERVAL_HOURS,
            "maxScheduledIntervalHours": MAX_SCHEDULED_INTERVAL_HOURS,
            "maxContextChars": context_config.max_chars,
        },
    }))
    .into_response()
}

async fn gateway_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可查看模型网关") {
        return response;
    }
    let config = console::saved_model_gateway_config(&state.data_dir);
    Json(model_gateway::settings_view(config.as_ref())).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GatewaySettingsRequest {
    base_url: String,
    model: String,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    clear_api_key: bool,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn gateway_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<GatewaySettingsRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可修改模型网关") {
        return response;
    }
    let existing = console::saved_model_gateway_config(&state.data_dir);
    let config = match model_gateway::apply_settings(
        existing.as_ref(),
        model_gateway::ModelGatewayInput {
            base_url: request.base_url,
            model: request.model,
            api_key: request.api_key,
            clear_api_key: request.clear_api_key,
            timeout_ms: request.timeout_ms,
        },
    ) {
        Ok(config) => config,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, "agent.gateway", message),
    };
    if let Err(message) = console::save_model_gateway_config(&state.data_dir, &config) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message);
    }
    audit_agent(
        &state,
        &session,
        &request_ctx,
        "agent.gateway.update",
        "success",
        Some("model_gateway"),
        Some(&config.model),
        json!({
            "baseUrl": config.base_url,
            "model": config.model,
            "apiKeySet": config.api_key.is_some(),
            "timeoutMs": config.timeout_ms,
        }),
    )
    .await;
    Json(model_gateway::settings_view(Some(&config))).into_response()
}

async fn gateway_test(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可测试模型网关") {
        return response;
    }
    let Some(config) = console::saved_model_gateway_config(&state.data_dir) else {
        return json_error(
            StatusCode::CONFLICT,
            "agent.gateway-unconfigured",
            "请先保存模型网关设置后再测试",
        );
    };
    let probe = ChatRequest {
        messages: vec![
            json!({ "role": "system", "content": "You are a connectivity probe. Reply with OK only." }),
            json!({ "role": "user", "content": "ping" }),
        ],
        tools: Vec::new(),
    };
    let model_name = config.model.clone();
    let started = Instant::now();
    let outcome =
        tokio::task::spawn_blocking(move || model_gateway::chat_completion(&config, &probe)).await;
    match outcome {
        Ok(Ok(response)) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let model = response.model.clone().unwrap_or_else(|| model_name.clone());
            audit_agent(
                &state,
                &session,
                &request_ctx,
                "agent.gateway.test",
                "success",
                Some("model_gateway"),
                Some(&model),
                json!({
                    "model": model,
                    "latencyMs": latency_ms,
                    "totalTokens": response.total_tokens,
                }),
            )
            .await;
            Json(json!({
                "ok": true,
                "model": model,
                "latencyMs": latency_ms,
                "preview": truncate_chars(response.content.trim(), 80),
                "usage": {
                    "promptTokens": response.prompt_tokens,
                    "completionTokens": response.completion_tokens,
                    "totalTokens": response.total_tokens,
                },
            }))
            .into_response()
        }
        Ok(Err(error)) => {
            audit_agent(
                &state,
                &session,
                &request_ctx,
                "agent.gateway.test",
                "failure",
                Some("model_gateway"),
                Some(&model_name),
                json!({ "model": model_name, "reason": error.code }),
            )
            .await;
            let status = if error.code == "model.config" {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::BAD_GATEWAY
            };
            json_error(status, error.code, error.message)
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "agent.internal",
            "模型测试任务异常终止",
        ),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyUpdateRequest {
    mode: String,
}

async fn policy_update(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<PolicyUpdateRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可修改 Agent 工具审批策略")
    {
        return response;
    }
    let raw = request.mode.trim();
    if raw != TOOL_POLICY_MANUAL && raw != TOOL_POLICY_AUTO_READ_HOST {
        return json_error(
            StatusCode::BAD_REQUEST,
            "agent.policy",
            "工具审批策略只能是 manual 或 auto-read-host",
        );
    }
    let mode = normalized_policy(raw);
    {
        let mut store = match lock_store(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        store.state.schema = STATE_SCHEMA;
        store.state.tool_policy = mode.to_string();
        store.save();
    }
    audit_agent(
        &state,
        &session,
        &request_ctx,
        "agent.policy.update",
        "success",
        Some("agent_policy"),
        Some(mode),
        json!({ "mode": mode }),
    )
    .await;
    Json(policy_view(mode)).into_response()
}

/* -------------------- HTTP 处理：站点上下文配置 -------------------- */

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContextUpdateRequest {
    sources: Vec<String>,
    #[serde(default)]
    max_chars: Option<u32>,
}

async fn context_update(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<ContextUpdateRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可配置 Agent 上下文来源")
    {
        return response;
    }
    let existing = {
        let store = match lock_store(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        store.context_config()
    };
    let max_chars = request
        .max_chars
        .map(|value| value as usize)
        .unwrap_or(existing.max_chars);
    let config = match agent_context::ContextConfig::from_request(request.sources, Some(max_chars))
    {
        Ok(config) => config,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, "agent.context", message),
    };
    {
        let mut store = match lock_store(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        store.state.schema = STATE_SCHEMA;
        store.state.context_sources = config.sources.clone();
        store.state.context_max_chars = config.max_chars as u32;
        store.save();
    }
    audit_agent(
        &state,
        &session,
        &request_ctx,
        "agent.context.update",
        "success",
        Some("agent_context"),
        Some("config"),
        json!({
            "sources": config.sources,
            "sourceCount": config.sources.len(),
            "maxChars": config.max_chars,
        }),
    )
    .await;
    Json(config.view()).into_response()
}

/* -------------------- HTTP 处理：对话与运行 -------------------- */

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConversationCreateRequest {
    #[serde(default)]
    title: Option<String>,
}

async fn conversation_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<ConversationCreateRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可管理 Agent 对话") {
        return response;
    }
    create_conversation_inner(
        &state,
        &session,
        &request_ctx,
        request,
        ConversationAccess::Admin,
    )
    .await
}

async fn member_conversation_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<ConversationCreateRequest>,
) -> Response {
    create_conversation_inner(
        &state,
        &session,
        &request_ctx,
        request,
        ConversationAccess::Owned(session.account_id.clone()),
    )
    .await
}

async fn create_conversation_inner(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    request: ConversationCreateRequest,
    access: ConversationAccess,
) -> Response {
    let state = state.clone();
    let session = session.clone();
    let request_ctx = request_ctx.clone();
    let title = match request.title.as_deref().map(str::trim) {
        Some("") => DEFAULT_TITLE.to_string(),
        Some(raw) => {
            if raw.chars().count() > MAX_TITLE_CHARS || raw.chars().any(char::is_control) {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "agent.title",
                    format!("对话标题需为 1–{MAX_TITLE_CHARS} 个字符且不含控制字符"),
                );
            }
            raw.to_string()
        }
        None => DEFAULT_TITLE.to_string(),
    };
    let owner_id = session.account_id.clone();
    let (created, pruned_id) = {
        let mut store = match lock_store(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        if store.state.conversations.len() >= MAX_TOTAL_CONVERSATIONS {
            return json_error(
                StatusCode::CONFLICT,
                "agent.too-many-conversations",
                "站点 Agent 对话总数已达上限，请先删除旧对话",
            );
        }
        let own_count = store
            .state
            .conversations
            .iter()
            .filter(|conv| conv.account_id.as_deref() == Some(owner_id.as_str()))
            .count();
        let mut pruned_id: Option<String> = None;
        if own_count >= MAX_CONVERSATIONS {
            // 仅回收当前账号自己的空闲对话，绝不影响其他成员或管理员/系统对话。
            let removable = store
                .state
                .conversations
                .iter()
                .enumerate()
                .filter(|(_, conv)| {
                    conv.account_id.as_deref() == Some(owner_id.as_str())
                        && conv
                            .runs
                            .last()
                            .map(|run| run.status != "running" && run.status != "waiting_approval")
                            .unwrap_or(true)
                })
                .min_by_key(|(_, conv)| conv.updated_at_ms)
                .map(|(index, _)| index);
            match removable {
                Some(index) => {
                    let removed = store.state.conversations.remove(index);
                    pruned_id = Some(removed.id);
                }
                None => {
                    return json_error(
                        StatusCode::CONFLICT,
                        "agent.too-many-conversations",
                        format!("对话数量已达上限（{MAX_CONVERSATIONS} 个），请先删除旧对话"),
                    )
                }
            }
        }
        store.state.schema = STATE_SCHEMA;
        store.state.next_seq = store.state.next_seq.saturating_add(1);
        let id = format!("conv-{:06}", store.state.next_seq);
        let now = now_ms();
        store.state.conversations.push(AgentConversation {
            id: id.clone(),
            title,
            account_id: Some(owner_id.clone()),
            created_at_ms: now,
            updated_at_ms: now,
            messages: Vec::new(),
            runs: Vec::new(),
        });
        store.save();
        (id, pruned_id)
    };
    if let Some(old_id) = pruned_id {
        remove_conversation_owner(&state, &old_id).await;
    }
    if let Err(response) = record_conversation_owner(&state, &created, &owner_id).await {
        // 归属记录写入失败时回滚内存中的新对话，避免出现无 SQL 归属的孤儿对话。
        if let Ok(mut store) = lock_store(&state) {
            if let Some(index) = store.conversation_index(&created) {
                store.state.conversations.remove(index);
                store.save();
            }
        }
        return response;
    }
    audit_agent(
        &state,
        &session,
        &request_ctx,
        "agent.conversation.create",
        "success",
        Some("agent_conversation"),
        Some(&created),
        json!({ "conversationId": created }),
    )
    .await;
    conversation_response_with(&state, &created, &access)
}

async fn conversation_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(conversation_id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可查看 Agent 对话") {
        return response;
    }
    conversation_response(&state, &conversation_id)
}

async fn member_conversation_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(conversation_id): AxumPath<String>,
) -> Response {
    if let Err(response) = member_require_owned(&state, &session, &conversation_id).await {
        return response;
    }
    conversation_response_with(
        &state,
        &conversation_id,
        &ConversationAccess::Owned(session.account_id),
    )
}

async fn conversation_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(conversation_id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可管理 Agent 对话") {
        return response;
    }
    delete_conversation_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &ConversationAccess::Admin,
    )
    .await
}

async fn member_conversation_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(conversation_id): AxumPath<String>,
) -> Response {
    if let Err(response) = member_require_owned(&state, &session, &conversation_id).await {
        return response;
    }
    delete_conversation_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &ConversationAccess::Owned(session.account_id.clone()),
    )
    .await
}

async fn delete_conversation_inner(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    conversation_id: &str,
    access: &ConversationAccess,
) -> Response {
    {
        let mut store = match lock_store(state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(index) = access.find_index(&store, conversation_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在");
        };
        let active = store.state.conversations[index]
            .runs
            .last()
            .map(|run| run.status == "running" || run.status == "waiting_approval")
            .unwrap_or(false);
        if active {
            return json_error(
                StatusCode::CONFLICT,
                "agent.run-active",
                "对话有进行中或待审批的运行，暂不能删除",
            );
        }
        store.state.conversations.remove(index);
        store.save();
    }
    remove_conversation_owner(state, conversation_id).await;
    audit_agent(
        state,
        session,
        request_ctx,
        "agent.conversation.delete",
        "success",
        Some("agent_conversation"),
        Some(conversation_id),
        json!({ "conversationId": conversation_id }),
    )
    .await;
    Json(json!({ "deleted": true, "conversationId": conversation_id })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConversationRenameRequest {
    title: String,
}

async fn conversation_rename(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(conversation_id): AxumPath<String>,
    Json(request): Json<ConversationRenameRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可管理 Agent 对话") {
        return response;
    }
    rename_conversation_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        request,
        &ConversationAccess::Admin,
    )
    .await
}

async fn member_conversation_rename(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(conversation_id): AxumPath<String>,
    Json(request): Json<ConversationRenameRequest>,
) -> Response {
    if let Err(response) = member_require_owned(&state, &session, &conversation_id).await {
        return response;
    }
    rename_conversation_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        request,
        &ConversationAccess::Owned(session.account_id.clone()),
    )
    .await
}

async fn rename_conversation_inner(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    conversation_id: &str,
    request: ConversationRenameRequest,
    access: &ConversationAccess,
) -> Response {
    let raw = request.title.trim();
    if raw.is_empty() || raw.chars().count() > MAX_TITLE_CHARS || raw.chars().any(char::is_control)
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "agent.title",
            format!("对话标题需为 1–{MAX_TITLE_CHARS} 个字符且不含控制字符"),
        );
    }
    let title = raw.to_string();
    let title_chars = title.chars().count();
    {
        let mut store = match lock_store(state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(index) = access.find_index(&store, conversation_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在");
        };
        store.state.schema = STATE_SCHEMA;
        store.state.conversations[index].title = title;
        store.save();
    }
    audit_agent(
        state,
        session,
        request_ctx,
        "agent.conversation.rename",
        "success",
        Some("agent_conversation"),
        Some(conversation_id),
        json!({
            "conversationId": conversation_id,
            "titleChars": title_chars,
        }),
    )
    .await;
    conversation_response_with(state, conversation_id, access)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SendMessageRequest {
    text: String,
}

async fn conversation_send(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(conversation_id): AxumPath<String>,
    Query(query): Query<AgentStreamQuery>,
    Json(request): Json<SendMessageRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可使用 Agent") {
        return response;
    }
    send_message_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &query,
        request,
        ConversationAccess::Admin,
    )
    .await
}

async fn member_conversation_send(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(conversation_id): AxumPath<String>,
    Query(query): Query<AgentStreamQuery>,
    Json(request): Json<SendMessageRequest>,
) -> Response {
    if let Err(response) = member_require_owned(&state, &session, &conversation_id).await {
        return response;
    }
    send_message_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &query,
        request,
        ConversationAccess::Owned(session.account_id.clone()),
    )
    .await
}

async fn send_message_inner(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    conversation_id: &str,
    query: &AgentStreamQuery,
    request: SendMessageRequest,
    access: ConversationAccess,
) -> Response {
    let text = request.text.trim().to_string();
    if text.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "agent.message", "消息内容不能为空");
    }
    if text.chars().count() > MAX_USER_MESSAGE_CHARS
        || text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t' && c != '\r')
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "agent.message",
            format!("消息需为 1–{MAX_USER_MESSAGE_CHARS} 个字符且不含控制字符"),
        );
    }
    if console::saved_model_gateway_config(&state.data_dir).is_none() {
        return json_error(
            StatusCode::CONFLICT,
            "agent.gateway-unconfigured",
            "请先配置模型网关（Base URL 与模型名称）后再发送消息",
        );
    }
    let run_id = {
        let mut store = match lock_store(state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(conv_idx) = access.find_index(&store, conversation_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在");
        };
        let conv = &store.state.conversations[conv_idx];
        if conv.messages.len() >= MAX_MESSAGES_PER_CONVERSATION {
            return json_error(
                StatusCode::CONFLICT,
                "agent.conversation-full",
                "对话消息已达上限，请新建对话",
            );
        }
        if let Some(last_run) = conv.runs.last() {
            if last_run.status == "waiting_approval" {
                return json_error(
                    StatusCode::CONFLICT,
                    "agent.run-active",
                    "上一次运行正在等待工具审批，请先处理审批或继续该运行",
                );
            }
            if last_run.status == "running" {
                return json_error(
                    StatusCode::CONFLICT,
                    "agent.busy",
                    "上一次运行仍在进行中，请稍候",
                );
            }
        }
        let first_user = !conv.messages.iter().any(|message| message.role == "user");
        store.state.schema = STATE_SCHEMA;
        store.state.next_seq = store.state.next_seq.saturating_add(1);
        let run_id = format!("run-{:06}", store.state.next_seq);
        if !store.push_message(
            conv_idx,
            AgentMessage {
                role: "user".to_string(),
                content: text.clone(),
                tool_calls: Vec::new(),
                tool_call_id: None,
                tool_name: None,
                at_ms: now_ms(),
            },
        ) {
            return json_error(
                StatusCode::CONFLICT,
                "agent.conversation-full",
                "对话消息已达上限，请新建对话",
            );
        }
        if first_user {
            let conv = &mut store.state.conversations[conv_idx];
            conv.title = truncate_chars(&text, MAX_TITLE_CHARS);
        }
        {
            let conv = &mut store.state.conversations[conv_idx];
            conv.runs.push(AgentRun {
                run_id: run_id.clone(),
                status: "running".to_string(),
                started_at_ms: now_ms(),
                finished_at_ms: None,
                turns: 0,
                pending: Vec::new(),
                error: None,
                error_message: None,
                usage: RunUsage::default(),
                retried_from: None,
                context: None,
            });
            while conv.runs.len() > MAX_RUNS_PER_CONVERSATION {
                let removable = conv
                    .runs
                    .iter()
                    .position(|run| run.status != "running" && run.status != "waiting_approval");
                match removable {
                    Some(index) => {
                        conv.runs.remove(index);
                    }
                    None => break,
                }
            }
            conv.updated_at_ms = now_ms();
        }
        store.save();
        run_id
    };
    audit_agent(
        state,
        session,
        request_ctx,
        "agent.message.send",
        "success",
        Some("agent_conversation"),
        Some(conversation_id),
        json!({
            "conversationId": conversation_id,
            "runId": run_id,
            "chars": text.chars().count(),
        }),
    )
    .await;
    let actor = AgentActor::from_session(session);
    let scope = ToolScope::of(&access);
    if stream_requested(query) {
        return drive_run_streaming_response(
            state.clone(),
            actor,
            Some(request_ctx.request_id.clone()),
            conversation_id.to_string(),
            run_id,
            scope,
        )
        .await;
    }
    if let Err(response) = drive_run(
        state,
        &actor,
        Some(&request_ctx.request_id),
        conversation_id,
        &run_id,
        None,
        scope,
    )
    .await
    {
        return response;
    }
    conversation_response_with(state, conversation_id, &access)
}

async fn run_continue(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((conversation_id, run_id)): AxumPath<(String, String)>,
    Query(query): Query<AgentStreamQuery>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可继续 Agent 运行") {
        return response;
    }
    continue_run_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &run_id,
        &query,
        &ConversationAccess::Admin,
    )
    .await
}

async fn member_run_continue(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((conversation_id, run_id)): AxumPath<(String, String)>,
    Query(query): Query<AgentStreamQuery>,
) -> Response {
    if let Err(response) = member_require_owned(&state, &session, &conversation_id).await {
        return response;
    }
    continue_run_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &run_id,
        &query,
        &ConversationAccess::Owned(session.account_id.clone()),
    )
    .await
}

async fn continue_run_inner(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    conversation_id: &str,
    run_id: &str,
    query: &AgentStreamQuery,
    access: &ConversationAccess,
) -> Response {
    let stream_mode = stream_requested(query);
    let pending = {
        let store = match lock_store(state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(conv_idx) = access.find_index(&store, conversation_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在");
        };
        let Some(run) = store.state.conversations[conv_idx]
            .runs
            .iter()
            .find(|item| item.run_id == run_id)
        else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "运行记录不存在");
        };
        match run.status.as_str() {
            "waiting_approval" => Some(run.pending.clone()),
            "running" => {
                return json_error(
                    StatusCode::CONFLICT,
                    "agent.busy",
                    "该运行正在执行或等待模型响应，请稍候",
                )
            }
            _ => None,
        }
    };
    let Some(pending) = pending else {
        // 运行已结束：幂等返回当前对话详情。
        return if stream_mode {
            conversation_stream_response(state, conversation_id)
        } else {
            conversation_response_with(state, conversation_id, access)
        };
    };
    let mut resolved = Vec::new();
    let mut still_pending = Vec::new();
    for item in pending {
        match resolve_pending(state, &item) {
            Some(done) => resolved.push(done),
            None => still_pending.push(item),
        }
    }
    let resolved_count = resolved.len();
    let mut needs_drive = false;
    let mut failure: Option<(String, String)> = None;
    {
        let mut store = match lock_store(state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(conv_idx) = access.find_index(&store, conversation_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在");
        };
        let Some(run_idx) = store.run_index(conversation_id, run_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "运行记录不存在");
        };
        if store.state.conversations[conv_idx].runs[run_idx].status != "waiting_approval" {
            return if stream_mode {
                conversation_stream_response(state, conversation_id)
            } else {
                conversation_response_with(state, conversation_id, access)
            };
        }
        for done in resolved {
            if !store.push_message(
                conv_idx,
                AgentMessage {
                    role: "tool".to_string(),
                    content: done.content,
                    tool_calls: Vec::new(),
                    tool_call_id: Some(done.pending.tool_call_id),
                    tool_name: Some(done.pending.tool_name),
                    at_ms: now_ms(),
                },
            ) {
                failure = Some((
                    "agent.conversation-full".to_string(),
                    "对话消息已达上限，请新建对话".to_string(),
                ));
                break;
            }
        }
        if failure.is_none() {
            let run = &mut store.state.conversations[conv_idx].runs[run_idx];
            run.pending = still_pending;
            if run.pending.is_empty() {
                if run.turns >= MAX_TURNS_PER_RUN {
                    failure = Some((
                        "agent.max-turns".to_string(),
                        format!("单次运行最多调用模型 {MAX_TURNS_PER_RUN} 次"),
                    ));
                } else {
                    run.status = "running".to_string();
                    needs_drive = true;
                }
            }
        }
        if let Some((code, message)) = &failure {
            let run = &mut store.state.conversations[conv_idx].runs[run_idx];
            run.status = "failed".to_string();
            run.finished_at_ms = Some(now_ms());
            run.error = Some(code.clone());
            run.error_message = Some(truncate_chars(message, MAX_PREVIEW_CHARS));
        }
        store.state.conversations[conv_idx].updated_at_ms = now_ms();
        store.save();
    }
    if let Some((code, _)) = &failure {
        audit_agent(
            state,
            session,
            request_ctx,
            "agent.run.failed",
            "failure",
            Some("agent_run"),
            Some(run_id),
            json!({ "conversationId": conversation_id, "runId": run_id, "error": code }),
        )
        .await;
        publish_agent_event(
            state,
            "agent.run.failed",
            json!({ "conversationId": conversation_id, "runId": run_id, "error": code }),
        );
    } else {
        audit_agent(
            state,
            session,
            request_ctx,
            "agent.run.continue",
            "success",
            Some("agent_run"),
            Some(run_id),
            json!({
                "conversationId": conversation_id,
                "runId": run_id,
                "resolved": resolved_count,
                "remaining": still_pending_count(state, conversation_id, run_id),
            }),
        )
        .await;
    }
    let actor = AgentActor::from_session(session);
    let scope = ToolScope::of(access);
    if needs_drive {
        if stream_mode {
            return drive_run_streaming_response(
                state.clone(),
                actor,
                Some(request_ctx.request_id.clone()),
                conversation_id.to_string(),
                run_id.to_string(),
                scope,
            )
            .await;
        }
        if let Err(response) = drive_run(
            state,
            &actor,
            Some(&request_ctx.request_id),
            conversation_id,
            run_id,
            None,
            scope,
        )
        .await
        {
            return response;
        }
        return conversation_response_with(state, conversation_id, access);
    }
    if stream_mode {
        conversation_stream_response(state, conversation_id)
    } else {
        conversation_response_with(state, conversation_id, access)
    }
}

/* -------------------- 运行取消 / 重试 -------------------- */

async fn run_cancel(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((conversation_id, run_id)): AxumPath<(String, String)>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可取消 Agent 运行") {
        return response;
    }
    cancel_run_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &run_id,
        &ConversationAccess::Admin,
    )
    .await
}

async fn member_run_cancel(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((conversation_id, run_id)): AxumPath<(String, String)>,
) -> Response {
    if let Err(response) = member_require_owned(&state, &session, &conversation_id).await {
        return response;
    }
    cancel_run_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &run_id,
        &ConversationAccess::Owned(session.account_id.clone()),
    )
    .await
}

async fn cancel_run_inner(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    conversation_id: &str,
    run_id: &str,
    access: &ConversationAccess,
) -> Response {
    let pending = {
        let mut store = match lock_store(state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(conv_idx) = access.find_index(&store, conversation_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在");
        };
        let Some(run_idx) = store.run_index(conversation_id, run_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "运行记录不存在");
        };
        let status = store.state.conversations[conv_idx].runs[run_idx]
            .status
            .clone();
        if status != "waiting_approval" && status != "running" {
            return json_error(
                StatusCode::CONFLICT,
                "agent.run-state",
                "只有等待审批或进行中的运行可以取消",
            );
        }
        let pending =
            std::mem::take(&mut store.state.conversations[conv_idx].runs[run_idx].pending);
        {
            let run = &mut store.state.conversations[conv_idx].runs[run_idx];
            run.status = "cancelled".to_string();
            run.finished_at_ms = Some(now_ms());
            run.error = Some("agent.cancelled".to_string());
            run.error_message = Some("运行已取消".to_string());
        }
        for item in &pending {
            let _ = store.push_message(
                conv_idx,
                AgentMessage {
                    role: "tool".to_string(),
                    content: error_content("agent.cancelled", "运行已取消"),
                    tool_calls: Vec::new(),
                    tool_call_id: Some(item.tool_call_id.clone()),
                    tool_name: Some(item.tool_name.clone()),
                    at_ms: now_ms(),
                },
            );
        }
        store.state.conversations[conv_idx].updated_at_ms = now_ms();
        store.save();
        pending
    };
    for item in &pending {
        if item.invocation_id.starts_with("bridge-") {
            super::agent_bridge::cancel_job(&state.bridge, &item.invocation_id, &session.username);
        } else if item.invocation_id.starts_with("tool-") {
            let _ = host_tools::decide(
                &state.host_tools,
                &item.invocation_id,
                false,
                &session.username,
                Some("run cancelled"),
            );
        } else if let Ok(mut kernel) = state.kernel.lock() {
            let _ = kernel.decide_capability_invocation(
                &item.invocation_id,
                false,
                &session.username,
                Some("run cancelled"),
            );
        }
    }
    audit_agent(
        state,
        session,
        request_ctx,
        "agent.run.cancelled",
        "success",
        Some("agent_run"),
        Some(run_id),
        json!({
            "conversationId": conversation_id,
            "runId": run_id,
            "pendingCount": pending.len(),
        }),
    )
    .await;
    publish_agent_event(
        state,
        "agent.run.cancelled",
        json!({
            "conversationId": conversation_id,
            "runId": run_id,
            "pendingCount": pending.len(),
        }),
    );
    conversation_response_with(state, conversation_id, access)
}

/// 为仍有工具调用但缺少工具结果的助手消息补齐取消占位，保证重试时对话对模型保持合法。
fn close_dangling_tool_calls(messages: &mut Vec<AgentMessage>, at_ms: u64) -> bool {
    let mut missing: Vec<(String, String)> = Vec::new();
    for (index, message) in messages.iter().enumerate() {
        if message.role != "assistant" || message.tool_calls.is_empty() {
            continue;
        }
        for call in &message.tool_calls {
            let answered = messages[index + 1..].iter().any(|item| {
                item.role == "tool" && item.tool_call_id.as_deref() == Some(call.id.as_str())
            });
            if !answered && !missing.iter().any(|(id, _)| id == &call.id) {
                missing.push((call.id.clone(), call.name.clone()));
            }
        }
    }
    for (id, name) in missing {
        if messages.len() >= MAX_MESSAGES_PER_CONVERSATION {
            return false;
        }
        messages.push(AgentMessage {
            role: "tool".to_string(),
            content: error_content("agent.cancelled", "工具调用已取消"),
            tool_calls: Vec::new(),
            tool_call_id: Some(id),
            tool_name: Some(name),
            at_ms,
        });
    }
    true
}

async fn run_retry(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((conversation_id, run_id)): AxumPath<(String, String)>,
    Query(query): Query<AgentStreamQuery>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可重试 Agent 运行") {
        return response;
    }
    retry_run_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &run_id,
        &query,
        &ConversationAccess::Admin,
    )
    .await
}

async fn member_run_retry(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((conversation_id, run_id)): AxumPath<(String, String)>,
    Query(query): Query<AgentStreamQuery>,
) -> Response {
    if let Err(response) = member_require_owned(&state, &session, &conversation_id).await {
        return response;
    }
    retry_run_inner(
        &state,
        &session,
        &request_ctx,
        &conversation_id,
        &run_id,
        &query,
        &ConversationAccess::Owned(session.account_id.clone()),
    )
    .await
}

async fn retry_run_inner(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    conversation_id: &str,
    run_id: &str,
    query: &AgentStreamQuery,
    access: &ConversationAccess,
) -> Response {
    if console::saved_model_gateway_config(&state.data_dir).is_none() {
        return json_error(
            StatusCode::CONFLICT,
            "agent.gateway-unconfigured",
            "请先配置模型网关（Base URL 与模型名称）后再重试",
        );
    }
    let new_run_id = {
        let mut store = match lock_store(state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(conv_idx) = access.find_index(&store, conversation_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "对话不存在");
        };
        let Some(run_idx) = store.run_index(conversation_id, run_id) else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "运行记录不存在");
        };
        let status = store.state.conversations[conv_idx].runs[run_idx]
            .status
            .clone();
        if status != "failed" && status != "cancelled" {
            return json_error(
                StatusCode::CONFLICT,
                "agent.run-state",
                "只有失败或已取消的运行可以重试",
            );
        }
        let is_latest = store.state.conversations[conv_idx]
            .runs
            .last()
            .map(|run| run.run_id == run_id)
            .unwrap_or(false);
        if !is_latest {
            return json_error(
                StatusCode::CONFLICT,
                "agent.run-state",
                "只能重试该对话最近一次运行",
            );
        }
        if store.state.conversations[conv_idx].messages.is_empty() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "agent.state",
                "对话没有可重试的消息",
            );
        }
        if !close_dangling_tool_calls(&mut store.state.conversations[conv_idx].messages, now_ms()) {
            return json_error(
                StatusCode::CONFLICT,
                "agent.conversation-full",
                "对话消息已达上限，请新建对话",
            );
        }
        store.state.schema = STATE_SCHEMA;
        store.state.next_seq = store.state.next_seq.saturating_add(1);
        let new_run_id = format!("run-{:06}", store.state.next_seq);
        let now = now_ms();
        {
            let conv = &mut store.state.conversations[conv_idx];
            conv.runs.push(AgentRun {
                run_id: new_run_id.clone(),
                status: "running".to_string(),
                started_at_ms: now,
                finished_at_ms: None,
                turns: 0,
                pending: Vec::new(),
                error: None,
                error_message: None,
                usage: RunUsage::default(),
                retried_from: Some(run_id.to_string()),
                context: None,
            });
            conv.updated_at_ms = now;
        }
        store.save();
        new_run_id
    };
    audit_agent(
        state,
        session,
        request_ctx,
        "agent.run.retry",
        "success",
        Some("agent_run"),
        Some(&new_run_id),
        json!({
            "conversationId": conversation_id,
            "runId": new_run_id,
            "retriedFrom": run_id,
        }),
    )
    .await;
    let actor = AgentActor::from_session(session);
    let scope = ToolScope::of(access);
    if stream_requested(query) {
        return drive_run_streaming_response(
            state.clone(),
            actor,
            Some(request_ctx.request_id.clone()),
            conversation_id.to_string(),
            new_run_id,
            scope,
        )
        .await;
    }
    if let Err(response) = drive_run(
        state,
        &actor,
        Some(&request_ctx.request_id),
        conversation_id,
        &new_run_id,
        None,
        scope,
    )
    .await
    {
        return response;
    }
    conversation_response_with(state, conversation_id, access)
}

/* -------------------- 成员侧 Agent 工作台（/api/agent 路由） -------------------- */

async fn member_read_only(
    State(_state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    json_error(
        StatusCode::FORBIDDEN,
        "agent.read-only",
        "Agent 配置由实例管理员维护，成员只读",
    )
}

async fn member_agent_view(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let specs = match tool_catalog_for(&state, ToolScope::Member) {
        Ok(specs) => specs,
        Err(message) => {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "agent.catalog", message)
        }
    };
    let config = console::saved_model_gateway_config(&state.data_dir);
    let owned_ids = match db_owned_conversation_ids(&state, &session.account_id).await {
        Ok(ids) => ids,
        Err(response) => return response,
    };
    let (conversations, policy_mode, scheduled_tasks, context_config) = match lock_store(&state) {
        Ok(store) => (
            conversation_summaries(&store, Some(&owned_ids)),
            store.tool_policy_mode(),
            scheduled_tasks_view(&store, now_ms()),
            store.context_config(),
        ),
        Err(response) => return response,
    };
    Json(json!({
        "scope": "member",
        "accountId": session.account_id,
        "gateway": model_gateway::settings_view(config.as_ref()),
        "toolPolicy": policy_view_with(&policy_mode, ToolScope::Member),
        "context": context_config.view(),
        "tools": tool_catalog_view(&specs),
        "conversations": conversations,
        "scheduledTasks": scheduled_tasks,
        "bridge": super::agent_bridge::member_view_json(&state),
        "readOnly": {
            "gateway": true,
            "toolPolicy": true,
            "context": true,
            "scheduledTasks": true,
            "desktopBridge": true,
        },
        "limits": {
            "maxConversations": MAX_CONVERSATIONS,
            "maxMessagesPerConversation": MAX_MESSAGES_PER_CONVERSATION,
            "maxTurnsPerRun": MAX_TURNS_PER_RUN,
            "maxScheduledTasks": MAX_SCHEDULED_TASKS,
            "minScheduledIntervalHours": MIN_SCHEDULED_INTERVAL_HOURS,
            "maxScheduledIntervalHours": MAX_SCHEDULED_INTERVAL_HOURS,
            "maxContextChars": context_config.max_chars,
        },
    }))
    .into_response()
}

async fn member_gateway_get(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let config = console::saved_model_gateway_config(&state.data_dir);
    Json(model_gateway::settings_view(config.as_ref())).into_response()
}

async fn member_policy_get(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let mode = match lock_store(&state) {
        Ok(store) => store.tool_policy_mode(),
        Err(response) => return response,
    };
    Json(policy_view_with(&mode, ToolScope::Member)).into_response()
}

async fn member_context_get(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let config = match lock_store(&state) {
        Ok(store) => store.context_config(),
        Err(response) => return response,
    };
    Json(config.view()).into_response()
}

async fn member_tools_get(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let specs = match tool_catalog_for(&state, ToolScope::Member) {
        Ok(specs) => specs,
        Err(message) => {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "agent.catalog", message)
        }
    };
    Json(json!({ "tools": tool_catalog_view(&specs) })).into_response()
}

async fn member_scheduled_get(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let tasks = match lock_store(&state) {
        Ok(store) => scheduled_tasks_view(&store, now_ms()),
        Err(response) => return response,
    };
    Json(json!({ "scheduledTasks": tasks })).into_response()
}

async fn member_bridge_get(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    Json(super::agent_bridge::member_view_json(&state)).into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingDecisionRequest {
    #[serde(default)]
    note: Option<String>,
}

fn parse_optional_agent_body<T: serde::de::DeserializeOwned + Default>(
    body: &Bytes,
) -> Result<T, Response> {
    let text = std::str::from_utf8(body)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "agent.request", "请求体不是 UTF-8"))?;
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str::<T>(text).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "agent.request",
            "请求体不是合法 JSON 或含未知字段",
        )
    })
}

/// 成员工具审批前置校验：对话必须归属当前账号，运行与待审批调用必须真实存在且仍处于待确认状态；
/// 任何越权或不匹配一律 404 `agent.not-found`（不泄露他人对话/运行是否存在）。
fn owned_pending_tool_name(
    state: &PlatformWebState,
    owner: &str,
    conversation_id: &str,
    run_id: &str,
    invocation_id: &str,
) -> Result<String, Response> {
    let store = lock_store(state)?;
    let Some(conv_idx) = store.conversation_index(conversation_id) else {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            "agent.not-found",
            "对话不存在",
        ));
    };
    if store.state.conversations[conv_idx].account_id.as_deref() != Some(owner) {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            "agent.not-found",
            "对话不存在",
        ));
    }
    let Some(run) = store.state.conversations[conv_idx]
        .runs
        .iter()
        .find(|run| run.run_id == run_id)
    else {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            "agent.not-found",
            "运行记录不存在",
        ));
    };
    if run.status != "waiting_approval" {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            "agent.not-found",
            "待审批调用不存在",
        ));
    }
    let Some(pending) = run
        .pending
        .iter()
        .find(|item| item.invocation_id == invocation_id)
    else {
        return Err(json_error(
            StatusCode::NOT_FOUND,
            "agent.not-found",
            "待审批调用不存在",
        ));
    };
    Ok(pending.tool_name.clone())
}

fn member_host_tool_error(error: host_tools::HostToolError) -> Response {
    let status = match error.code {
        "capability.not-found" => StatusCode::NOT_FOUND,
        "kernel.unavailable" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    json_error(status, error.code, &error.message)
}

fn member_kernel_error(error: hivepost_core::KernelError) -> Response {
    super::workspace::kernel_error_response(error)
}

enum PendingDecisionOutcome {
    Decided {
        executed: bool,
        failure: Option<String>,
        job: Option<Value>,
    },
    Rejected(Response),
}

async fn decide_member_pending(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    invocation_id: &str,
    approve: bool,
    note: Option<&str>,
) -> PendingDecisionOutcome {
    if invocation_id.starts_with("bridge-") {
        return match super::agent_bridge::decide_job_for_member(
            state,
            invocation_id,
            approve,
            &session.username,
        ) {
            Ok(job) => PendingDecisionOutcome::Decided {
                executed: approve,
                failure: None,
                job: Some(job),
            },
            Err((status, code, message)) => {
                PendingDecisionOutcome::Rejected(json_error(status, code, &message))
            }
        };
    }
    if invocation_id.starts_with("tool-") {
        if approve {
            if let Err(error) = host_tools::decide(
                &state.host_tools,
                invocation_id,
                true,
                &session.username,
                note,
            ) {
                return PendingDecisionOutcome::Rejected(member_host_tool_error(error));
            }
            return match host_tools::execute(state, invocation_id, &session.username).await {
                Ok(_) => PendingDecisionOutcome::Decided {
                    executed: true,
                    failure: None,
                    job: None,
                },
                Err(error) => PendingDecisionOutcome::Decided {
                    executed: false,
                    failure: Some(error.code.to_string()),
                    job: None,
                },
            };
        }
        return match host_tools::decide(
            &state.host_tools,
            invocation_id,
            false,
            &session.username,
            note,
        ) {
            Ok(_) => PendingDecisionOutcome::Decided {
                executed: false,
                failure: None,
                job: None,
            },
            Err(error) => PendingDecisionOutcome::Rejected(member_host_tool_error(error)),
        };
    }
    // 插件动作（内核能力调用）：批准后执行并发布插件事件；拒绝只记录决定。
    let decided = match state.kernel.lock() {
        Ok(mut kernel) => {
            kernel.decide_capability_invocation(invocation_id, approve, &session.username, note)
        }
        Err(_) => {
            return PendingDecisionOutcome::Rejected(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "kernel.unavailable",
                "内核状态锁不可用",
            ))
        }
    };
    if let Err(error) = decided {
        return PendingDecisionOutcome::Rejected(member_kernel_error(error));
    }
    if !approve {
        return PendingDecisionOutcome::Decided {
            executed: false,
            failure: None,
            job: None,
        };
    }
    let executed = match state.kernel.lock() {
        Ok(mut kernel) => kernel.execute_capability_invocation(invocation_id, &session.username),
        Err(_) => {
            return PendingDecisionOutcome::Decided {
                executed: false,
                failure: Some("kernel.unavailable".to_string()),
                job: None,
            };
        }
    };
    match executed {
        Ok(result) => {
            super::events::publish_plugin_events(
                state,
                Some(&session.account_id),
                "account",
                Some(&request_ctx.request_id),
                "capability",
                &result.published_events,
            )
            .await;
            PendingDecisionOutcome::Decided {
                executed: true,
                failure: None,
                job: None,
            }
        }
        Err(error) => PendingDecisionOutcome::Decided {
            executed: false,
            failure: Some(error.code().unwrap_or("capability.failed").to_string()),
            job: None,
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn member_pending_decision(
    state: PlatformWebState,
    session: PlatformSession,
    request_ctx: RequestContext,
    conversation_id: String,
    run_id: String,
    invocation_id: String,
    body: Bytes,
    approve: bool,
) -> Response {
    let request: PendingDecisionRequest = match parse_optional_agent_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    if let Err(response) = member_require_owned(&state, &session, &conversation_id).await {
        return response;
    }
    let tool_name = match owned_pending_tool_name(
        &state,
        &session.account_id,
        &conversation_id,
        &run_id,
        &invocation_id,
    ) {
        Ok(name) => name,
        Err(response) => return response,
    };
    let transport = if invocation_id.starts_with("bridge-") {
        "desktop"
    } else if invocation_id.starts_with("tool-") {
        "host"
    } else {
        "plugin"
    };
    let base_detail = json!({
        "conversationId": conversation_id,
        "runId": run_id,
        "invocationId": invocation_id,
        "tool": tool_name,
        "transport": transport,
    });
    let action = if approve {
        "agent.tool.approve"
    } else {
        "agent.tool.deny"
    };
    // 纵深防御：成员工作台只能决定成员范围工具（成员安全子集）；
    // 实例级宿主工具、写动作/需确认插件动作与桌面桥任务一律拒绝，避免经待审批调用越权。
    let member_allowed = tool_catalog_for(&state, ToolScope::Member)
        .map(|specs| specs.iter().any(|spec| spec.name == tool_name))
        .unwrap_or(false);
    if !member_allowed {
        let mut detail = base_detail;
        detail["result"] = json!("forbidden");
        detail["reason"] = json!("agent.tool-forbidden");
        audit_agent(
            &state,
            &session,
            &request_ctx,
            action,
            "failure",
            Some("capability"),
            Some(&invocation_id),
            detail,
        )
        .await;
        return json_error(
            StatusCode::FORBIDDEN,
            "agent.tool-forbidden",
            "该工具不在成员可用范围内，仅实例管理员可在控制台处理",
        );
    }
    match decide_member_pending(
        &state,
        &session,
        &request_ctx,
        &invocation_id,
        approve,
        request.note.as_deref(),
    )
    .await
    {
        PendingDecisionOutcome::Rejected(response) => {
            let mut detail = base_detail;
            detail["result"] = json!("rejected");
            audit_agent(
                &state,
                &session,
                &request_ctx,
                action,
                "failure",
                Some("capability"),
                Some(&invocation_id),
                detail,
            )
            .await;
            response
        }
        PendingDecisionOutcome::Decided {
            executed,
            failure,
            job,
        } => {
            let mut audit_detail = base_detail.clone();
            audit_detail["executed"] = json!(executed);
            if let Some(code) = &failure {
                audit_detail["failure"] = json!(code);
            }
            audit_agent(
                &state,
                &session,
                &request_ctx,
                action,
                if failure.is_some() {
                    "failure"
                } else {
                    "success"
                },
                Some("capability"),
                Some(&invocation_id),
                audit_detail,
            )
            .await;
            let mut payload = json!({
                "invocationId": invocation_id,
                "tool": tool_name,
                "conversationId": conversation_id,
                "runId": run_id,
                "executed": executed,
            });
            if approve {
                payload["approved"] = json!(true);
            } else {
                payload["denied"] = json!(true);
            }
            if let Some(code) = failure {
                payload["failure"] = json!(code);
            }
            if let Some(job) = job {
                payload["job"] = job;
            }
            Json(payload).into_response()
        }
    }
}

async fn member_pending_approve(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((conversation_id, run_id, invocation_id)): AxumPath<(String, String, String)>,
    body: Bytes,
) -> Response {
    member_pending_decision(
        state,
        session,
        request_ctx,
        conversation_id,
        run_id,
        invocation_id,
        body,
        true,
    )
    .await
}

async fn member_pending_deny(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((conversation_id, run_id, invocation_id)): AxumPath<(String, String, String)>,
    body: Bytes,
) -> Response {
    member_pending_decision(
        state,
        session,
        request_ctx,
        conversation_id,
        run_id,
        invocation_id,
        body,
        false,
    )
    .await
}

/* -------------------- Agent 定时任务（定义 + 手动触发 + 调度器执行） -------------------- */

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScheduledTaskRequest {
    title: String,
    prompt: String,
    interval_hours: u32,
    #[serde(default = "default_scheduled_enabled")]
    enabled: bool,
}

fn default_scheduled_enabled() -> bool {
    true
}

fn validate_scheduled_input(
    title: &str,
    prompt: &str,
    interval_hours: u32,
) -> Result<(String, String), String> {
    let title = title.trim();
    if title.is_empty()
        || title.chars().count() > MAX_SCHEDULED_TITLE_CHARS
        || title.chars().any(char::is_control)
    {
        return Err(format!(
            "标题需为 1–{MAX_SCHEDULED_TITLE_CHARS} 个字符且不含控制字符"
        ));
    }
    let prompt = prompt.trim();
    if prompt.is_empty()
        || prompt.chars().count() > MAX_SCHEDULED_PROMPT_CHARS
        || prompt
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t' && c != '\r')
    {
        return Err(format!(
            "提示词需为 1–{MAX_SCHEDULED_PROMPT_CHARS} 个字符且不含控制字符"
        ));
    }
    if !(MIN_SCHEDULED_INTERVAL_HOURS..=MAX_SCHEDULED_INTERVAL_HOURS).contains(&interval_hours) {
        return Err(format!(
            "间隔需为 {MIN_SCHEDULED_INTERVAL_HOURS}–{MAX_SCHEDULED_INTERVAL_HOURS} 小时"
        ));
    }
    Ok((title.to_string(), prompt.to_string()))
}

fn scheduled_response(state: &PlatformWebState) -> Response {
    let store = match lock_store(state) {
        Ok(store) => store,
        Err(response) => return response,
    };
    Json(json!({ "scheduledTasks": scheduled_tasks_view(&store, now_ms()) })).into_response()
}

async fn scheduled_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<ScheduledTaskRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可管理 Agent 定时任务")
    {
        return response;
    }
    let (title, prompt) =
        match validate_scheduled_input(&request.title, &request.prompt, request.interval_hours) {
            Ok(value) => value,
            Err(message) => return json_error(StatusCode::BAD_REQUEST, "agent.scheduled", message),
        };
    let task_id = {
        let mut store = match lock_store(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        if store.state.scheduled_tasks.len() >= MAX_SCHEDULED_TASKS {
            return json_error(
                StatusCode::CONFLICT,
                "agent.scheduled-limit",
                format!("Agent 定时任务最多 {MAX_SCHEDULED_TASKS} 个，请先删除旧任务"),
            );
        }
        store.state.schema = STATE_SCHEMA;
        store.state.next_seq = store.state.next_seq.saturating_add(1);
        let task_id = format!("stask-{:06}", store.state.next_seq);
        let now = now_ms();
        store.state.scheduled_tasks.push(ScheduledAgentTask {
            id: task_id.clone(),
            title,
            prompt,
            interval_hours: request.interval_hours,
            enabled: request.enabled,
            conversation_id: None,
            last_run_at_ms: None,
            last_run_id: None,
            created_at_ms: now,
            updated_at_ms: now,
        });
        store.save();
        task_id
    };
    audit_agent(
        &state,
        &session,
        &request_ctx,
        "agent.scheduled.create",
        "success",
        Some("agent_scheduled_task"),
        Some(&task_id),
        json!({
            "taskId": task_id,
            "intervalHours": request.interval_hours,
            "enabled": request.enabled,
        }),
    )
    .await;
    scheduled_response(&state)
}

async fn scheduled_update(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(task_id): AxumPath<String>,
    Json(request): Json<ScheduledTaskRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可管理 Agent 定时任务")
    {
        return response;
    }
    let (title, prompt) =
        match validate_scheduled_input(&request.title, &request.prompt, request.interval_hours) {
            Ok(value) => value,
            Err(message) => return json_error(StatusCode::BAD_REQUEST, "agent.scheduled", message),
        };
    {
        let mut store = match lock_store(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(task) = store
            .state
            .scheduled_tasks
            .iter_mut()
            .find(|task| task.id == task_id)
        else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "定时任务不存在");
        };
        task.title = title;
        task.prompt = prompt;
        task.interval_hours = request.interval_hours;
        task.enabled = request.enabled;
        task.updated_at_ms = now_ms();
        store.save();
    }
    audit_agent(
        &state,
        &session,
        &request_ctx,
        "agent.scheduled.update",
        "success",
        Some("agent_scheduled_task"),
        Some(&task_id),
        json!({
            "taskId": task_id,
            "intervalHours": request.interval_hours,
            "enabled": request.enabled,
        }),
    )
    .await;
    scheduled_response(&state)
}

async fn scheduled_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(task_id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可管理 Agent 定时任务")
    {
        return response;
    }
    {
        let mut store = match lock_store(&state) {
            Ok(store) => store,
            Err(response) => return response,
        };
        let Some(index) = store
            .state
            .scheduled_tasks
            .iter()
            .position(|task| task.id == task_id)
        else {
            return json_error(StatusCode::NOT_FOUND, "agent.not-found", "定时任务不存在");
        };
        store.state.scheduled_tasks.remove(index);
        store.save();
    }
    audit_agent(
        &state,
        &session,
        &request_ctx,
        "agent.scheduled.delete",
        "success",
        Some("agent_scheduled_task"),
        Some(&task_id),
        json!({ "taskId": task_id }),
    )
    .await;
    scheduled_response(&state)
}

async fn scheduled_run_now(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(task_id): AxumPath<String>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可运行 Agent 定时任务")
    {
        return response;
    }
    let actor = AgentActor::from_session(&session);
    match trigger_scheduled_task(&state, &actor, Some(&request_ctx.request_id), &task_id).await {
        Ok((conversation_id, run_id)) => {
            audit_agent(
                &state,
                &session,
                &request_ctx,
                "agent.scheduled.run",
                "success",
                Some("agent_scheduled_task"),
                Some(&task_id),
                json!({
                    "taskId": task_id,
                    "conversationId": conversation_id,
                    "runId": run_id,
                }),
            )
            .await;
            conversation_response(&state, &conversation_id)
        }
        Err(message) => {
            let (status, code, text) = match message.as_str() {
                "agent.not-found" => (
                    StatusCode::NOT_FOUND,
                    "agent.not-found",
                    "定时任务不存在".to_string(),
                ),
                "agent.run-active" => (
                    StatusCode::CONFLICT,
                    "agent.run-active",
                    "该定时任务的对话有未结束的运行（等待审批或进行中）".to_string(),
                ),
                "agent.conversation-full" => (
                    StatusCode::CONFLICT,
                    "agent.conversation-full",
                    "对话消息已达上限，请新建对话".to_string(),
                ),
                "agent.too-many-conversations" => (
                    StatusCode::CONFLICT,
                    "agent.too-many-conversations",
                    "对话数量已达上限，请先删除旧对话".to_string(),
                ),
                "agent.gateway-unconfigured" => (
                    StatusCode::CONFLICT,
                    "agent.gateway-unconfigured",
                    "请先配置模型网关（Base URL 与模型名称）".to_string(),
                ),
                _ => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "agent.internal",
                    "定时任务执行失败".to_string(),
                ),
            };
            json_error(status, code, text)
        }
    }
}

/// 在定时任务的专属对话里追加提示词并创建一次运行，然后驱动模型/工具闭环。
/// 成功返回 `(conversation_id, run_id)`；错误为稳定错误码字符串。
async fn trigger_scheduled_task(
    state: &PlatformWebState,
    actor: &AgentActor,
    request_id: Option<&str>,
    task_id: &str,
) -> Result<(String, String), String> {
    if console::saved_model_gateway_config(&state.data_dir).is_none() {
        return Err("agent.gateway-unconfigured".to_string());
    }
    let (conversation_id, run_id) = {
        let mut store = state
            .agent
            .lock()
            .map_err(|_| "agent.unavailable".to_string())?;
        let Some(task_idx) = store
            .state
            .scheduled_tasks
            .iter()
            .position(|task| task.id == task_id)
        else {
            return Err("agent.not-found".to_string());
        };
        let title = store.state.scheduled_tasks[task_idx].title.clone();
        let prompt = store.state.scheduled_tasks[task_idx].prompt.clone();
        let mut conv_idx = store.state.scheduled_tasks[task_idx]
            .conversation_id
            .as_deref()
            .and_then(|id| store.conversation_index(id))
            .filter(|&index| {
                store.state.conversations[index].messages.len() < MAX_MESSAGES_PER_CONVERSATION
            });
        if let Some(index) = conv_idx {
            if let Some(last) = store.state.conversations[index].runs.last() {
                if last.status == "waiting_approval" || last.status == "running" {
                    return Err("agent.run-active".to_string());
                }
            }
        }
        if conv_idx.is_none() {
            let unowned_count = store
                .state
                .conversations
                .iter()
                .filter(|conv| conv.account_id.is_none())
                .count();
            if unowned_count >= MAX_CONVERSATIONS {
                let removable = store
                    .state
                    .conversations
                    .iter()
                    .enumerate()
                    .filter(|(_, conv)| {
                        conv.account_id.is_none()
                            && conv
                                .runs
                                .last()
                                .map(|run| {
                                    run.status != "running" && run.status != "waiting_approval"
                                })
                                .unwrap_or(true)
                    })
                    .min_by_key(|(_, conv)| conv.updated_at_ms)
                    .map(|(index, _)| index);
                match removable {
                    Some(index) => {
                        store.state.conversations.remove(index);
                    }
                    None => return Err("agent.too-many-conversations".to_string()),
                }
            }
            if store.state.conversations.len() >= MAX_TOTAL_CONVERSATIONS {
                return Err("agent.too-many-conversations".to_string());
            }
            store.state.schema = STATE_SCHEMA;
            store.state.next_seq = store.state.next_seq.saturating_add(1);
            let id = format!("conv-{:06}", store.state.next_seq);
            let now = now_ms();
            store.state.conversations.push(AgentConversation {
                id,
                title,
                account_id: None,
                created_at_ms: now,
                updated_at_ms: now,
                messages: Vec::new(),
                runs: Vec::new(),
            });
            conv_idx = Some(store.state.conversations.len() - 1);
        }
        let conv_idx = conv_idx.expect("conversation exists");
        let conversation_id = store.state.conversations[conv_idx].id.clone();
        let pushed = store.push_message(
            conv_idx,
            AgentMessage {
                role: "user".to_string(),
                content: prompt,
                tool_calls: Vec::new(),
                tool_call_id: None,
                tool_name: None,
                at_ms: now_ms(),
            },
        );
        if !pushed {
            return Err("agent.conversation-full".to_string());
        }
        store.state.next_seq = store.state.next_seq.saturating_add(1);
        let run_id = format!("run-{:06}", store.state.next_seq);
        let now = now_ms();
        {
            let conv = &mut store.state.conversations[conv_idx];
            conv.runs.push(AgentRun {
                run_id: run_id.clone(),
                status: "running".to_string(),
                started_at_ms: now,
                finished_at_ms: None,
                turns: 0,
                pending: Vec::new(),
                error: None,
                error_message: None,
                usage: RunUsage::default(),
                retried_from: None,
                context: None,
            });
            conv.updated_at_ms = now;
            while conv.runs.len() > MAX_RUNS_PER_CONVERSATION {
                let removable = conv
                    .runs
                    .iter()
                    .position(|run| run.status != "running" && run.status != "waiting_approval");
                match removable {
                    Some(index) => {
                        conv.runs.remove(index);
                    }
                    None => break,
                }
            }
        }
        {
            let task = &mut store.state.scheduled_tasks[task_idx];
            task.conversation_id = Some(conversation_id.clone());
            task.last_run_at_ms = Some(now);
            task.last_run_id = Some(run_id.clone());
            task.updated_at_ms = now;
        }
        store.save();
        (conversation_id, run_id)
    };
    drive_run(
        state,
        actor,
        request_id,
        &conversation_id,
        &run_id,
        None,
        ToolScope::Admin,
    )
    .await
    .map_err(|_| "agent.internal".to_string())?;
    Ok((conversation_id, run_id))
}

/// 在 `hivepost-server-ops task-run` 进程中构造最小平台状态执行 Agent 定时任务：
/// 连接平台数据库（宿主只读工具需要）、打开内核（插件动作与工具目录）并加载本机状态。
pub(crate) async fn build_ops_state(
    ctx: &super::tasks::TaskRunContext<'_>,
) -> Result<PlatformWebState, PlatformError> {
    let db_config = DatabaseConfig::parse(ctx.database_url)?;
    let (db, _report) = PlatformDb::open(db_config).await.map_err(|error| {
        PlatformError::new(
            "agent.task-database",
            format!("打开平台数据库失败：{}", error.code),
        )
    })?;
    let db = Arc::new(db);
    let mut hsm_key = [0u8; 32];
    if let Some(raw) = ctx.host_platform_key {
        if let Ok(bytes) = hex::decode(raw.trim()) {
            if bytes.len() == 32 {
                hsm_key.copy_from_slice(&bytes);
            }
        }
    }
    let metrics = Arc::new(super::metrics::Metrics::new());
    let auth = Arc::new(super::auth::PlatformAuth::new(
        db.clone(),
        hsm_key,
        metrics.clone(),
    ));
    let e2ee = Arc::new(super::workspace_e2ee::WorkspaceE2eeRepository::new(
        db.clone(),
        ctx.data_dir.to_path_buf(),
    ));
    let host = HostProfile::new(
        "HivePost 调度宿主",
        env!("CARGO_PKG_VERSION"),
        super::admin_plugins::SERVER_CAPABILITIES,
    );
    let mut kernel = Kernel::new(
        ctx.data_dir.to_path_buf(),
        ctx.plugins_dir.to_path_buf(),
        host,
    )
    .map_err(|error| PlatformError::new("agent.task-kernel", format!("打开内核失败：{error}")))?;
    kernel = crate::ext::product().configure_kernel(kernel);
    kernel.align_state().map_err(|error| {
        PlatformError::new("agent.task-kernel", format!("内核状态对齐失败：{error}"))
    })?;
    Ok(PlatformWebState {
        auth,
        db: db.clone(),
        e2ee,
        kernel: Arc::new(Mutex::new(kernel)),
        cookie_secure: false,
        allowed_hosts: Arc::new(BTreeSet::new()),
        bind_host_loopback: true,
        recovery_rate_limiter: Arc::new(
            super::recovery_rate::PgRecoveryRateLimiter::with_defaults(db.clone()),
        ),
        web_app: Arc::new(super::web::WebAppAssets::new(None)),
        data_dir: ctx.data_dir.to_path_buf(),
        app_runtime: Arc::new(crate::ext::product().first_party_apps()),
        app_request_timeout: super::apps::runtime::PLATFORM_APP_REQUEST_TIMEOUT,
        app_publisher_registry: ctx.publisher_registry.map(|path| path.to_path_buf()),
        metrics,
        mcp_token: None,
        host_tools: Arc::new(Mutex::new(super::host_tools::HostToolRegistry::load(
            ctx.data_dir,
        ))),
        agent: load_store(ctx.data_dir),
        bridge: super::agent_bridge::load_store(ctx.data_dir),
        api_tokens: super::api_tokens::load_store(ctx.data_dir),
        webhooks: super::webhooks::load_store(ctx.data_dir),
        routing: super::routing::RoutingStore::in_memory_default(),
    })
}

/// `tasks.rs` 的 `agent.scheduled` 任务实现：执行所有到期的 Agent 定时任务。
pub async fn run_scheduled_in_ops(
    ctx: &super::tasks::TaskRunContext<'_>,
) -> Result<(String, Option<Value>), PlatformError> {
    let now = now_ms();
    let due_ids: Vec<String> = {
        let store = AgentStore::load(ctx.data_dir);
        store
            .state
            .scheduled_tasks
            .iter()
            .filter(|task| scheduled_task_due(task, now))
            .map(|task| task.id.clone())
            .collect()
    };
    if due_ids.is_empty() {
        return Ok((
            "没有到期的 Agent 定时任务".to_string(),
            Some(json!({ "ran": 0, "tasks": [] })),
        ));
    }
    let state = build_ops_state(ctx).await?;
    let actor = AgentActor::scheduler();
    let mut results = Vec::new();
    let mut completed = 0usize;
    let mut waiting = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    for task_id in due_ids {
        match trigger_scheduled_task(&state, &actor, None, &task_id).await {
            Ok((conversation_id, run_id)) => {
                let status = lock_store(&state)
                    .ok()
                    .and_then(|store| {
                        let conv = store
                            .state
                            .conversations
                            .iter()
                            .find(|conv| conv.id == conversation_id)?;
                        let run = conv.runs.iter().find(|run| run.run_id == run_id)?;
                        Some(run.status.clone())
                    })
                    .unwrap_or_else(|| "failed".to_string());
                match status.as_str() {
                    "completed" => completed += 1,
                    "waiting_approval" => waiting += 1,
                    _ => failed += 1,
                }
                audit_run(
                    &state,
                    &actor,
                    None,
                    "agent.scheduled.run",
                    if status == "failed" {
                        "failure"
                    } else {
                        "success"
                    },
                    Some("agent_scheduled_task"),
                    Some(&task_id),
                    json!({
                        "taskId": task_id,
                        "conversationId": conversation_id,
                        "runId": run_id,
                        "status": status,
                    }),
                )
                .await;
                results.push(json!({
                    "taskId": task_id,
                    "conversationId": conversation_id,
                    "runId": run_id,
                    "status": status,
                }));
            }
            Err(message) if message == "agent.run-active" => {
                skipped += 1;
                results.push(
                    json!({ "taskId": task_id, "status": "skipped", "reason": "run-active" }),
                );
            }
            Err(message) => {
                let (code, text) = if message == "agent.gateway-unconfigured" {
                    (
                        "agent.gateway-unconfigured",
                        "Agent 模型网关未配置，无法执行定时任务",
                    )
                } else {
                    ("agent.scheduled-failed", "Agent 定时任务执行失败")
                };
                return Err(PlatformError::new(
                    code,
                    format!("{text}（{task_id}：{message}）"),
                ));
            }
        }
    }
    let executed = completed + waiting;
    let summary = format!(
        "执行 {executed} 个到期 Agent 定时任务（完成 {completed}，等待工具审批 {waiting}，跳过 {skipped}）"
    );
    if failed > 0 {
        return Err(PlatformError::new(
            "agent.scheduled-run-failed",
            format!("有 {failed} 个 Agent 定时任务运行失败，详情见事件与运行记录"),
        ));
    }
    Ok((summary, Some(json!({ "ran": executed, "tasks": results }))))
}

fn still_pending_count(state: &PlatformWebState, conv_id: &str, run_id: &str) -> usize {
    lock_store(state)
        .ok()
        .and_then(|store| {
            let conv_idx = store.conversation_index(conv_id)?;
            let run = store.state.conversations[conv_idx]
                .runs
                .iter()
                .find(|item| item.run_id == run_id)?;
            Some(run.pending.len())
        })
        .unwrap_or(0)
}

/// 供平台装配持有：本机 Agent 状态存储（`data/ops/agent.json`）。
pub fn load_store(data_dir: &Path) -> Arc<Mutex<AgentStore>> {
    Arc::new(Mutex::new(AgentStore::load(data_dir)))
}
