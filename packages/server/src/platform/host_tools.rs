//! 宿主内置只读工具（工具注册表样板）：
//! - 把宿主已有能力（站点健康、审计日志、备份状态、账号列表）声明为与插件动作同形态的只读工具
//!   （`pluginId = "host"`），进入同一工具目录与 MCP `tools/list`；
//! - 与插件动作一致：每次调用先登记待确认，控制台人工批准后才执行；拒绝/过期/执行后清理输入载荷；
//! - 只记录元信息、输入/输出摘要与字节数；正文只存在本机状态文件 `data/ops/host-tool-invocations.json`
//!   （0600、最多保留 50 条、原子写入），不写平台审计与日志。
//! - 执行复用宿主内部能力：站点健康（`console::collect_site_health`）、审计查询
//!   （`PlatformAuth::list_instance_audit_scoped`）、备份状态（`backup_status` + `site_backup`）、
//!   账号列表（`PlatformAuth::list_accounts_unchecked`）；工具执行由控制台/MCP 入口完成鉴权。

use super::web::PlatformWebState;
use hivepost_core::capability::{
    validate_input, CapabilityCaller, CapabilityInvocationStatus, CapabilityInvocationView,
};
use hivepost_core::digest::content_sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

pub const HOST_PLUGIN_ID: &str = "host";
pub const HOST_PLUGIN_NAME: &str = "宿主内置";
const STATE_REL: &str = "ops/host-tool-invocations.json";
const STATE_SCHEMA: u32 = 1;
const MAX_STATE_BYTES: u64 = 512 * 1024;
const MAX_INVOCATIONS: usize = 50;
const DEFAULT_TTL_MS: u64 = 10 * 60 * 1000;
const MAX_INPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct HostToolError {
    pub code: &'static str,
    pub message: String,
}

impl HostToolError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone)]
struct HostToolDef {
    action_id: &'static str,
    title: &'static str,
    purpose: &'static str,
    input: Value,
    output: Value,
}

fn tool_defs() -> Vec<HostToolDef> {
    vec![
        HostToolDef {
            action_id: "system-health",
            title: "站点健康检查",
            purpose: "读取站点健康摘要与各检查项（数据库、数据目录、SMTP、定时备份、维护模式），不修改数据。",
            input: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            output: json!({
                "type": "object",
                "required": ["status", "version", "checks"],
                "properties": {
                    "status": { "type": "string" },
                    "version": { "type": "string" },
                    "checkedAtMs": { "type": "integer" },
                    "checks": { "type": "array" }
                }
            }),
        },
        HostToolDef {
            action_id: "audit-query",
            title: "查询审计日志",
            purpose: "按动作前缀分页读取实例与工作区审计事件（只返回审计字段，不含输入输出正文）。",
            input: json!({
                "type": "object",
                "properties": {
                    "actionPrefix": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                    "beforeId": { "type": "integer", "minimum": 1 },
                    "workspaceId": { "type": "string", "minLength": 1, "maxLength": 64 }
                },
                "additionalProperties": false
            }),
            output: json!({
                "type": "object",
                "required": ["events", "hasMore"],
                "properties": {
                    "events": { "type": "array" },
                    "hasMore": { "type": "boolean" },
                    "nextBeforeId": { "type": ["integer", "null"] }
                }
            }),
        },
        HostToolDef {
            action_id: "backup-status",
            title: "查看备份状态",
            purpose: "读取最近定时备份状态与已有备份摘要列表（不含口令或密钥）。",
            input: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                },
                "additionalProperties": false
            }),
            output: json!({
                "type": "object",
                "required": ["status", "backups"],
                "properties": {
                    "status": { "type": "object" },
                    "backups": { "type": "array" }
                }
            }),
        },
        HostToolDef {
            action_id: "users-list",
            title: "列出站点账号",
            purpose: "读取站点账号列表、实例管理员标记与工作区角色（不含口令、会话或令牌）。",
            input: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            output: json!({
                "type": "object",
                "required": ["accounts"],
                "properties": {
                    "accounts": { "type": "array" }
                }
            }),
        },
        HostToolDef {
            action_id: "context-search",
            title: "检索站点上下文",
            purpose: "只读检索已启用的站点上下文来源（已发布内容 / 媒体元数据 / 系统提醒），返回带来源引用的脱敏片段；不修改数据，需先在 Agent 页启用上下文来源。",
            input: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "minLength": 1, "maxLength": 200 },
                    "source": { "type": "string", "enum": ["content", "media", "notices"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 8 }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
            output: json!({
                "type": "object",
                "required": ["query", "sources", "items", "truncated"],
                "properties": {
                    "query": { "type": "string" },
                    "sources": { "type": "array" },
                    "items": { "type": "array" },
                    "truncated": { "type": "boolean" }
                }
            }),
        },
    ]
}

fn find_def(action_id: &str) -> Option<HostToolDef> {
    tool_defs()
        .into_iter()
        .find(|def| def.action_id == action_id)
}

fn action_view(def: &HostToolDef) -> Value {
    json!({
        "pluginId": HOST_PLUGIN_ID,
        "pluginName": HOST_PLUGIN_NAME,
        "pluginVersion": env!("CARGO_PKG_VERSION"),
        "actionId": def.action_id,
        "title": def.title,
        "purpose": def.purpose,
        "permission": Value::Null,
        "sideEffect": "read",
        "confirm": true,
        "bindingEntry": "host",
        "executable": true,
        "available": true,
        "unavailableReason": Value::Null,
        "requiresPermissions": [],
        "missingPermissions": [],
        "deniedPermissions": [],
        "requiresConfirmation": true,
        "input": def.input.clone(),
        "output": def.output.clone(),
        "sourceType": "builtin",
        "publisher": "HivePost",
        "signatureStatus": "builtin",
        "conclusion": "builtin",
    })
}

/// 控制台工具目录中的宿主内置工具视图（与 `CapabilityActionView` 同形）。
pub fn action_views() -> Vec<Value> {
    tool_defs().iter().map(action_view).collect()
}

/// MCP `tools/list` 的宿主内置工具条目。
pub fn mcp_tools() -> Vec<Value> {
    tool_defs()
        .iter()
        .map(|def| {
            json!({
                "name": format!("{HOST_PLUGIN_ID}__{}", def.action_id),
                "description": format!(
                    "{}（宿主内置只读工具；每次调用都需宿主用户在 HivePost 控制台确认后才会执行）",
                    def.purpose
                ),
                "inputSchema": def.input,
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": false
                },
                "_meta": {
                    "hivepost/pluginId": HOST_PLUGIN_ID,
                    "hivepost/actionId": def.action_id,
                    "hivepost/sideEffect": "read",
                    "hivepost/requiresConfirmation": true,
                    "hivepost/sourceType": "builtin"
                }
            })
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostInvocation {
    invocation_id: String,
    action_id: String,
    /// `pending_confirmation` | `approved` | `denied` | `executed` | `failed`
    status: String,
    caller: CapabilityCaller,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    requested_at_ms: u64,
    expires_at_ms: u64,
    input_sha256: String,
    input_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decided_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decision_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    executed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output: Option<Value>,
    #[serde(skip)]
    executing: bool,
}

impl HostInvocation {
    fn view(&self) -> Value {
        let def = find_def(&self.action_id);
        let (title, purpose) = def
            .as_ref()
            .map(|def| (def.title, def.purpose))
            .unwrap_or(("宿主工具", "宿主内置只读工具"));
        let mut map = Map::new();
        map.insert("invocationId".into(), json!(self.invocation_id));
        map.insert("status".into(), json!(self.status));
        map.insert("pluginId".into(), json!(HOST_PLUGIN_ID));
        map.insert("actionId".into(), json!(self.action_id));
        map.insert("title".into(), json!(title));
        map.insert("purpose".into(), json!(purpose));
        map.insert("sideEffect".into(), json!("read"));
        map.insert("requiresConfirmation".into(), json!(true));
        map.insert(
            "caller".into(),
            serde_json::to_value(&self.caller).unwrap_or(Value::Null),
        );
        map.insert(
            "sourceUntrusted".into(),
            json!(self.caller.source.is_untrusted()),
        );
        map.insert("inputSha256".into(), json!(self.input_sha256));
        map.insert("inputBytes".into(), json!(self.input_bytes));
        map.insert("requestedAtMs".into(), json!(self.requested_at_ms));
        map.insert("expiresAtMs".into(), json!(self.expires_at_ms));
        if let Some(value) = &self.reason {
            map.insert("reason".into(), json!(value));
        }
        if let Some(value) = self.decided_at_ms {
            map.insert("decidedAtMs".into(), json!(value));
        }
        if let Some(value) = &self.decided_by {
            map.insert("decidedBy".into(), json!(value));
        }
        if let Some(value) = &self.decision_reason {
            map.insert("decisionReason".into(), json!(value));
        }
        if let Some(value) = self.executed_at_ms {
            map.insert("executedAtMs".into(), json!(value));
        }
        if let Some(value) = &self.failure {
            map.insert("failure".into(), json!(value));
        }
        if let Some(value) = &self.output_sha256 {
            map.insert("outputSha256".into(), json!(value));
        }
        if let Some(value) = self.output_bytes {
            map.insert("outputBytes".into(), json!(value));
        }
        Value::Object(map)
    }

    fn core_view(&self) -> CapabilityInvocationView {
        let def = find_def(&self.action_id);
        let (title, purpose) = def
            .as_ref()
            .map(|def| (def.title.to_string(), def.purpose.to_string()))
            .unwrap_or_else(|| ("宿主工具".to_string(), "宿主内置只读工具".to_string()));
        let status = match self.status.as_str() {
            "pending_confirmation" => CapabilityInvocationStatus::PendingConfirmation,
            "approved" => CapabilityInvocationStatus::Approved,
            "denied" => CapabilityInvocationStatus::Denied,
            "executed" => CapabilityInvocationStatus::Executed,
            _ => CapabilityInvocationStatus::Failed,
        };
        CapabilityInvocationView {
            invocation_id: self.invocation_id.clone(),
            status,
            plugin_id: HOST_PLUGIN_ID.to_string(),
            action_id: self.action_id.clone(),
            title,
            purpose,
            permission: None,
            side_effect: "read".to_string(),
            requires_confirmation: true,
            caller: self.caller.clone(),
            source_untrusted: self.caller.source.is_untrusted(),
            input_sha256: self.input_sha256.clone(),
            input_bytes: self.input_bytes,
            reason: self.reason.clone(),
            requested_at_ms: self.requested_at_ms,
            expires_at_ms: self.expires_at_ms,
            decided_at_ms: self.decided_at_ms,
            decided_by: self.decided_by.clone(),
            decision_reason: self.decision_reason.clone(),
            executed_at_ms: self.executed_at_ms,
            failure: self.failure.clone(),
            output_sha256: self.output_sha256.clone(),
            output_bytes: self.output_bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct HostState {
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    next_seq: u64,
    #[serde(default)]
    invocations: Vec<HostInvocation>,
}

pub struct HostToolRegistry {
    path: PathBuf,
    state: HostState,
}

fn now_ms() -> u64 {
    super::site_backup::now_unix_ms()
}

fn lock_registry(
    registry: &Arc<Mutex<HostToolRegistry>>,
) -> Result<MutexGuard<'_, HostToolRegistry>, HostToolError> {
    registry
        .lock()
        .map_err(|_| HostToolError::new("kernel.unavailable", "宿主工具状态锁不可用"))
}

impl HostToolRegistry {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(STATE_REL);
        let state = match fs::metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() <= MAX_STATE_BYTES => fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<HostState>(&bytes).ok())
                .filter(|state| state.schema == STATE_SCHEMA)
                .unwrap_or_default(),
            _ => HostState::default(),
        };
        Self { path, state }
    }

    fn save(&self) {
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
        let _ = fs::rename(&tmp, &self.path);
    }

    fn find_mut(&mut self, invocation_id: &str) -> Result<&mut HostInvocation, HostToolError> {
        self.state
            .invocations
            .iter_mut()
            .find(|item| item.invocation_id == invocation_id)
            .ok_or_else(|| {
                HostToolError::new(
                    "capability.not-found",
                    format!("宿主工具调用不存在：{invocation_id}"),
                )
            })
    }

    fn prune(&mut self) {
        while self.state.invocations.len() > MAX_INVOCATIONS {
            let Some(index) = self
                .state
                .invocations
                .iter()
                .position(|item| {
                    !matches!(item.status.as_str(), "pending_confirmation" | "approved")
                })
                .or_else(|| {
                    self.state
                        .invocations
                        .iter()
                        .position(|item| item.status == "pending_confirmation")
                })
            else {
                break;
            };
            self.state.invocations.remove(index);
        }
    }
}

pub fn list_views(registry: &Arc<Mutex<HostToolRegistry>>) -> Vec<Value> {
    match registry.lock() {
        Ok(registry) => registry
            .state
            .invocations
            .iter()
            .map(HostInvocation::view)
            .collect(),
        Err(_) => Vec::new(),
    }
}

pub fn detail(
    registry: &Arc<Mutex<HostToolRegistry>>,
    invocation_id: &str,
) -> Result<Value, HostToolError> {
    let mut registry = lock_registry(registry)?;
    let registry = &mut *registry;
    let (view, input, output) = match registry.find_mut(invocation_id) {
        Ok(item) => (item.view(), item.input.clone(), item.output.clone()),
        Err(error) => return Err(error),
    };
    let mut body = json!({ "invocation": view });
    if let Some(input) = input {
        body["input"] = input;
    }
    if let Some(output) = output {
        body["output"] = output;
    }
    Ok(body)
}

/// 登记一次宿主内置工具调用（只写待确认请求与输入，不执行）。
pub fn request(
    registry: &Arc<Mutex<HostToolRegistry>>,
    action_id: &str,
    raw_input: Value,
    caller: CapabilityCaller,
    reason: Option<&str>,
) -> Result<Value, HostToolError> {
    let def = find_def(action_id).ok_or_else(|| {
        HostToolError::new(
            "capability.not-found",
            format!("宿主内置工具不存在：{action_id}"),
        )
    })?;
    let input = if raw_input.is_null() {
        json!({})
    } else {
        raw_input
    };
    let input_bytes = serde_json::to_vec(&input)
        .map_err(|_| HostToolError::new("capability.shape", "工具输入无法序列化"))?;
    if input_bytes.len() > MAX_INPUT_BYTES {
        return Err(HostToolError::new(
            "capability.input-too-large",
            format!(
                "能力调用输入 {} 字节，超过上限 {} 字节（{} KiB）",
                input_bytes.len(),
                MAX_INPUT_BYTES,
                MAX_INPUT_BYTES / 1024
            ),
        ));
    }
    validate_input(&def.input, &input).map_err(|message| {
        HostToolError::new(
            "capability.input-invalid",
            format!("输入不符合宿主工具 {action_id} 的 input schema：{message}"),
        )
    })?;
    let reason = match reason.map(str::trim).filter(|value| !value.is_empty()) {
        Some(raw) if raw.chars().count() > 200 => {
            return Err(HostToolError::new(
                "capability.shape",
                "调用说明不能超过 200 字符",
            ))
        }
        Some(raw) => Some(raw.to_string()),
        None => None,
    };
    let now = now_ms();
    let mut registry = lock_registry(registry)?;
    let registry = &mut *registry;
    registry.state.schema = STATE_SCHEMA;
    registry.state.next_seq = registry.state.next_seq.saturating_add(1);
    let invocation_id = format!("tool-{:06}", registry.state.next_seq);
    let input_sha256 = content_sha256_hex(&input_bytes);
    let input_len = input_bytes.len() as u64;
    let invocation = HostInvocation {
        invocation_id,
        action_id: action_id.to_string(),
        status: "pending_confirmation".to_string(),
        caller,
        reason,
        requested_at_ms: now,
        expires_at_ms: now.saturating_add(DEFAULT_TTL_MS),
        input_sha256,
        input_bytes: input_len,
        decided_at_ms: None,
        decided_by: None,
        decision_reason: None,
        executed_at_ms: None,
        failure: None,
        output_sha256: None,
        output_bytes: None,
        input: Some(input),
        output: None,
        executing: false,
    };
    let view = invocation.view();
    registry.state.invocations.push(invocation);
    registry.prune();
    registry.save();
    Ok(view)
}

/// 控制台决定待确认调用：批准保留输入直到执行，拒绝立即清理输入载荷。
pub fn decide(
    registry: &Arc<Mutex<HostToolRegistry>>,
    invocation_id: &str,
    approve: bool,
    decider: &str,
    note: Option<&str>,
) -> Result<Value, HostToolError> {
    let decider = decider.trim();
    if decider.is_empty() || decider.chars().count() > 64 {
        return Err(HostToolError::new("capability.shape", "决定者非法"));
    }
    let note = match note.map(str::trim).filter(|value| !value.is_empty()) {
        Some(raw) if raw.chars().count() > 200 => {
            return Err(HostToolError::new(
                "capability.shape",
                "决定说明不能超过 200 字符",
            ))
        }
        Some(raw) => Some(raw.to_string()),
        None => None,
    };
    let now = now_ms();
    let mut registry = lock_registry(registry)?;
    let registry = &mut *registry;
    let mut expired = false;
    let view = {
        let invocation = registry.find_mut(invocation_id)?;
        if invocation.status != "pending_confirmation" {
            return Err(HostToolError::new(
                "capability.state",
                format!("能力调用不在待确认状态：{}", invocation.status),
            ));
        }
        if now > invocation.expires_at_ms {
            invocation.status = "denied".to_string();
            invocation.decided_at_ms = Some(now);
            invocation.decided_by = Some(decider.to_string());
            invocation.decision_reason = Some("expired".to_string());
            invocation.input = None;
            expired = true;
        } else if approve {
            invocation.status = "approved".to_string();
            invocation.decided_at_ms = Some(now);
            invocation.decided_by = Some(decider.to_string());
            invocation.decision_reason = note;
        } else {
            invocation.status = "denied".to_string();
            invocation.decided_at_ms = Some(now);
            invocation.decided_by = Some(decider.to_string());
            invocation.decision_reason = Some(note.unwrap_or_else(|| "user-denied".to_string()));
            invocation.input = None;
        }
        invocation.view()
    };
    registry.save();
    if expired {
        return Err(HostToolError::new(
            "capability.expired",
            "能力调用请求已过期",
        ));
    }
    Ok(view)
}

pub struct HostExecutionResult {
    pub view: Value,
    pub core_view: CapabilityInvocationView,
    pub output: Option<Value>,
    pub output_sha256: Option<String>,
    pub output_bytes: Option<u64>,
}

fn auth_error(error: super::auth::AuthError) -> HostToolError {
    HostToolError::new(error.code, error.message)
}

async fn run_tool(
    state: &PlatformWebState,
    action_id: &str,
    input: Value,
) -> Result<Value, HostToolError> {
    match action_id {
        "system-health" => Ok(super::console::collect_site_health(state).await),
        "audit-query" => {
            let prefix = input.get("actionPrefix").and_then(Value::as_str);
            let limit = input
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 50) as u32;
            let before = input.get("beforeId").and_then(Value::as_i64);
            let workspace_id = input.get("workspaceId").and_then(Value::as_str);
            state
                .auth
                .list_instance_audit_scoped(workspace_id, prefix, limit, before)
                .await
                .map_err(auth_error)
        }
        "backup-status" => {
            let limit = input
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 50) as usize;
            Ok(json!({
                "status": super::backup_status::load_backup_status(&state.data_dir),
                "backups": super::site_backup::list_backups(&state.data_dir, limit),
            }))
        }
        "users-list" => state
            .auth
            .list_accounts_unchecked()
            .await
            .map_err(auth_error),
        "context-search" => super::agent_context::tool_search(state, &input)
            .await
            .map_err(|error| HostToolError::new(error.code, error.message)),
        other => Err(HostToolError::new(
            "capability.not-found",
            format!("宿主内置工具不存在：{other}"),
        )),
    }
}

/// 执行已批准的宿主工具调用：先声明执行权防并发重复执行，调用宿主能力，写入输出摘要与结果。
pub async fn execute(
    state: &PlatformWebState,
    invocation_id: &str,
    _executor: &str,
) -> Result<HostExecutionResult, HostToolError> {
    let registry = &state.host_tools;
    let (action_id, input) = {
        let mut guard = lock_registry(registry)?;
        let now = now_ms();
        let mut wrong_status: Option<String> = None;
        let mut expired = false;
        let mut busy = false;
        let mut pair: Option<(String, Value)> = None;
        {
            let invocation = guard.find_mut(invocation_id)?;
            if invocation.status != "approved" {
                wrong_status = Some(invocation.status.clone());
            } else if now > invocation.expires_at_ms {
                invocation.status = "failed".to_string();
                invocation.failure = Some("expired".to_string());
                invocation.executed_at_ms = Some(now);
                invocation.input = None;
                expired = true;
            } else if invocation.executing {
                busy = true;
            } else {
                invocation.executing = true;
                pair = Some((
                    invocation.action_id.clone(),
                    invocation.input.clone().unwrap_or_else(|| json!({})),
                ));
            }
        }
        if let Some(status) = wrong_status {
            return Err(HostToolError::new(
                "capability.state",
                format!("能力调用不在已批准待执行状态：{status}"),
            ));
        }
        if expired {
            guard.save();
            return Err(HostToolError::new(
                "capability.expired",
                "能力调用批准已过期",
            ));
        }
        if busy {
            return Err(HostToolError::new("capability.busy", "能力调用正在执行"));
        }
        pair.unwrap_or_default()
    };
    let outcome = run_tool(state, &action_id, input).await;
    let mut guard = lock_registry(registry)?;
    let now = now_ms();
    match outcome {
        Ok(output) => {
            let bytes = serde_json::to_vec(&output)
                .map_err(|_| HostToolError::new("capability.failed", "工具输出无法序列化"))?;
            let sha = content_sha256_hex(&bytes);
            let (view, core_view) = {
                let invocation = guard.find_mut(invocation_id)?;
                invocation.status = "executed".to_string();
                invocation.executed_at_ms = Some(now);
                invocation.executing = false;
                invocation.input = None;
                invocation.output_sha256 = Some(sha.clone());
                invocation.output_bytes = Some(bytes.len() as u64);
                invocation.output = Some(output.clone());
                (invocation.view(), invocation.core_view())
            };
            guard.save();
            Ok(HostExecutionResult {
                view,
                core_view,
                output: Some(output),
                output_sha256: Some(sha),
                output_bytes: Some(bytes.len() as u64),
            })
        }
        Err(error) => {
            {
                let invocation = guard.find_mut(invocation_id)?;
                invocation.status = "failed".to_string();
                invocation.executed_at_ms = Some(now);
                invocation.executing = false;
                invocation.input = None;
                invocation.failure = Some(error.code.to_string());
            }
            guard.save();
            Err(error)
        }
    }
}

pub fn core_view_of(
    registry: &Arc<Mutex<HostToolRegistry>>,
    invocation_id: &str,
) -> Result<CapabilityInvocationView, HostToolError> {
    let mut guard = lock_registry(registry)?;
    let guard = &mut *guard;
    Ok(guard.find_mut(invocation_id)?.core_view())
}

/// 读取宿主工具调用当前视图（含 output 若已执行），供 MCP 资源读取。
pub fn invocation_with_output(
    registry: &Arc<Mutex<HostToolRegistry>>,
    invocation_id: &str,
) -> Result<(Value, Option<Value>), HostToolError> {
    let mut guard = lock_registry(registry)?;
    let guard = &mut *guard;
    let invocation = guard.find_mut(invocation_id)?;
    Ok((invocation.view(), invocation.output.clone()))
}
