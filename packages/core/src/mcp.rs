//! MCP（Model Context Protocol）适配器（ADR 0073 / P1-C）：
//! - 只把插件清单里**已声明且当前可用**的能力动作暴露为工具（不暴露宿主管理接口或未声明能力）；
//! - `tools/call` 只登记待确认调用，绝不直接执行；宿主用户在控制台确认后由宿主执行并返回结果；
//! - 传输无关：`handle_message` 处理 JSON-RPC 2.0 消息，HTTP 端点 `/mcp` 负责等待确认；
//! - 资源 `hivepost://invocations/{invocationId}` 可读取调用状态与已执行输出；
//! - 不绑定任何模型厂商；调用一律按 `source=model` 不可信来源记录并进入同一套事实审计。

use crate::capability::{
    CapabilityCaller, CapabilityInvocationRequest, CapabilityInvocationStatus,
    CapabilityInvocationView,
};
use crate::error::KernelError;
use crate::kernel::Kernel;
use serde_json::{json, Map, Value};

pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

#[derive(Debug, Clone)]
pub enum McpReply {
    /// JSON-RPC 通知（无 id）：无需响应体。
    None,
    /// 直接返回的 JSON-RPC 响应。
    Json(Value),
    /// `tools/call` 已登记待确认调用：传输层等待宿主确认 / 执行后再补全响应。
    Pending { id: Value, invocation_id: String },
}

pub fn tool_name(plugin_id: &str, action_id: &str) -> String {
    format!("{plugin_id}__{action_id}")
}

fn parse_tool_name(name: &str) -> Option<(&str, &str)> {
    let (plugin_id, action_id) = name.split_once("__")?;
    if plugin_id.is_empty() || action_id.is_empty() {
        return None;
    }
    Some((plugin_id, action_id))
}

pub fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

fn result_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// 待确认工具结果：调用已登记但尚未执行，明确告知需宿主确认与后续读取方式。
pub fn tool_result_pending(invocation: &CapabilityInvocationView) -> Value {
    let body = json!({
        "status": "pending_confirmation",
        "invocationId": invocation.invocation_id,
        "pluginId": invocation.plugin_id,
        "actionId": invocation.action_id,
        "title": invocation.title,
        "sideEffect": invocation.side_effect,
        "requiresConfirmation": true,
        "expiresAtMs": invocation.expires_at_ms,
        "message": "调用已登记，等待宿主用户在 HivePost 控制台确认；确认后本次调用会自动执行并返回结果，稍后也可读取 hivepost://invocations/<invocationId>",
    });
    tool_result_json(body, false)
}

/// 已执行工具结果：返回动作输出（若读取为 None，仍返回状态与摘要）。
pub fn tool_result_executed(invocation: &CapabilityInvocationView, output: Option<Value>) -> Value {
    let mut body = json!({
        "status": "executed",
        "invocationId": invocation.invocation_id,
        "pluginId": invocation.plugin_id,
        "actionId": invocation.action_id,
        "outputSha256": invocation.output_sha256,
        "outputBytes": invocation.output_bytes,
    });
    if let Some(output) = output {
        body["output"] = output;
    }
    tool_result_json(body, false)
}

pub fn tool_result_denied(invocation: &CapabilityInvocationView) -> Value {
    let reason = invocation.decision_reason.as_deref().unwrap_or("denied");
    tool_result_error(
        "capability.denied",
        &format!(
            "宿主用户未批准能力调用 {}（{}）",
            invocation.invocation_id, reason
        ),
    )
}

pub fn tool_result_failed(invocation: &CapabilityInvocationView) -> Value {
    let code = invocation.failure.as_deref().unwrap_or("capability.failed");
    tool_result_error(
        code,
        &format!(
            "能力动作执行失败：{}（{}）",
            invocation.action_id, invocation.invocation_id
        ),
    )
}

/// 把内核错误转成工具错误结果：剥掉 Display 里的 `code: ` 前缀，避免错误码重复。
pub fn tool_result_kernel_error(err: &KernelError) -> Value {
    let code = err.code().unwrap_or("capability.failed");
    let raw = err.to_string();
    let prefix = format!("{code}: ");
    let message = raw.strip_prefix(&prefix).unwrap_or(&raw);
    tool_result_error(code, message)
}

pub fn tool_result_error(code: &str, message: &str) -> Value {
    let body = json!({
        "status": "error",
        "code": code,
        "message": message,
    });
    let mut result = tool_result_json(body, true);
    result["content"][0]["text"] = json!(format!("{code}: {message}"));
    result
}

fn tool_result_json(body: Value, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": body.to_string() }],
        "structuredContent": body,
        "isError": is_error,
    })
}

fn mcp_tools(kernel: &Kernel) -> Result<Vec<Value>, KernelError> {
    let catalog = kernel.capability_catalog()?;
    let mut tools = Vec::new();
    for action in catalog.actions.into_iter().filter(|item| item.available) {
        let name = tool_name(&action.plugin_id, &action.action_id);
        let permission_line = action
            .permission
            .as_deref()
            .map(|permission| format!("需要权限 {permission}"))
            .unwrap_or_else(|| "无需额外声明权限".to_string());
        let description = format!(
            "{} 插件：{}（{}）v{}；副作用：{}；{}；每次调用都需宿主用户确认后才会执行；当前验收结论：{}。来源类型：{}。",
            action.purpose,
            action.plugin_name,
            action.plugin_id,
            action.plugin_version,
            action.side_effect,
            permission_line,
            action.conclusion,
            action.source_type,
        );
        let mut annotations = Map::new();
        annotations.insert(
            "readOnlyHint".to_string(),
            json!(action.side_effect == "read"),
        );
        annotations.insert(
            "destructiveHint".to_string(),
            json!(matches!(
                action.side_effect.as_str(),
                "local-write" | "payment"
            )),
        );
        annotations.insert(
            "openWorldHint".to_string(),
            json!(action.side_effect == "external"),
        );
        tools.push(json!({
            "name": name,
            "description": description,
            "inputSchema": action.input,
            "annotations": Value::Object(annotations),
            "_meta": {
                "hivepost/pluginId": action.plugin_id,
                "hivepost/actionId": action.action_id,
                "hivepost/sideEffect": action.side_effect,
                "hivepost/permission": action.permission,
                "hivepost/requiresConfirmation": true,
                "hivepost/sourceType": action.source_type,
                "hivepost/conclusion": action.conclusion,
            },
        }));
    }
    Ok(tools)
}

/// 处理一条 JSON-RPC 2.0 / MCP 消息。`tools/call` 成功登记后返回 `McpReply::Pending`，
/// 由传输层（`/mcp` HTTP 端点）等待宿主确认、执行并补全响应。
pub fn handle_message(kernel: &mut Kernel, message: &Value, caller: &CapabilityCaller) -> McpReply {
    let Some(obj) = message.as_object() else {
        return McpReply::Json(error_response(
            Value::Null,
            -32600,
            "Invalid Request：只接受单个 JSON-RPC 对象（不支持批量数组）",
        ));
    };
    let id = obj.get("id").cloned();
    let is_notification = matches!(&id, None | Some(Value::Null));
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        if is_notification {
            return McpReply::None;
        }
        return McpReply::Json(error_response(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request：缺少 method",
        ));
    };
    if is_notification || method.starts_with("notifications/") {
        return McpReply::None;
    }
    let id = id.unwrap_or(Value::Null);
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let version = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            McpReply::Json(result_response(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false }, "resources": {} },
                    "serverInfo": { "name": "hivepost", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "HivePost 只暴露插件清单里已声明且当前可用的能力动作；每次调用都需宿主用户在控制台确认后才会执行。",
                }),
            ))
        }
        "ping" => McpReply::Json(result_response(id, json!({}))),
        "tools/list" => match mcp_tools(kernel) {
            Ok(tools) => McpReply::Json(result_response(id, json!({ "tools": tools }))),
            Err(e) => McpReply::Json(error_response(id, -32603, &e.to_string())),
        },
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return McpReply::Json(error_response(id, -32602, "Invalid params：缺少 name"));
            };
            let Some((plugin_id, action_id)) = parse_tool_name(name) else {
                return McpReply::Json(error_response(
                    id,
                    -32602,
                    &format!("未知能力工具：{name}（工具名形如 <pluginId>__<actionId>）"),
                ));
            };
            let catalog = match kernel.capability_catalog() {
                Ok(catalog) => catalog,
                Err(e) => return McpReply::Json(error_response(id, -32603, &e.to_string())),
            };
            let declared = catalog
                .actions
                .iter()
                .any(|item| item.plugin_id == plugin_id && item.action_id == action_id);
            if !declared {
                return McpReply::Json(error_response(
                    id,
                    -32602,
                    &format!(
                        "未知能力工具：{name}（MCP 适配器只暴露插件清单 actions[] 里已声明的动作）"
                    ),
                ));
            }
            let arguments = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(value) => value.clone(),
            };
            let request = CapabilityInvocationRequest {
                plugin_id: plugin_id.to_string(),
                action_id: action_id.to_string(),
                input: arguments,
                caller: caller.clone(),
                reason: Some(format!("MCP tools/call：{name}")),
                ttl_ms: None,
            };
            match kernel.request_capability(request) {
                Ok(invocation) => McpReply::Pending {
                    id,
                    invocation_id: invocation.invocation_id,
                },
                Err(e) => McpReply::Json(result_response(id, tool_result_kernel_error(&e))),
            }
        }
        "resources/list" => McpReply::Json(result_response(id, json!({ "resources": [] }))),
        "resources/templates/list" => McpReply::Json(result_response(
            id,
            json!({
                "resourceTemplates": [{
                    "uriTemplate": "hivepost://invocations/{invocationId}",
                    "name": "capability-invocation",
                    "description": "读取能力调用状态与已执行输出（JSON）",
                    "mimeType": "application/json",
                }],
            }),
        )),
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return McpReply::Json(error_response(id, -32602, "Invalid params：缺少 uri"));
            };
            let Some(invocation_id) = uri.strip_prefix("hivepost://invocations/") else {
                return McpReply::Json(error_response(
                    id,
                    -32602,
                    &format!("不支持的资源 URI：{uri}"),
                ));
            };
            if invocation_id.is_empty() || invocation_id.contains('/') {
                return McpReply::Json(error_response(
                    id,
                    -32602,
                    &format!("能力调用 id 非法：{invocation_id}"),
                ));
            }
            match kernel.capability_invocation(invocation_id) {
                Ok(invocation) => {
                    let output = if invocation.status == CapabilityInvocationStatus::Executed {
                        kernel.read_capability_output(invocation_id).ok().flatten()
                    } else {
                        None
                    };
                    let mut body = json!({ "invocation": invocation });
                    if let Some(output) = output {
                        body["output"] = output;
                    }
                    McpReply::Json(result_response(
                        id,
                        json!({
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": body.to_string(),
                            }],
                        }),
                    ))
                }
                Err(e) => McpReply::Json(error_response(id, -32602, &e.to_string())),
            }
        }
        other => McpReply::Json(error_response(
            id,
            -32601,
            &format!("Method not found：{other}"),
        )),
    }
}
