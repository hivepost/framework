//! 模型无关工具能力面（HTTP 控制台 API + MCP 兼容端点）：
//! - `/api/console/capabilities*`：仅实例管理员（`protected_guard` 已强制会话 + CSRF）；
//!   列出插件清单里声明的动作与可用性、登记调用、批准/拒绝/执行与查看输入输出摘要；
//! - `/mcp`：配置 `HIVEPOST_MCP_TOKEN` 后以本地 Bearer 令牌鉴权，提供 JSON-RPC 2.0 / MCP
//!   `initialize` / `tools/list` / `tools/call` / `resources/*`；`tools/call` 只登记待确认调用，
//!   等待控制台人工确认后由宿主执行并把结果返回给调用方；
//! - 工具目录由两部分合并：插件清单 `actions[]`（内核能力调用）与宿主内置只读工具（`host_tools`，
//!   `pluginId = "host"`）；两者共用待确认 / 批准 / 拒绝 / 执行 / 审计链路。
//! - 所有写操作写平台实例审计（只记元信息与摘要，不记输入/输出正文）；插件动作真实执行由内核完成
//!   （输入摘要校验、权限复核、策略复核与 `capability.*` 事实仍由内核记录）。

use super::auth::PlatformSession;
use super::host_tools;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::{json_error, kernel_error_response};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::action::ActionSource;
use hivepost_core::auth::constant_time_eq;
use hivepost_core::capability::{
    CapabilityCaller, CapabilityInvocationRequest, CapabilityInvocationStatus,
};
use hivepost_core::kernel::Kernel;
use hivepost_core::mcp::{self, McpReply};
use hivepost_core::KernelError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// MCP 端点默认等待人工确认的时长（毫秒）；请求头 `x-hivepost-wait-ms` 可覆盖。
const MCP_DEFAULT_WAIT_MS: u64 = 30_000;
const MCP_MAX_WAIT_MS: u64 = 300_000;
const MCP_POLL_INTERVAL_MS: u64 = 80;

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/capabilities", get(capabilities_view))
        .route(
            "/api/console/capabilities/request",
            post(capability_request),
        )
        .route(
            "/api/console/capabilities/invocations/{invocation_id}",
            get(capability_detail),
        )
        .route(
            "/api/console/capabilities/invocations/{invocation_id}/approve",
            post(capability_approve),
        )
        .route(
            "/api/console/capabilities/invocations/{invocation_id}/deny",
            post(capability_deny),
        )
        .route(
            "/api/console/capabilities/invocations/{invocation_id}/execute",
            post(capability_execute),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CapabilityRequestBody {
    plugin_id: String,
    action_id: String,
    #[serde(default)]
    input: Value,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CapabilityDecisionBody {
    #[serde(default)]
    note: Option<String>,
}

fn parse_optional_body<T: serde::de::DeserializeOwned + Default>(
    body: &Bytes,
) -> Result<T, Response> {
    let text = std::str::from_utf8(body).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "capability.shape",
            "请求体不是 UTF-8",
        )
    })?;
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str::<T>(text).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "capability.shape",
            "请求体不是合法 JSON 或含未知字段",
        )
    })
}

fn lock_kernel(state: &PlatformWebState) -> Result<std::sync::MutexGuard<'_, Kernel>, Response> {
    state.kernel.lock().map_err(|_| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "kernel.unavailable",
            "内核状态锁不可用",
        )
    })
}

fn with_kernel<T>(
    state: &PlatformWebState,
    operation: impl FnOnce(&mut Kernel) -> Result<T, KernelError>,
) -> Result<T, Response> {
    let mut kernel = lock_kernel(state)?;
    operation(&mut kernel).map_err(kernel_error_response)
}

async fn audit_capability(
    state: &PlatformWebState,
    actor_id: Option<&str>,
    actor_type: &str,
    action: &str,
    outcome: &str,
    request_id: Option<&str>,
    invocation_id: &str,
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
            Some("capability"),
            Some(invocation_id),
            detail,
        )
        .await;
}

async fn capabilities_view(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let outcome = with_kernel(&state, |kernel| {
        let catalog = kernel.capability_catalog()?;
        let invocations = kernel.list_capability_invocations()?;
        Ok((catalog, invocations))
    });
    match outcome {
        Ok((catalog, invocations)) => {
            let mut actions = serde_json::to_value(&catalog.actions).unwrap_or_else(|_| json!([]));
            if let Some(list) = actions.as_array_mut() {
                list.extend(host_tools::action_views());
            }
            let mut merged = serde_json::to_value(&invocations).unwrap_or_else(|_| json!([]));
            if let Some(list) = merged.as_array_mut() {
                list.extend(host_tools::list_views(&state.host_tools));
                list.sort_by_key(|item| {
                    item.get("requestedAtMs")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                });
            }
            Json(json!({
                "standardVersion": catalog.standard_version,
                "actions": actions,
                "invocations": merged,
                "mcpEnabled": state.mcp_token.is_some(),
                "mcpEndpoint": "/mcp",
            }))
            .into_response()
        }
        Err(response) => response,
    }
}

fn host_error_response(error: host_tools::HostToolError) -> Response {
    let status = match error.code {
        "capability.not-found" => StatusCode::NOT_FOUND,
        "kernel.unavailable" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    json_error(status, error.code, error.message)
}

async fn capability_request(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<CapabilityRequestBody>,
) -> Response {
    let plugin_id = request.plugin_id.trim().to_string();
    let action_id = request.action_id.trim().to_string();
    let caller = CapabilityCaller {
        user_id: session.username.clone(),
        client: "console".to_string(),
        source: ActionSource::User,
    };
    if plugin_id == host_tools::HOST_PLUGIN_ID {
        return match host_tools::request(
            &state.host_tools,
            &action_id,
            request.input,
            caller,
            request.reason.as_deref(),
        ) {
            Ok(view) => {
                let invocation_id = view["invocationId"].as_str().unwrap_or("").to_string();
                audit_capability(
                    &state,
                    Some(&session.account_id),
                    "account",
                    "capability.request",
                    "success",
                    Some(&request_ctx.request_id),
                    &invocation_id,
                    json!({
                        "pluginId": host_tools::HOST_PLUGIN_ID,
                        "actionId": action_id,
                        "source": "console",
                    }),
                )
                .await;
                Json(json!({ "invocation": view })).into_response()
            }
            Err(error) => host_error_response(error),
        };
    }
    let invocation_request = CapabilityInvocationRequest {
        plugin_id: plugin_id.clone(),
        action_id: action_id.clone(),
        input: request.input,
        caller,
        reason: request.reason,
        ttl_ms: None,
    };
    match with_kernel(&state, |kernel| {
        kernel.request_capability(invocation_request)
    }) {
        Ok(invocation) => {
            audit_capability(
                &state,
                Some(&session.account_id),
                "account",
                "capability.request",
                "success",
                Some(&request_ctx.request_id),
                &invocation.invocation_id,
                json!({
                    "pluginId": invocation.plugin_id,
                    "actionId": invocation.action_id,
                    "source": "console",
                }),
            )
            .await;
            Json(json!({ "invocation": invocation })).into_response()
        }
        Err(response) => response,
    }
}

async fn capability_detail(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
    AxumPath(invocation_id): AxumPath<String>,
) -> Response {
    if invocation_id.starts_with("tool-") {
        return match host_tools::detail(&state.host_tools, &invocation_id) {
            Ok(detail) => Json(detail).into_response(),
            Err(error) => host_error_response(error),
        };
    }
    match with_kernel(&state, |kernel| {
        kernel.capability_invocation_detail(&invocation_id)
    }) {
        Ok(detail) => Json(detail).into_response(),
        Err(response) => response,
    }
}

async fn capability_approve(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(invocation_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request: CapabilityDecisionBody = match parse_optional_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    if invocation_id.starts_with("tool-") {
        return match host_tools::decide(
            &state.host_tools,
            &invocation_id,
            true,
            &session.username,
            request.note.as_deref(),
        ) {
            Ok(view) => {
                let action_id = view["actionId"].as_str().unwrap_or("").to_string();
                audit_capability(
                    &state,
                    Some(&session.account_id),
                    "account",
                    "capability.approve",
                    "success",
                    Some(&request_ctx.request_id),
                    &invocation_id,
                    json!({
                        "pluginId": host_tools::HOST_PLUGIN_ID,
                        "actionId": action_id,
                    }),
                )
                .await;
                Json(json!({ "invocation": view })).into_response()
            }
            Err(error) => host_error_response(error),
        };
    }
    match with_kernel(&state, |kernel| {
        kernel.decide_capability_invocation(
            &invocation_id,
            true,
            &session.username,
            request.note.as_deref(),
        )
    }) {
        Ok(invocation) => {
            audit_capability(
                &state,
                Some(&session.account_id),
                "account",
                "capability.approve",
                "success",
                Some(&request_ctx.request_id),
                &invocation.invocation_id,
                json!({
                    "pluginId": invocation.plugin_id,
                    "actionId": invocation.action_id,
                }),
            )
            .await;
            Json(json!({ "invocation": invocation })).into_response()
        }
        Err(response) => response,
    }
}

async fn capability_deny(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(invocation_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request: CapabilityDecisionBody = match parse_optional_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    if invocation_id.starts_with("tool-") {
        return match host_tools::decide(
            &state.host_tools,
            &invocation_id,
            false,
            &session.username,
            request.note.as_deref(),
        ) {
            Ok(view) => {
                let action_id = view["actionId"].as_str().unwrap_or("").to_string();
                audit_capability(
                    &state,
                    Some(&session.account_id),
                    "account",
                    "capability.deny",
                    "success",
                    Some(&request_ctx.request_id),
                    &invocation_id,
                    json!({
                        "pluginId": host_tools::HOST_PLUGIN_ID,
                        "actionId": action_id,
                    }),
                )
                .await;
                Json(json!({ "invocation": view })).into_response()
            }
            Err(error) => host_error_response(error),
        };
    }
    match with_kernel(&state, |kernel| {
        kernel.decide_capability_invocation(
            &invocation_id,
            false,
            &session.username,
            request.note.as_deref(),
        )
    }) {
        Ok(invocation) => {
            audit_capability(
                &state,
                Some(&session.account_id),
                "account",
                "capability.deny",
                "success",
                Some(&request_ctx.request_id),
                &invocation.invocation_id,
                json!({
                    "pluginId": invocation.plugin_id,
                    "actionId": invocation.action_id,
                }),
            )
            .await;
            Json(json!({ "invocation": invocation })).into_response()
        }
        Err(response) => response,
    }
}

async fn capability_execute(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(invocation_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    if let Err(response) = parse_optional_body::<CapabilityDecisionBody>(&body) {
        return response;
    }
    if invocation_id.starts_with("tool-") {
        return match host_tools::execute(&state, &invocation_id, &session.username).await {
            Ok(result) => {
                let action_id = result.core_view.action_id.clone();
                audit_capability(
                    &state,
                    Some(&session.account_id),
                    "account",
                    "capability.execute",
                    "success",
                    Some(&request_ctx.request_id),
                    &invocation_id,
                    json!({
                        "pluginId": host_tools::HOST_PLUGIN_ID,
                        "actionId": action_id,
                    }),
                )
                .await;
                Json(json!({
                    "invocation": result.view,
                    "output": result.output,
                    "outputSha256": result.output_sha256,
                    "outputBytes": result.output_bytes,
                }))
                .into_response()
            }
            Err(error) => host_error_response(error),
        };
    }
    let outcome = with_kernel(&state, |kernel| {
        kernel.execute_capability_invocation(&invocation_id, &session.username)
    });
    match outcome {
        Ok(result) => {
            super::events::publish_plugin_events(
                &state,
                Some(&session.account_id),
                "account",
                Some(&request_ctx.request_id),
                "capability",
                &result.published_events,
            )
            .await;
            audit_capability(
                &state,
                Some(&session.account_id),
                "account",
                "capability.execute",
                "success",
                Some(&request_ctx.request_id),
                &result.invocation.invocation_id,
                json!({
                    "pluginId": result.invocation.plugin_id,
                    "actionId": result.invocation.action_id,
                }),
            )
            .await;
            Json(result).into_response()
        }
        Err(response) => response,
    }
}

fn mcp_result_response(id: Value, result: Value) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .into_response()
}

fn mcp_wait_ms(headers: &HeaderMap) -> u64 {
    headers
        .get("x-hivepost-wait-ms")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map(|value| value.min(MCP_MAX_WAIT_MS))
        .unwrap_or(MCP_DEFAULT_WAIT_MS)
}

/// MCP HTTP 端点（`POST /mcp`，JSON-RPC 2.0 单体消息）。
/// 仅在配置 `HIVEPOST_MCP_TOKEN` 时启用，要求 `Authorization: Bearer <token>`。
pub async fn mcp_endpoint(
    State(state): State<PlatformWebState>,
    Extension(request_ctx): Extension<RequestContext>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(expected) = state.mcp_token.as_deref() else {
        return json_error(
            StatusCode::FORBIDDEN,
            "mcp.disabled",
            "MCP 端点未启用：请设置 HIVEPOST_MCP_TOKEN 后重启服务",
        );
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim();
    if provided.is_empty() || !constant_time_eq(provided, expected) {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "auth.mcp-token",
            "MCP 请求需要有效的 Bearer 令牌（HIVEPOST_MCP_TOKEN）",
        );
    }
    let message: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return Json(mcp::error_response(
                Value::Null,
                -32700,
                "Parse error：请求体不是合法 JSON",
            ))
            .into_response();
        }
    };
    let wait_ms = mcp_wait_ms(&headers);
    let caller = CapabilityCaller {
        user_id: "mcp-client".to_string(),
        client: "mcp".to_string(),
        source: ActionSource::Model,
    };
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if method == "tools/call" {
        if let Some(name) = message.pointer("/params/name").and_then(Value::as_str) {
            if let Some(action_id) = name.strip_prefix("host__") {
                let Some(id) = message.get("id").cloned().filter(|value| !value.is_null()) else {
                    return StatusCode::ACCEPTED.into_response();
                };
                let arguments = message
                    .pointer("/params/arguments")
                    .cloned()
                    .filter(|value| !value.is_null())
                    .unwrap_or_else(|| json!({}));
                return handle_host_mcp_call(
                    &state,
                    &request_ctx,
                    id,
                    action_id,
                    arguments,
                    caller,
                    wait_ms,
                )
                .await;
            }
        }
    }
    if method == "resources/read" {
        if let (Some(uri), Some(id)) = (
            message.pointer("/params/uri").and_then(Value::as_str),
            message.get("id").cloned().filter(|value| !value.is_null()),
        ) {
            if let Some(invocation_id) = uri.strip_prefix("hivepost://invocations/") {
                if invocation_id.starts_with("tool-") {
                    return host_mcp_resource_read(&state, id, uri, invocation_id);
                }
            }
        }
    }
    let mut reply = match lock_kernel(&state) {
        Ok(mut kernel) => mcp::handle_message(&mut kernel, &message, &caller),
        Err(response) => return response,
    };
    if method == "tools/list" {
        if let McpReply::Json(mut value) = reply {
            if let Some(list) = value
                .get_mut("result")
                .and_then(|result| result.get_mut("tools"))
                .and_then(Value::as_array_mut)
            {
                list.extend(host_tools::mcp_tools());
            }
            reply = McpReply::Json(value);
        }
    }
    match reply {
        McpReply::None => StatusCode::ACCEPTED.into_response(),
        McpReply::Json(value) => Json(value).into_response(),
        McpReply::Pending { id, invocation_id } => {
            let invocation = match with_kernel(&state, |kernel| {
                kernel.capability_invocation(&invocation_id)
            }) {
                Ok(invocation) => invocation,
                Err(response) => return response,
            };
            audit_capability(
                &state,
                Some("mcp-client"),
                "mcp",
                "capability.request",
                "success",
                Some(&request_ctx.request_id),
                &invocation.invocation_id,
                json!({
                    "pluginId": invocation.plugin_id,
                    "actionId": invocation.action_id,
                    "source": "mcp",
                }),
            )
            .await;
            wait_for_mcp_invocation(&state, id, invocation_id, wait_ms).await
        }
    }
}

async fn wait_for_mcp_invocation(
    state: &PlatformWebState,
    id: Value,
    invocation_id: String,
    wait_ms: u64,
) -> Response {
    let started = Instant::now();
    loop {
        let invocation =
            match with_kernel(state, |kernel| kernel.capability_invocation(&invocation_id)) {
                Ok(invocation) => invocation,
                Err(_) => {
                    return mcp_result_response(
                        id,
                        mcp::tool_result_error("capability.not-found", "能力调用记录不存在"),
                    );
                }
            };
        match invocation.status {
            CapabilityInvocationStatus::PendingConfirmation => {
                if started.elapsed().as_millis() as u64 >= wait_ms {
                    return mcp_result_response(id, mcp::tool_result_pending(&invocation));
                }
            }
            CapabilityInvocationStatus::Approved => {
                let outcome = match lock_kernel(state) {
                    Ok(mut kernel) => kernel.execute_capability_invocation(&invocation_id, "mcp"),
                    Err(response) => return response,
                };
                match outcome {
                    Ok(result) => {
                        super::events::publish_plugin_events(
                            state,
                            Some("mcp-client"),
                            "mcp",
                            None,
                            "mcp",
                            &result.published_events,
                        )
                        .await;
                        audit_capability(
                            state,
                            Some("mcp-client"),
                            "mcp",
                            "capability.execute",
                            "success",
                            None,
                            &result.invocation.invocation_id,
                            json!({
                                "pluginId": result.invocation.plugin_id,
                                "actionId": result.invocation.action_id,
                                "via": "mcp",
                            }),
                        )
                        .await;
                        return mcp_result_response(
                            id,
                            mcp::tool_result_executed(&result.invocation, result.output),
                        );
                    }
                    Err(error) => {
                        audit_capability(
                            state,
                            Some("mcp-client"),
                            "mcp",
                            "capability.execute",
                            "failure",
                            None,
                            &invocation_id,
                            json!({
                                "pluginId": invocation.plugin_id,
                                "actionId": invocation.action_id,
                                "via": "mcp",
                            }),
                        )
                        .await;
                        return mcp_result_response(id, mcp::tool_result_kernel_error(&error));
                    }
                }
            }
            CapabilityInvocationStatus::Denied => {
                return mcp_result_response(id, mcp::tool_result_denied(&invocation));
            }
            CapabilityInvocationStatus::Executed => {
                let output = with_kernel(state, |kernel| {
                    kernel.read_capability_output(&invocation_id)
                })
                .ok()
                .flatten();
                return mcp_result_response(id, mcp::tool_result_executed(&invocation, output));
            }
            CapabilityInvocationStatus::Failed => {
                return mcp_result_response(id, mcp::tool_result_failed(&invocation));
            }
        }
        tokio::time::sleep(Duration::from_millis(MCP_POLL_INTERVAL_MS)).await;
    }
}

async fn handle_host_mcp_call(
    state: &PlatformWebState,
    request_ctx: &RequestContext,
    id: Value,
    action_id: &str,
    arguments: Value,
    caller: CapabilityCaller,
    wait_ms: u64,
) -> Response {
    let reason = format!("MCP tools/call：host__{action_id}");
    let view = match host_tools::request(
        &state.host_tools,
        action_id,
        arguments,
        caller,
        Some(&reason),
    ) {
        Ok(view) => view,
        Err(error) => {
            if error.code == "capability.not-found" {
                return Json(mcp::error_response(
                    id,
                    -32602,
                    &format!("未知能力工具：host__{action_id}（宿主内置工具不存在）"),
                ))
                .into_response();
            }
            return mcp_result_response(id, mcp::tool_result_error(error.code, &error.message));
        }
    };
    let invocation_id = view["invocationId"].as_str().unwrap_or("").to_string();
    audit_capability(
        state,
        Some("mcp-client"),
        "mcp",
        "capability.request",
        "success",
        Some(&request_ctx.request_id),
        &invocation_id,
        json!({
            "pluginId": host_tools::HOST_PLUGIN_ID,
            "actionId": action_id,
            "source": "mcp",
        }),
    )
    .await;
    wait_for_host_mcp_invocation(state, id, invocation_id, wait_ms).await
}

async fn wait_for_host_mcp_invocation(
    state: &PlatformWebState,
    id: Value,
    invocation_id: String,
    wait_ms: u64,
) -> Response {
    let started = Instant::now();
    loop {
        let core_view = match host_tools::core_view_of(&state.host_tools, &invocation_id) {
            Ok(view) => view,
            Err(_) => {
                return mcp_result_response(
                    id,
                    mcp::tool_result_error("capability.not-found", "能力调用记录不存在"),
                );
            }
        };
        match core_view.status {
            CapabilityInvocationStatus::PendingConfirmation => {
                if started.elapsed().as_millis() as u64 >= wait_ms {
                    return mcp_result_response(id, mcp::tool_result_pending(&core_view));
                }
            }
            CapabilityInvocationStatus::Approved => {
                let action_id = core_view.action_id.clone();
                match host_tools::execute(state, &invocation_id, "mcp").await {
                    Ok(result) => {
                        audit_capability(
                            state,
                            Some("mcp-client"),
                            "mcp",
                            "capability.execute",
                            "success",
                            None,
                            &invocation_id,
                            json!({
                                "pluginId": host_tools::HOST_PLUGIN_ID,
                                "actionId": action_id,
                                "via": "mcp",
                            }),
                        )
                        .await;
                        return mcp_result_response(
                            id,
                            mcp::tool_result_executed(&result.core_view, result.output),
                        );
                    }
                    Err(error) => {
                        audit_capability(
                            state,
                            Some("mcp-client"),
                            "mcp",
                            "capability.execute",
                            "failure",
                            None,
                            &invocation_id,
                            json!({
                                "pluginId": host_tools::HOST_PLUGIN_ID,
                                "actionId": action_id,
                                "via": "mcp",
                            }),
                        )
                        .await;
                        return mcp_result_response(
                            id,
                            mcp::tool_result_error(error.code, &error.message),
                        );
                    }
                }
            }
            CapabilityInvocationStatus::Denied => {
                return mcp_result_response(id, mcp::tool_result_denied(&core_view));
            }
            CapabilityInvocationStatus::Executed => {
                let output = host_tools::invocation_with_output(&state.host_tools, &invocation_id)
                    .ok()
                    .and_then(|(_, output)| output);
                return mcp_result_response(id, mcp::tool_result_executed(&core_view, output));
            }
            CapabilityInvocationStatus::Failed => {
                return mcp_result_response(id, mcp::tool_result_failed(&core_view));
            }
        }
        tokio::time::sleep(Duration::from_millis(MCP_POLL_INTERVAL_MS)).await;
    }
}

fn host_mcp_resource_read(
    state: &PlatformWebState,
    id: Value,
    uri: &str,
    invocation_id: &str,
) -> Response {
    match host_tools::invocation_with_output(&state.host_tools, invocation_id) {
        Ok((view, output)) => {
            let mut body = json!({ "invocation": view });
            if let Some(output) = output {
                body["output"] = output;
            }
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": body.to_string(),
                    }],
                },
            }))
            .into_response()
        }
        Err(error) => Json(mcp::error_response(id, -32602, &error.message)).into_response(),
    }
}
