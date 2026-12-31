//! 平台工作区 API：复用内核的保险柜/记录/版本/资产/事实与插件能力，
//! 每个请求都要求平台会话已绑定工作区成员关系（安装向导创建的普通工作区 `ws_<hex>`
//! 或既有 `ws_default`）；写入要求编辑及以上角色，并记录平台审计事件（actor/workspace/action/outcome/requestId）。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::action::{ActionRequest, ActionSource, ActorContext};
use hivepost_core::kernel::Kernel;
use hivepost_core::manifest::PermissionTier;
use hivepost_core::KernelError;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub fn routes() -> Router<PlatformWebState> {
    let routes = Router::new()
        .route("/api/state", get(get_state))
        .route("/api/facts", get(get_facts))
        .route("/api/vault/create", post(vault_create))
        .route("/api/vault/unlock", post(vault_unlock))
        .route("/api/vault/lock", post(vault_lock))
        .route("/api/plugins/install", post(plugin_install))
        .route("/api/plugins/{plugin_id}/enable", post(plugin_enable))
        .route("/api/plugins/{plugin_id}/disable", post(plugin_disable))
        .route("/api/plugins/{plugin_id}/uninstall", post(plugin_uninstall))
        .route(
            "/api/plugins/{plugin_id}/permissions/{permission}/grant",
            post(plugin_grant),
        )
        .route(
            "/api/plugins/{plugin_id}/permissions/{permission}/revoke",
            post(plugin_revoke),
        )
        .route(
            "/api/plugins/{plugin_id}/permissions/{permission}/deny",
            post(plugin_deny),
        )
        .route(
            "/api/plugins/{plugin_id}/permissions/{permission}/request",
            post(plugin_request_permission),
        )
        .route("/api/plugins/{plugin_id}/open", post(plugin_open))
        .route("/api/plugins/{plugin_id}/app/run", post(plugin_app_run))
        .route(
            "/api/plugins/{plugin_id}/engine/run",
            post(plugin_engine_run),
        )
        .route("/api/actions", get(list_actions))
        .route("/api/actions/request", post(action_request))
        .route("/api/actions/{action_id}/approve", post(action_approve))
        .route("/api/actions/{action_id}/deny", post(action_deny))
        .route("/api/actions/{action_id}/complete", post(action_complete))
        .route("/api/actions/{action_id}/execute", post(action_execute));
    match crate::ext::product().workspace_routes() {
        Some(extra) => routes.merge(extra),
        None => routes,
    }
}

// -------------------- helpers --------------------

pub fn json_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": message.into(), "code": code })),
    )
        .into_response()
}

pub fn workspace_access(session: &PlatformSession, write: bool) -> Result<String, Response> {
    let Some(workspace_id) = session.workspace_id.as_deref() else {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "workspace.forbidden",
            "当前账号未加入可访问的工作区",
        ));
    };
    let Some(role) = session.workspace_role.as_deref() else {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "workspace.forbidden",
            "当前账号没有工作区成员角色",
        ));
    };
    if write
        && !matches!(
            role,
            "workspace_owner" | "workspace_admin" | "workspace_editor"
        )
    {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            "workspace.forbidden",
            "当前工作区角色无写入权限",
        ));
    }
    Ok(workspace_id.to_string())
}

pub fn kernel_error_response(error: KernelError) -> Response {
    let status = if error.code() == Some("auth.rate-limited") {
        StatusCode::TOO_MANY_REQUESTS
    } else if error.code() == Some("event.plugin-not-found") {
        StatusCode::NOT_FOUND
    } else if matches!(
        error.code(),
        Some("sync.relay.storage") | Some("sync.outbox.storage") | Some("platform.unavailable")
    ) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        match &error {
            KernelError::Validation(_) | KernelError::Coded { .. } => StatusCode::BAD_REQUEST,
            KernelError::Conflict(_) | KernelError::NotAllowed(_) => StatusCode::CONFLICT,
            KernelError::NotFound(_) => StatusCode::NOT_FOUND,
            KernelError::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            KernelError::Forbidden(_) => StatusCode::FORBIDDEN,
            KernelError::Io(_) | KernelError::Json(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    };
    let internal = matches!(error, KernelError::Io(_) | KernelError::Json(_));
    let code = if internal {
        Some("internal.error")
    } else {
        error.code().or(match &error {
            KernelError::Unauthenticated(_) => Some("auth.invalid-credentials"),
            KernelError::Forbidden(_) => Some("auth.forbidden"),
            _ => None,
        })
    };
    let message = if internal {
        // 不向客户端暴露文件系统路径、序列化细节或堆栈。
        "内部错误，请稍后重试".to_string()
    } else {
        match error {
            KernelError::Validation(m)
            | KernelError::Conflict(m)
            | KernelError::NotFound(m)
            | KernelError::NotAllowed(m)
            | KernelError::Unauthenticated(m)
            | KernelError::Forbidden(m)
            | KernelError::Coded { message: m, .. } => m,
            KernelError::Io(_) | KernelError::Json(_) => unreachable!("handled above"),
        }
    };
    let mut body = json!({ "error": message });
    if let Some(code) = code {
        body["code"] = json!(code);
    }
    (status, Json(body)).into_response()
}

pub fn with_kernel<T>(
    state: &PlatformWebState,
    operation: impl FnOnce(&mut Kernel) -> Result<T, KernelError>,
) -> Result<T, Response> {
    let mut kernel = state.kernel.lock().map_err(|_| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "kernel.unavailable",
            "内核状态锁不可用",
        )
    })?;
    operation(&mut kernel).map_err(kernel_error_response)
}

pub fn state_value(kernel: &Kernel, workspace_id: &str) -> Result<Value, KernelError> {
    let mut value = serde_json::to_value(kernel.state()?)?;
    if let Some(object) = value.as_object_mut() {
        object.insert("workspaceId".to_string(), json!(workspace_id));
    }
    Ok(value)
}

pub fn parse_body<T: DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    serde_json::from_slice::<T>(body).map_err(|error| {
        json_error(
            StatusCode::BAD_REQUEST,
            "workspace.shape",
            format!("请求体不是合法 JSON 或含未知/缺失字段：{error}"),
        )
    })
}

fn parse_optional_body<T: DeserializeOwned + Default>(body: &Bytes) -> Result<T, Response> {
    let text = std::str::from_utf8(body)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "action.shape", "请求体不是 UTF-8"))?;
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str::<T>(text).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "action.shape",
            "请求体不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

pub async fn audit_workspace(
    state: &PlatformWebState,
    session: &PlatformSession,
    workspace_id: &str,
    request_ctx: &RequestContext,
    action: &str,
    target_type: &str,
    target_id: &str,
    detail: Value,
) {
    state
        .auth
        .record_workspace_audit(
            workspace_id,
            &session.account_id,
            action,
            "success",
            &request_ctx.request_id,
            Some(target_type),
            Some(target_id),
            detail,
        )
        .await;
}

// -------------------- request DTOs --------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultInitRequest {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallRequest {
    #[serde(rename = "sourceId")]
    source_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppRunRequest {
    input: String,
    #[serde(default, rename = "contextPassword")]
    context_password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EngineRunRequest {
    #[serde(default)]
    label: Option<String>,
    input: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct GrantRequest {
    #[serde(default)]
    tier: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RequestPermissionRequest {
    #[serde(default, rename = "initiatedBy")]
    initiated_by: Option<String>,
}

#[derive(Deserialize, Default)]
struct FactsQuery {
    #[serde(default)]
    search: Option<String>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    page: Option<u32>,
    #[serde(default, rename = "pageSize")]
    page_size: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionRequestApi {
    plugin_id: String,
    kind: String,
    intent: String,
    target: String,
    #[serde(default)]
    payload_sha256: Option<String>,
    #[serde(default)]
    ttl_ms: Option<u64>,
    #[serde(default)]
    agent_run_id: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionNoteRequest {
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionCompleteRequest {
    success: bool,
    #[serde(default)]
    error_code: Option<String>,
}

// -------------------- facts / state --------------------

fn query_facts_page(
    facts: &[hivepost_core::event_log::Fact],
    search: &str,
    kind: &str,
    page: u32,
    page_size: u32,
) -> Value {
    let query = search.trim().to_lowercase();
    let kind = kind.trim();
    let mut types: BTreeSet<String> = BTreeSet::new();
    let mut filtered = Vec::new();
    for fact in facts {
        types.insert(fact.kind.clone());
        if !kind.is_empty() && fact.kind != kind {
            continue;
        }
        if !query.is_empty() {
            let payload = serde_json::to_string(&fact.payload).unwrap_or_default();
            let haystack =
                format!("{} #{} {} {}", fact.kind, fact.seq, fact.actor, payload).to_lowercase();
            if !haystack.contains(&query) {
                continue;
            }
        }
        filtered.push(fact);
    }
    let page_size = page_size.clamp(1, 100);
    let filtered_total = filtered.len();
    let total_pages = if filtered_total == 0 {
        1
    } else {
        (filtered_total as u32).div_ceil(page_size)
    };
    let page = page.max(1).min(total_pages);
    let start = ((page - 1) * page_size) as usize;
    let items: Vec<_> = filtered
        .iter()
        .rev()
        .skip(start)
        .take(page_size as usize)
        .cloned()
        .collect();
    json!({
        "facts": items,
        "total": facts.len(),
        "filtered": filtered_total,
        "page": page,
        "pageSize": page_size,
        "totalPages": total_pages,
        "types": types.into_iter().collect::<Vec<_>>(),
    })
}

async fn get_facts(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Query(query): Query<FactsQuery>,
) -> Response {
    let workspace_id = match workspace_access(&session, false) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let facts = match with_kernel(&state, |kernel| {
        let view = state_value(kernel, &workspace_id)?;
        Ok(view["facts"].clone())
    }) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let facts_vec: Vec<hivepost_core::event_log::Fact> = match serde_json::from_value(facts) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "facts.shape",
                "事实日志读取失败",
            )
        }
    };
    Json(query_facts_page(
        &facts_vec,
        query.search.as_deref().unwrap_or(""),
        query.kind.as_deref().unwrap_or(""),
        query.page.unwrap_or(1),
        query.page_size.unwrap_or(25),
    ))
    .into_response()
}

async fn get_state(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let workspace_id = match workspace_access(&session, false) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match with_kernel(&state, |kernel| state_value(kernel, &workspace_id)) {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

// -------------------- vault --------------------

async fn vault_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<VaultInitRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        let result = kernel.vault_initialize(&request.password)?;
        let view = state_value(kernel, &workspace_id)?;
        Ok((result, view))
    });
    match outcome {
        Ok((result, view)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "vault.initialize",
                "vault",
                &workspace_id,
                json!({}),
            )
            .await;
            Json(json!({ "result": result, "state": view })).into_response()
        }
        Err(response) => response,
    }
}

async fn vault_unlock(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<VaultInitRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        let unlocked = kernel.vault_unlock(&request.password)?;
        let view = state_value(kernel, &workspace_id)?;
        Ok((unlocked, view))
    });
    match outcome {
        Ok((unlocked, view)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "vault.unlock",
                "vault",
                &workspace_id,
                json!({}),
            )
            .await;
            Json(json!({
                "result": { "unlocked": true, "via": unlocked.via },
                "state": view,
            }))
            .into_response()
        }
        Err(response) => response,
    }
}

async fn vault_lock(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        let _ = kernel.vault_lock();
        state_value(kernel, &workspace_id)
    });
    match outcome {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "vault.lock",
                "vault",
                &workspace_id,
                json!({}),
            )
            .await;
            Json(json!({ "locked": true, "state": view })).into_response()
        }
        Err(response) => response,
    }
}

// -------------------- plugins --------------------

async fn plugin_install(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<InstallRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        kernel.install(&request.source_id)?;
        state_value(kernel, &workspace_id)
    });
    match outcome {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.install",
                "plugin",
                &request.source_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_enable(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        kernel.enable(&plugin_id)?;
        state_value(kernel, &workspace_id)
    });
    match outcome {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.enable",
                "plugin",
                &plugin_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_disable(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        kernel.disable(&plugin_id, "user")?;
        state_value(kernel, &workspace_id)
    });
    match outcome {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.disable",
                "plugin",
                &plugin_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_uninstall(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    // 卸载即撤销该插件在所有工作区的启用/授权（重装后必须由各工作区重新启用授权）；内核 keeps 数据保留不变。
    if let Err(error) = state
        .e2ee
        .clear_workspace_plugins_for_plugin(
            &plugin_id,
            &session.account_id,
            &request_ctx.request_id,
        )
        .await
    {
        let status = match error.code {
            "workspace.plugin" => StatusCode::BAD_REQUEST,
            "platform.unavailable" => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        return json_error(status, error.code, error.message);
    }
    let outcome = with_kernel(&state, |kernel| {
        kernel.uninstall(&plugin_id)?;
        state_value(kernel, &workspace_id)
    });
    match outcome {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.uninstall",
                "plugin",
                &plugin_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_grant(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((plugin_id, permission)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let request: GrantRequest = match parse_optional_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let tier = match request
        .tier
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => None,
        Some(text) => match PermissionTier::parse(text) {
            Some(tier) => Some(tier),
            None => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "action.shape",
                    "tier 只能是 permanent 或 once",
                )
            }
        },
    };
    let outcome = with_kernel(&state, |kernel| {
        kernel.grant_with_tier(&plugin_id, &permission, tier)?;
        state_value(kernel, &workspace_id)
    });
    match outcome {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.permission.grant",
                "plugin",
                &plugin_id,
                json!({"permission": permission}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_revoke(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((plugin_id, permission)): AxumPath<(String, String)>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        kernel.revoke(&plugin_id, &permission)?;
        state_value(kernel, &workspace_id)
    });
    match outcome {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.permission.revoke",
                "plugin",
                &plugin_id,
                json!({"permission": permission}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_deny(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((plugin_id, permission)): AxumPath<(String, String)>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        kernel.deny(&plugin_id, &permission)?;
        state_value(kernel, &workspace_id)
    });
    match outcome {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.permission.deny",
                "plugin",
                &plugin_id,
                json!({"permission": permission}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_request_permission(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((plugin_id, permission)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let request: RequestPermissionRequest = match parse_optional_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let initiated_by = request.initiated_by.unwrap_or_else(|| "plugin".to_string());
    let outcome = with_kernel(&state, |kernel| {
        let result = kernel.request_permission(&plugin_id, &permission, &initiated_by)?;
        let view = state_value(kernel, &workspace_id)?;
        Ok((result, view))
    });
    match outcome {
        Ok((result, view)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.permission.request",
                "plugin",
                &plugin_id,
                json!({"permission": permission}),
            )
            .await;
            Json(json!({ "result": result, "state": view })).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_open(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    match with_kernel(&state, |kernel| kernel.open_panel_for_host(&plugin_id)) {
        Ok(response) => Json(response).into_response(),
        Err(response) => response,
    }
}

async fn plugin_app_run(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(plugin_id): AxumPath<String>,
    Json(request): Json<AppRunRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let username = session.username.clone();
    let outcome = with_kernel(&state, |kernel| {
        let result = match request.context_password.as_deref() {
            Some(password) => crate::ext::product().run_app_with_context(
                kernel,
                &plugin_id,
                &request.input,
                password,
                &username,
            )?,
            None => kernel.run_app_as_user(&plugin_id, &request.input, &username)?,
        };
        let state_value = state_value(kernel, &workspace_id)?;
        Ok((result, state_value))
    });
    match outcome {
        Ok((result, view)) => {
            super::events::publish_plugin_events(
                &state,
                Some(&session.account_id),
                "account",
                Some(&request_ctx.request_id),
                "workspace",
                &result.published_events,
            )
            .await;
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.app.run",
                "plugin",
                &plugin_id,
                json!({}),
            )
            .await;
            Json(json!({ "result": result, "state": view })).into_response()
        }
        Err(response) => response,
    }
}

async fn plugin_engine_run(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(plugin_id): AxumPath<String>,
    Json(request): Json<EngineRunRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let label = request.label.unwrap_or_else(|| "input.txt".to_string());
    let outcome = with_kernel(&state, |kernel| {
        let result = kernel.run_engine(&plugin_id, &label, &request.input)?;
        let view = state_value(kernel, &workspace_id)?;
        Ok((result, view))
    });
    match outcome {
        Ok((result, view)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "plugin.engine.run",
                "plugin",
                &plugin_id,
                json!({}),
            )
            .await;
            Json(json!({ "result": result, "state": view })).into_response()
        }
        Err(response) => response,
    }
}

// -------------------- actions --------------------

async fn list_actions(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    let outcome = with_kernel(&state, |kernel| {
        let status = kernel.action_gate_status()?;
        let actions = kernel.list_actions()?;
        Ok((status, actions))
    });
    match outcome {
        Ok((status, actions)) => {
            Json(json!({ "status": status, "actions": actions })).into_response()
        }
        Err(response) => response,
    }
}

async fn action_request(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let request: ActionRequestApi = match parse_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let actor = action_actor(
        &session.username,
        &request.plugin_id,
        request.agent_run_id.as_deref(),
    );
    let action_request = ActionRequest {
        actor,
        plugin_id: request.plugin_id.clone(),
        kind: request.kind,
        intent: request.intent,
        target: request.target,
        payload_sha256: request.payload_sha256,
        ttl_ms: request.ttl_ms,
    };
    let outcome = with_kernel(&state, |kernel| {
        let action = kernel.request_action(action_request)?;
        let gate = kernel.action_gate_status()?;
        Ok((action, gate))
    });
    match outcome {
        Ok((action, gate)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "action.request",
                "action",
                &action.action_id,
                json!({"pluginId": request.plugin_id, "kind": action.kind}),
            )
            .await;
            Json(json!({ "status": gate, "action": action })).into_response()
        }
        Err(response) => response,
    }
}

async fn action_approve(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(action_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let request: ActionNoteRequest = match parse_optional_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let username = session.username.clone();
    let outcome = with_kernel(&state, |kernel| {
        let action = kernel.decide_action(&action_id, true, &username, request.note.as_deref())?;
        let status = kernel.action_gate_status()?;
        Ok((status, action))
    });
    match outcome {
        Ok((status, action)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "action.approve",
                "action",
                &action_id,
                json!({}),
            )
            .await;
            Json(json!({ "status": status, "action": action })).into_response()
        }
        Err(response) => response,
    }
}

async fn action_deny(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(action_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let request: ActionNoteRequest = match parse_optional_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let username = session.username.clone();
    let outcome = with_kernel(&state, |kernel| {
        let action = kernel.decide_action(&action_id, false, &username, request.note.as_deref())?;
        let status = kernel.action_gate_status()?;
        Ok((status, action))
    });
    match outcome {
        Ok((status, action)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "action.deny",
                "action",
                &action_id,
                json!({}),
            )
            .await;
            Json(json!({ "status": status, "action": action })).into_response()
        }
        Err(response) => response,
    }
}

async fn action_complete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(action_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let request: ActionCompleteRequest = match parse_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let outcome = with_kernel(&state, |kernel| {
        let action =
            kernel.complete_action(&action_id, request.success, request.error_code.as_deref())?;
        let status = kernel.action_gate_status()?;
        Ok((status, action))
    });
    match outcome {
        Ok((status, action)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "action.complete",
                "action",
                &action_id,
                json!({"success": request.success}),
            )
            .await;
            Json(json!({ "status": status, "action": action })).into_response()
        }
        Err(response) => response,
    }
}

async fn action_execute(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(action_id): AxumPath<String>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let username = session.username.clone();
    let outcome = with_kernel(&state, |kernel| {
        let action = kernel.execute_action_reference(&action_id, &username)?;
        let status = kernel.action_gate_status()?;
        Ok((status, action))
    });
    match outcome {
        Ok((status, action)) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "action.execute",
                "action",
                &action_id,
                json!({}),
            )
            .await;
            Json(json!({ "status": status, "action": action })).into_response()
        }
        Err(response) => response,
    }
}

fn action_actor(username: &str, plugin_id: &str, agent_run_id: Option<&str>) -> ActorContext {
    let user = {
        let raw = username.trim();
        if raw.is_empty() {
            "local"
        } else {
            raw
        }
    };
    let run = agent_run_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("host-console")
        .to_string();
    ActorContext {
        user_id: user.to_string(),
        agent_run_id: run.clone(),
        plugin_id: plugin_id.to_string(),
        source: ActionSource::Plugin,
        delegation_chain: vec![user.to_string(), run],
    }
}
