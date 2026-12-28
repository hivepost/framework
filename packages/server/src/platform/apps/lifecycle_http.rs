//! S2-D 生命周期 HTTP 路由（ADR 0109 §7.2/§7.3）：
//!
//! - 实例管理员（平台会话 + CSRF + instance_admin）：`/api/platform/admin/apps*`
//!   （列表/详情/全局启停/卸载保留；不含安装/升级/应用数据）；
//! - 工作区治理（平台会话 + CSRF + 工作区 active 成员/角色）：`/api/workspaces/{id}/apps*`
//!   （列表/启用/重同意/禁用/导出/删除本工作区数据）。

use super::super::auth::PlatformSession;
use super::super::logging::RequestContext;
use super::super::web::PlatformWebState;
use super::super::PlatformError;
use super::http::platform_error_response;
use super::lifecycle::{
    delete_workspace_app_data, export_workspace_app, get_app_detail, list_apps,
    list_workspace_apps, set_global_disabled, set_workspace_app, uninstall_app_retained,
    WorkspaceAppUpdate,
};
use super::manifest::{app_err, parse_strict_json_bytes};
use axum::body::{to_bytes, Body};
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

const MAX_LIFECYCLE_BODY_BYTES: usize = 64 * 1024;

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/platform/admin/apps", get(admin_list_apps))
        .route("/api/platform/admin/apps/{app_id}", get(admin_get_app))
        .route(
            "/api/platform/admin/apps/{app_id}/disable",
            post(admin_disable_app),
        )
        .route(
            "/api/platform/admin/apps/{app_id}/uninstall",
            post(admin_uninstall_app),
        )
        .route(
            "/api/workspaces/{workspace_id}/apps",
            get(list_apps_in_workspace),
        )
        .route(
            "/api/workspaces/{workspace_id}/apps/{app_id}",
            put(put_workspace_app),
        )
        .route(
            "/api/workspaces/{workspace_id}/apps/{app_id}/export",
            post(workspace_export_app),
        )
        .route(
            "/api/workspaces/{workspace_id}/apps/{app_id}/delete-data",
            post(workspace_delete_app_data),
        )
}

fn internal_error() -> PlatformError {
    app_err("internal.error", "内部错误，请稍后重试")
}

fn no_store_json(value: Value) -> Response {
    let mut response = (StatusCode::OK, Json(value)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn parse_json_body<T: DeserializeOwned>(body: Body) -> Result<T, PlatformError> {
    let bytes = to_bytes(body, MAX_LIFECYCLE_BODY_BYTES)
        .await
        .map_err(|_| app_err("app.quota", "请求体超过上限"))?;
    if bytes.is_empty() {
        return Err(app_err("app.shape", "请求体不能为空"));
    }
    let value = parse_strict_json_bytes(&bytes)
        .map_err(|_| app_err("app.shape", "请求体 JSON 非法或包含重复键/浮点"))?;
    if !value.is_object() {
        return Err(app_err("app.shape", "请求体必须是 JSON 对象"));
    }
    serde_json::from_value(value).map_err(|_| app_err("app.shape", "请求体字段非法或包含未知字段"))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminDisableRequest {
    disabled: bool,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UninstallRequest {
    confirm: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkspaceAppPutRequest {
    enabled: bool,
    #[serde(default)]
    consent: Option<bool>,
    #[serde(default)]
    granted_capabilities: Option<Vec<String>>,
    #[serde(default)]
    granted_data_domains: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteDataRequest {
    confirm: String,
}

async fn admin_list_apps(State(state): State<PlatformWebState>) -> Response {
    match state
        .db
        .run(move |client| {
            Box::pin(async move {
                let result = list_apps(client).await;
                Ok(result.map(|apps| serde_json::json!({ "apps": apps })))
            })
        })
        .await
    {
        Ok(Ok(value)) => no_store_json(value),
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}

async fn admin_get_app(
    State(state): State<PlatformWebState>,
    AxumPath(app_id): AxumPath<String>,
) -> Response {
    let registry_path = state.app_publisher_registry.clone();
    match state
        .db
        .run(move |client| {
            let registry_path = registry_path.clone();
            let app_id = app_id.clone();
            Box::pin(
                async move { Ok(get_app_detail(client, registry_path.as_deref(), &app_id).await) },
            )
        })
        .await
    {
        Ok(Ok(value)) => no_store_json(value),
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}

async fn admin_disable_app(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(app_id): AxumPath<String>,
    body: Body,
) -> Response {
    let request: AdminDisableRequest = match parse_json_body(body).await {
        Ok(value) => value,
        Err(error) => return platform_error_response(&error),
    };
    let account_id = session.account_id.clone();
    let request_id = request_ctx.request_id.clone();
    match state
        .db
        .run(move |client| {
            let app_id = app_id.clone();
            let account_id = account_id.clone();
            let request_id = request_id.clone();
            let disabled = request.disabled;
            let reason = request.reason.clone();
            Box::pin(async move {
                Ok(set_global_disabled(
                    client,
                    &app_id,
                    disabled,
                    reason.as_deref(),
                    "account",
                    Some(&account_id),
                    Some(&request_id),
                )
                .await)
            })
        })
        .await
    {
        Ok(Ok(value)) => no_store_json(value),
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}

async fn admin_uninstall_app(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(app_id): AxumPath<String>,
    body: Body,
) -> Response {
    let request: UninstallRequest = match parse_json_body(body).await {
        Ok(value) => value,
        Err(error) => return platform_error_response(&error),
    };
    let account_id = session.account_id.clone();
    let request_id = request_ctx.request_id.clone();
    match state
        .db
        .run(move |client| {
            let app_id = app_id.clone();
            let confirm = request.confirm.clone();
            let account_id = account_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                Ok(uninstall_app_retained(
                    client,
                    &app_id,
                    &confirm,
                    "account",
                    Some(&account_id),
                    Some(&request_id),
                )
                .await)
            })
        })
        .await
    {
        Ok(Ok(value)) => no_store_json(value),
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}

async fn list_apps_in_workspace(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(workspace_id): AxumPath<String>,
) -> Response {
    let account_id = session.account_id.clone();
    match state
        .db
        .run(move |client| {
            let workspace_id = workspace_id.clone();
            let account_id = account_id.clone();
            Box::pin(
                async move { Ok(list_workspace_apps(client, &workspace_id, &account_id).await) },
            )
        })
        .await
    {
        Ok(Ok(value)) => no_store_json(value),
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}

async fn put_workspace_app(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((workspace_id, app_id)): AxumPath<(String, String)>,
    body: Body,
) -> Response {
    let request: WorkspaceAppPutRequest = match parse_json_body(body).await {
        Ok(value) => value,
        Err(error) => return platform_error_response(&error),
    };
    let update = WorkspaceAppUpdate {
        enabled: request.enabled,
        consent: request.consent,
        granted_capabilities: request.granted_capabilities,
        granted_data_domains: request.granted_data_domains,
    };
    let account_id = session.account_id.clone();
    let request_id = request_ctx.request_id.clone();
    let runtime = state.app_runtime.clone();
    let registry_path = state.app_publisher_registry.clone();
    match state
        .db
        .run(move |client| {
            let runtime = runtime.clone();
            let registry_path = registry_path.clone();
            let workspace_id = workspace_id.clone();
            let app_id = app_id.clone();
            let account_id = account_id.clone();
            let request_id = request_id.clone();
            let update = update.clone();
            Box::pin(async move {
                Ok(set_workspace_app(
                    client,
                    &runtime,
                    registry_path.as_deref(),
                    &workspace_id,
                    &app_id,
                    &account_id,
                    &request_id,
                    &update,
                )
                .await)
            })
        })
        .await
    {
        Ok(Ok(value)) => no_store_json(value),
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}

fn filename_part(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        .collect();
    if filtered.is_empty() || filtered.len() > 64 {
        "export".to_string()
    } else {
        filtered
    }
}

async fn workspace_export_app(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((workspace_id, app_id)): AxumPath<(String, String)>,
) -> Response {
    let account_id = session.account_id.clone();
    let request_id = request_ctx.request_id.clone();
    let runtime = state.app_runtime.clone();
    let export_ws = workspace_id.clone();
    let export_app = app_id.clone();
    match state
        .db
        .run(move |client| {
            let runtime = runtime.clone();
            let export_ws = export_ws.clone();
            let export_app = export_app.clone();
            let account_id = account_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                Ok(export_workspace_app(
                    client,
                    &runtime,
                    &export_ws,
                    &export_app,
                    &account_id,
                    &request_id,
                )
                .await)
            })
        })
        .await
    {
        Ok(Ok(result)) => {
            let filename = format!(
                "hivepost-app-export-{}-{}.json",
                filename_part(&app_id),
                filename_part(&workspace_id)
            );
            let disposition = format!("attachment; filename=\"{filename}\"");
            let mut response = (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                result.bytes,
            )
                .into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Ok(value) = HeaderValue::from_str(&disposition) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_DISPOSITION, value);
            }
            response
        }
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}

async fn workspace_delete_app_data(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((workspace_id, app_id)): AxumPath<(String, String)>,
    body: Body,
) -> Response {
    let request: DeleteDataRequest = match parse_json_body(body).await {
        Ok(value) => value,
        Err(error) => return platform_error_response(&error),
    };
    let account_id = session.account_id.clone();
    let request_id = request_ctx.request_id.clone();
    let runtime = state.app_runtime.clone();
    match state
        .db
        .run(move |client| {
            let runtime = runtime.clone();
            let workspace_id = workspace_id.clone();
            let app_id = app_id.clone();
            let account_id = account_id.clone();
            let request_id = request_id.clone();
            let confirm = request.confirm.clone();
            Box::pin(async move {
                Ok(delete_workspace_app_data(
                    client,
                    &runtime,
                    &workspace_id,
                    &app_id,
                    &account_id,
                    &request_id,
                    &confirm,
                )
                .await)
            })
        })
        .await
    {
        Ok(Ok(value)) => no_store_json(value),
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}
