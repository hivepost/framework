//! 工作区配额读写 API 与备份状态只读接口（ADR 0110 §3.9 / §5.3 / §5.6 / D9 / D10）。
//!
//! - `GET /api/workspaces/{workspace_id}/quota`：Owner/Admin 会话读取上限与用量；
//! - `PUT /api/platform/admin/workspaces/{workspace_id}/quota`：实例管理员（会话 + CSRF，
//!   `protected_guard` 强制）调整上限，校验范围并写 `workspace.quota.updated` 审计；
//! - `GET /api/platform/admin/ops/backup-status`：实例管理员读取备份调度状态脱敏摘要。

use super::auth::PlatformSession;
use super::backup_status::load_backup_status;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace_e2ee::WorkspaceQuotaView;
use super::workspace_e2ee_http::map_workspace_error;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route(
            "/api/workspaces/{workspace_id}/quota",
            get(get_workspace_quota),
        )
        .route(
            "/api/platform/admin/workspaces/{workspace_id}/quota",
            put(put_workspace_quota),
        )
        .route(
            "/api/platform/admin/ops/backup-status",
            get(get_backup_status),
        )
}

fn json_error(status: StatusCode, code: &'static str, message: &str) -> Response {
    (status, Json(json!({ "error": message, "code": code }))).into_response()
}

fn quota_json(view: &WorkspaceQuotaView) -> Value {
    json!({
        "workspaceId": view.workspace_id,
        "limits": {
            "maxBytes": view.limits.max_bytes,
            "maxObjects": view.limits.max_objects,
            "maxMembers": view.limits.max_members,
            "maxPlugins": view.limits.max_plugins,
        },
        "usage": {
            "objects": view.usage.objects,
            "bytes": view.usage.bytes,
            "members": view.usage.members,
            "plugins": view.usage.plugins,
        },
    })
}

async fn get_workspace_quota(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(workspace_id): AxumPath<String>,
) -> Response {
    match state
        .e2ee
        .get_workspace_quota(&session.account_id, &workspace_id)
        .await
    {
        Ok(view) => Json(quota_json(&view)).into_response(),
        Err(error) => {
            let (status, code, message) = map_workspace_error(&error);
            json_error(status, code, &message)
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QuotaLimitsBody {
    max_bytes: i64,
    max_objects: i64,
    max_members: i64,
    max_plugins: i64,
}

const MAX_BYTES_UPPER: i64 = 1 << 50;
const MAX_OBJECTS_UPPER: i64 = 1_000_000_000;
const MAX_PLUGINS_UPPER: i64 = 10_000;

async fn put_workspace_quota(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(workspace_id): AxumPath<String>,
    body: axum::body::Bytes,
) -> Response {
    let request: QuotaLimitsBody = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体必须包含 maxBytes、maxObjects、maxMembers、maxPlugins 且不得含未知字段",
            )
        }
    };
    if request.max_bytes <= 0 || request.max_bytes > MAX_BYTES_UPPER {
        return json_error(
            StatusCode::BAD_REQUEST,
            "auth.validation",
            "maxBytes 超出允许范围",
        );
    }
    if request.max_objects <= 0 || request.max_objects > MAX_OBJECTS_UPPER {
        return json_error(
            StatusCode::BAD_REQUEST,
            "auth.validation",
            "maxObjects 超出允许范围",
        );
    }
    if !(1..=64).contains(&request.max_members) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "auth.validation",
            "maxMembers 必须在 1–64 之间",
        );
    }
    if request.max_plugins <= 0 || request.max_plugins > MAX_PLUGINS_UPPER {
        return json_error(
            StatusCode::BAD_REQUEST,
            "auth.validation",
            "maxPlugins 超出允许范围",
        );
    }
    match state
        .e2ee
        .set_workspace_quota(
            &session.account_id,
            &workspace_id,
            super::workspace_e2ee::WorkspaceQuotaLimits {
                max_bytes: request.max_bytes,
                max_objects: request.max_objects,
                max_members: request.max_members,
                max_plugins: request.max_plugins,
            },
            &request_ctx.request_id,
        )
        .await
    {
        Ok(view) => Json(quota_json(&view)).into_response(),
        Err(error) => {
            let (status, code, message) = map_workspace_error(&error);
            json_error(status, code, &message)
        }
    }
}

async fn get_backup_status(State(state): State<PlatformWebState>) -> Response {
    let summary = load_backup_status(&state.data_dir);
    let mut response = Json(summary).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
