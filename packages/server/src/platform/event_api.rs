//! 控制台事件页接口（仅实例管理员：`/api/console/` 前缀由 `protected_guard` 强制会话 + 角色）：
//! - 宿主事件白名单（`HOST_EVENT_KINDS`）与已安装插件 `publishEvents[]` 声明的插件自定义事件目录；
//! - 已安装插件 `events[]` 订阅目录（宿主事件或 `plugin.<插件 id>.<事件 id>`）与可用性/权限/信任结论；
//! - 最近事件投递记录（`data/ops/event-deliveries.json`，只含元信息与输出摘要，不含正文）与最近事件；
//! - `POST /api/console/events/publish`：宿主代为发布已声明的插件自定义事件（内核校验发布者/
//!   命名空间/启用/策略/权限/载荷，写审计 `system.event.publish`，不记载荷正文）。

use super::auth::PlatformSession;
use super::events;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::{json_error, kernel_error_response};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::manifest::HOST_EVENT_KINDS;
use serde::Deserialize;
use serde_json::{json, Value};

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/events", get(events_view))
        .route("/api/console/events/publish", post(publish_event))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishEventBody {
    plugin_id: String,
    event_id: String,
    #[serde(default)]
    payload: Option<Value>,
}

async fn events_view(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let catalog = {
        let kernel = match state.kernel.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "kernel.unavailable",
                    "内核状态锁不可用",
                )
            }
        };
        kernel.event_catalog()
    };
    match catalog {
        Ok(catalog) => {
            let host_events: Vec<Value> = HOST_EVENT_KINDS
                .iter()
                .map(|(kind, title, purpose)| {
                    json!({ "kind": kind, "title": title, "purpose": purpose })
                })
                .collect();
            Json(json!({
                "standardVersion": catalog.standard_version,
                "hostEvents": host_events,
                "pluginEvents": catalog.published_events,
                "subscriptions": catalog.subscriptions,
                "deliveries": events::recent_deliveries(&state.data_dir, 50),
                "recentEvents": events::recent_events(&state.data_dir, 50),
            }))
            .into_response()
        }
        Err(error) => kernel_error_response(error),
    }
}

async fn publish_event(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let request: PublishEventBody = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "event.shape",
                "请求体不是合法 JSON 或含未知/缺失字段",
            )
        }
    };
    let payload = request.payload.unwrap_or_else(|| json!({}));
    let plan = {
        let kernel = match state.kernel.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "kernel.unavailable",
                    "内核状态锁不可用",
                )
            }
        };
        kernel.plan_plugin_event_publish(&request.plugin_id, &request.event_id, &payload)
    };
    let plan = match plan {
        Ok(plan) => plan,
        Err(error) => {
            let reason = error.code().unwrap_or("event.publish").to_string();
            state
                .auth
                .record_instance_audit(
                    Some(&session.account_id),
                    "account",
                    "system.event.publish",
                    "failure",
                    Some(&request_ctx.request_id),
                    Some("plugin"),
                    Some(&request.plugin_id),
                    json!({
                        "pluginId": request.plugin_id,
                        "eventId": request.event_id,
                        "via": "console",
                        "reason": reason,
                    }),
                )
                .await;
            return kernel_error_response(error);
        }
    };
    let now_ms = super::site_backup::now_unix_ms();
    let record = events::publish_plugin_event(&state.data_dir, &plan, now_ms);
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "system.event.publish",
            "success",
            Some(&request_ctx.request_id),
            Some("plugin"),
            Some(&plan.plugin_id),
            json!({
                "pluginId": plan.plugin_id,
                "eventId": plan.event_id,
                "event": record.kind,
                "via": "console",
                "payloadSha256": plan.payload_sha256,
                "payloadBytes": plan.payload_bytes,
            }),
        )
        .await;
    Json(json!({
        "ok": true,
        "event": {
            "atMs": record.at_ms,
            "kind": record.kind,
            "pluginId": plan.plugin_id,
            "eventId": plan.event_id,
            "title": plan.title,
            "payloadSha256": plan.payload_sha256,
            "payloadBytes": plan.payload_bytes,
        }
    }))
    .into_response()
}
