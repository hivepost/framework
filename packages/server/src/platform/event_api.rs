//! 控制台事件页接口（仅实例管理员：`/api/console/` 前缀由 `protected_guard` 强制会话 + 角色）：
//! - 宿主事件白名单（`HOST_EVENT_KINDS`）；
//! - 已安装插件 `events[]` 订阅目录与当前可用性/权限/信任结论（`Kernel::event_catalog`）；
//! - 最近事件投递记录（`data/ops/event-deliveries.json`，只含元信息与输出摘要，不含正文）。

use super::auth::PlatformSession;
use super::events;
use super::web::PlatformWebState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use hivepost_core::manifest::HOST_EVENT_KINDS;
use serde_json::{json, Value};

pub fn routes() -> Router<PlatformWebState> {
    Router::new().route("/api/console/events", get(events_view))
}

async fn events_view(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<PlatformSession>,
) -> Response {
    let catalog = {
        let kernel = match state.kernel.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return super::workspace::json_error(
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
                "subscriptions": catalog.subscriptions,
                "deliveries": events::recent_deliveries(&state.data_dir, 50),
            }))
            .into_response()
        }
        Err(error) => super::workspace::kernel_error_response(error),
    }
}
