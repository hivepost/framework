//! 作用域 Token 鉴权的集成 API（`/api/integrations/v1/*`）：
//! - 仅接受 `Authorization: Bearer hpat_*`，与登录会话/Cookie/CSRF/MCP 令牌隔离；
//! - 每个端点复用 `api_tokens::authenticate_bearer` 校验固定作用域，响应 `no-store`；
//! - 只返回事件总线、Webhook 配置与投递记录的脱敏元信息，不返回密钥或令牌原文。

use super::api_tokens::{authenticate_bearer, lock_tokens, TokenAuth};
use super::events;
use super::web::PlatformWebState;
use super::webhooks;
use super::workspace::json_error;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use serde_json::json;

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/integrations/v1/events", get(integration_events))
        .route("/api/integrations/v1/webhooks", get(integration_webhooks))
        .route(
            "/api/integrations/v1/webhooks/deliveries",
            get(integration_deliveries),
        )
        .route("/api/integrations/v1/tokens", get(integration_token))
}

fn no_store_json(value: serde_json::Value) -> Response {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(value),
    )
        .into_response()
}

async fn integration_events(State(state): State<PlatformWebState>, headers: HeaderMap) -> Response {
    if let Err(response) = authenticate_bearer(&state, &headers, "events.read").await {
        return response;
    }
    no_store_json(json!({
        "events": events::recent_events(&state.data_dir, 50),
        "eventKinds": webhooks::event_kinds_catalog(&state),
    }))
}

async fn integration_webhooks(
    State(state): State<PlatformWebState>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = authenticate_bearer(&state, &headers, "webhooks.read").await {
        return response;
    }
    let guard = match webhooks::lock_webhooks(&state) {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    no_store_json(json!({
        "webhooks": webhooks::configured_webhooks(&guard),
        "eventKinds": webhooks::event_kinds_catalog(&state),
    }))
}

async fn integration_deliveries(
    State(state): State<PlatformWebState>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = authenticate_bearer(&state, &headers, "webhooks.read").await {
        return response;
    }
    let guard = match webhooks::lock_webhooks(&state) {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    no_store_json(json!({
        "deliveries": webhooks::recent_deliveries(&guard, 50),
    }))
}

async fn integration_token(State(state): State<PlatformWebState>, headers: HeaderMap) -> Response {
    let auth: TokenAuth = match authenticate_bearer(&state, &headers, "tokens.read").await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let guard = match lock_tokens(&state) {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let Some(view) = guard
        .find(&auth.token_id)
        .map(|record| record.view(super::api_tokens::now_ms()))
    else {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "token.not-found",
            "API Token 不存在",
        );
    };
    no_store_json(json!({ "token": view }))
}
