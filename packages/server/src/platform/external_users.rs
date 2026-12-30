//! 外部用户契约 v1（预留收口，不落业务表）：
//!
//! HivePost 保持两套身份严格分离——**操作者**（实例管理员 / 工作区成员，走平台登录会话与控制台/
//! 工作区接口）与**外部用户**（访客、客户、社区成员等公开服务面的终端用户）。本模块固化外部用户
//! 的扩展契约与 fail-closed 边界，不创建任何外部用户业务表，也不改变操作者认证路径：
//!
//! - 外部身份由产品/第三方通过 [`ExternalUserProvider`] 注入（`register_external_user_provider`），
//!   宿主只返回归一化后的 [`ExternalPrincipal`]：`scope = "public"`、`operatorSessionIssued = false`、
//!   `agentRepresentable = false`（Agent 只能代表操作者行动，永远不能代表外部用户）；
//! - 未注入 provider 时，任何外部认证请求 fail-closed 返回 `503 external-user.unavailable`；
//!   非法凭据返回 `401 external-user.unauthorized`；provider 异常返回 `502 external-user.provider`；
//! - 预留公开端点（无需操作者会话、不签发操作者 Cookie、不写审计凭据）：
//!   `GET /api/external/v1/status` 与 `POST /api/external/v1/authenticate`（请求体 `{ "credential": "..." }`）。
//!   响应带 `Cache-Control: no-store`。

use super::web::PlatformWebState;
use super::workspace::json_error;
use async_trait::async_trait;
use axum::body::Bytes;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{Arc, RwLock};

pub const EXTERNAL_USER_CONTRACT: &str = "external-user/v1";
const MAX_CREDENTIAL_CHARS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalIdentity {
    pub subject: String,
    pub display_name: String,
    pub provider: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// 外部用户在校验通过后的唯一宿主视图：只读公开面身份，永远不是操作者、不可被 Agent 代表。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalPrincipal {
    pub subject: String,
    pub display_name: String,
    pub provider: String,
    pub roles: Vec<String>,
    pub scope: &'static str,
    pub operator_session_issued: bool,
    pub agent_representable: bool,
    pub contract: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUserError {
    pub code: &'static str,
    pub message: String,
}

impl ExternalUserError {
    fn unavailable() -> Self {
        Self {
            code: "external-user.unavailable",
            message: "外部用户服务未配置（宿主尚未注入外部用户适配器）".into(),
        }
    }

    fn unauthorized() -> Self {
        Self {
            code: "external-user.unauthorized",
            message: "外部用户凭据无效".into(),
        }
    }

    fn provider() -> Self {
        Self {
            code: "external-user.provider",
            message: "外部用户适配器执行失败".into(),
        }
    }

    fn invalid_request(message: impl Into<String>) -> Self {
        Self {
            code: "external-user.request",
            message: message.into(),
        }
    }

    fn status(&self) -> StatusCode {
        match self.code {
            "external-user.unavailable" => StatusCode::SERVICE_UNAVAILABLE,
            "external-user.unauthorized" => StatusCode::UNAUTHORIZED,
            "external-user.provider" => StatusCode::BAD_GATEWAY,
            _ => StatusCode::BAD_REQUEST,
        }
    }

    fn into_response(self) -> Response {
        json_error(self.status(), self.code, self.message)
    }
}

/// 外部用户适配器契约：产品/第三方实现此 trait 并通过 `register_external_user_provider` 注入。
/// 宿主不持久化外部用户到业务表；实现方可对接自家身份系统（OIDC/Casdoor/会员库等）。
#[async_trait]
pub trait ExternalUserProvider: Send + Sync + 'static {
    fn provider_id(&self) -> &str;
    async fn authenticate(&self, credential: &str) -> Result<Option<ExternalIdentity>, String>;
}

static PROVIDER: RwLock<Option<Arc<dyn ExternalUserProvider>>> = RwLock::new(None);

pub fn register_external_user_provider(
    provider: Arc<dyn ExternalUserProvider>,
) -> Result<(), ExternalUserError> {
    if provider.provider_id().trim().is_empty() {
        return Err(ExternalUserError::invalid_request(
            "外部用户适配器标识不能为空",
        ));
    }
    let mut guard = PROVIDER
        .write()
        .map_err(|_| ExternalUserError::provider())?;
    if guard.is_some() {
        return Err(ExternalUserError {
            code: "external-user.already-configured",
            message: "外部用户适配器已配置，进程内只注册一次".into(),
        });
    }
    *guard = Some(provider);
    Ok(())
}

pub fn external_user_configured() -> bool {
    PROVIDER
        .read()
        .map(|guard| guard.is_some())
        .unwrap_or(false)
}

fn validate_identity(
    mut identity: ExternalIdentity,
) -> Result<ExternalIdentity, ExternalUserError> {
    identity.subject = identity.subject.trim().to_string();
    identity.display_name = identity.display_name.trim().to_string();
    identity.provider = identity.provider.trim().to_string();
    if identity.subject.is_empty()
        || identity.subject.chars().count() > 200
        || identity.subject.chars().any(char::is_control)
    {
        return Err(ExternalUserError::provider());
    }
    if identity.display_name.is_empty() {
        identity.display_name = identity.subject.clone();
    }
    if identity.display_name.chars().count() > 120
        || identity.display_name.chars().any(char::is_control)
        || identity.provider.is_empty()
        || identity.provider.chars().count() > 64
    {
        return Err(ExternalUserError::provider());
    }
    if identity.roles.len() > 32 {
        return Err(ExternalUserError::provider());
    }
    identity.roles = identity
        .roles
        .into_iter()
        .map(|role| role.trim().to_string())
        .filter(|role| !role.is_empty() && role.chars().count() <= 64)
        .collect();
    Ok(identity)
}

/// 外部用户认证唯一入口：未配置 fail-closed；成功只返回公开面 principal（不签发操作者会话）。
pub async fn resolve_external_principal(
    credential: &str,
) -> Result<ExternalPrincipal, ExternalUserError> {
    let credential = credential.trim();
    if credential.is_empty()
        || credential.chars().count() > MAX_CREDENTIAL_CHARS
        || credential
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(ExternalUserError::invalid_request("凭据不能为空或超长"));
    }
    let provider = {
        let guard = PROVIDER.read().map_err(|_| ExternalUserError::provider())?;
        guard.clone()
    };
    let Some(provider) = provider else {
        return Err(ExternalUserError::unavailable());
    };
    let outcome = provider.authenticate(credential).await;
    let identity = match outcome {
        Ok(Some(identity)) => validate_identity(identity)?,
        Ok(None) => return Err(ExternalUserError::unauthorized()),
        Err(_) => return Err(ExternalUserError::provider()),
    };
    Ok(ExternalPrincipal {
        subject: identity.subject,
        display_name: identity.display_name,
        provider: identity.provider,
        roles: identity.roles,
        scope: "public",
        operator_session_issued: false,
        agent_representable: false,
        contract: EXTERNAL_USER_CONTRACT,
    })
}

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/external/v1/status", get(external_status))
        .route("/api/external/v1/authenticate", post(external_authenticate))
}

fn with_no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

async fn external_status() -> Response {
    with_no_store(
        Json(json!({
            "contract": EXTERNAL_USER_CONTRACT,
            "configured": external_user_configured(),
            "persistence": "reserved-no-tables",
            "operatorSessionIssued": false,
            "agentRepresentable": false,
        }))
        .into_response(),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalAuthRequest {
    credential: String,
}

async fn external_authenticate(body: Bytes) -> Response {
    let request: ExternalAuthRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return with_no_store(
                ExternalUserError::invalid_request("请求体只接受 { \"credential\": \"...\" }")
                    .into_response(),
            )
        }
    };
    match resolve_external_principal(&request.credential).await {
        Ok(principal) => with_no_store(Json(json!({ "principal": principal })).into_response()),
        Err(error) => with_no_store(error.into_response()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubProvider;

    #[async_trait]
    impl ExternalUserProvider for StubProvider {
        fn provider_id(&self) -> &str {
            "stub"
        }

        async fn authenticate(&self, credential: &str) -> Result<Option<ExternalIdentity>, String> {
            if credential == "good-token" {
                Ok(Some(ExternalIdentity {
                    subject: "visitor-1".into(),
                    display_name: "访客一".into(),
                    provider: "stub".into(),
                    roles: vec!["reader".into()],
                }))
            } else if credential == "boom" {
                Err("backend down".into())
            } else {
                Ok(None)
            }
        }
    }

    fn clear_provider() {
        *PROVIDER.write().unwrap() = None;
    }

    #[tokio::test]
    async fn external_user_contract_fails_closed_and_resolves_public_only_principal() {
        clear_provider();
        assert!(!external_user_configured());
        let error = resolve_external_principal("token").await.unwrap_err();
        assert_eq!(error.code, "external-user.unavailable");
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);

        register_external_user_provider(Arc::new(StubProvider)).unwrap();
        assert!(external_user_configured());
        assert_eq!(
            register_external_user_provider(Arc::new(StubProvider))
                .unwrap_err()
                .code,
            "external-user.already-configured"
        );
        let principal = resolve_external_principal("good-token").await.unwrap();
        assert_eq!(principal.subject, "visitor-1");
        assert_eq!(principal.scope, "public");
        assert!(!principal.operator_session_issued);
        assert!(!principal.agent_representable);
        assert_eq!(principal.contract, EXTERNAL_USER_CONTRACT);
        assert_eq!(
            resolve_external_principal("bad-token")
                .await
                .unwrap_err()
                .code,
            "external-user.unauthorized"
        );
        assert_eq!(
            resolve_external_principal("boom").await.unwrap_err().code,
            "external-user.provider"
        );
        assert_eq!(
            resolve_external_principal("   ").await.unwrap_err().code,
            "external-user.request"
        );
        clear_provider();
    }
}
