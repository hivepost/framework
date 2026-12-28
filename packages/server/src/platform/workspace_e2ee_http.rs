//! 工作区 E2EE HTTP 路由与设备绑定签名（S1 切片 2B，ADR 0101 §8 / ADR 0102 §8）。
//!
//! 挂载在平台模式会话/CSRF/Host/Origin 守卫之下（`web::router` 的 `protected` 组）；
//! 只新增路由，不改旧单用户路径与既有 S0 工作区路由。所有治理/对象操作经仓储层
//! `WorkspaceE2eeRepository` 执行既有状态机/CAS/签名校验，本模块只做：
//! - 设备请求签名验证（`X-Hivepost-Device/Timestamp/Nonce/Signature`，±5 分钟窗口，
//!   按 `(deviceId, nonce)` 进程内 TTL 防重放；与同步中继签名域/nonce 存储分离）；
//! - 路由级设备归属/active/当前目录 active 设备前置校验；
//! - 稳定 HTTP 错误码映射、脱敏错误响应与拒绝审计；
//! - 对象 `PUT` 原始 `HPWOBJ01` 字节（`application/octet-stream`，≤16 MiB）与
//!   对象 `GET`（`application/octet-stream` + `Cache-Control: no-store`）。
//!
//! 非目标（见 `docs/engineering/server-security-deployment.md` §14）：
//! WebCrypto/Web 工作台、RLS 强隔离、多实例/跨进程 nonce 锁、per-workspace 插件作用域（2C）、
//! 应用数据域/应用包；客户端 CLI/桌面端设备流程见 §15（切片 3），备份对象文件闭包与
//! 单工作区恢复见 §16（切片 4）。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::recovery_rate::RecoveryRateAttempt;
use super::web::{PeerInfo, PlatformWebState};
use super::workspace_e2ee::{
    recovery_claim_request_sha256, validate_workspace_plugin_id, AcceptInvitationRequest,
    CreateInvitationRequest, CreateOrdinaryWorkspaceRequest, CreateWorkspaceRequest,
    DeleteObjectRequest, DeleteWorkspaceRequest, DeviceView, InitializeWorkspaceRequest,
    PutObjectRequest, RegisterAccountRootRequest, RegisterDeviceRequest, RemoveMemberRequest,
    RevokeDeviceRequest, RevokeInvitationRequest, SetWorkspacePluginRequest,
    SubmitDirectoryRequest, SubmitEnvelopeRequest, SubmitRecoveryClaimRequest,
    SubmitRecoveryPackageRequest, WorkspaceError, WorkspacePluginMinRole, WorkspacePluginRecord,
    MAX_OBJECT_METADATA_BYTES,
};
use axum::body::{Body, Bytes};
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, OriginalUri, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use hivepost_core::kernel::PluginView;
use hivepost_core::workspace_vault::{
    now_ms, verify_workspace_request_at, workspace_request_body_sha256, DeviceCredential,
    WorkspaceDirectory, WorkspaceKeyEnvelope, WorkspaceRecoveryClaim, WorkspaceRecoveryPackage,
    MAX_DIRECTORY_BYTES, MAX_ENVELOPE_BYTES, MAX_OBJECT_FILE_BYTES, MAX_RECOVERY_PACKAGE_BYTES,
    REQUEST_TIMESTAMP_WINDOW_MS,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const HDR_DEVICE: &str = "x-hivepost-device";
const HDR_TIMESTAMP: &str = "x-hivepost-timestamp";
const HDR_NONCE: &str = "x-hivepost-nonce";
const HDR_SIGNATURE: &str = "x-hivepost-signature";
const HDR_OBJECT_METADATA_B64: &str = "x-hivepost-object-metadata-b64";
const MAX_OBJECT_METADATA_B64_LEN: usize = 16 * 1024;
const MAX_RECOVERY_CLAIM_REQUEST_BYTES: usize = 4 * 1024 * 1024;

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        // 账号根/设备（实例级，平台会话）
        .route(
            "/api/account/root",
            get(get_account_root).post(register_account_root),
        )
        .route(
            "/api/account/devices",
            get(list_account_devices).post(register_device),
        )
        .route(
            "/api/account/devices/{device_id}/revoke",
            post(revoke_device),
        )
        .route("/api/invitations", get(list_my_invitations))
        // 工作区与治理
        .route(
            "/api/workspaces",
            get(list_workspaces).post(create_workspace),
        )
        .route("/api/workspaces/ordinary", post(create_workspace_ordinary))
        .route(
            "/api/workspaces/{workspace_id}",
            get(get_workspace).delete(delete_workspace),
        )
        .route(
            "/api/workspaces/{workspace_id}/initialize",
            post(initialize_workspace),
        )
        .route(
            "/api/workspaces/{workspace_id}/directory",
            get(get_directory).put(submit_directory),
        )
        .route(
            "/api/workspaces/{workspace_id}/members/{account_id}/remove",
            post(remove_member),
        )
        .route(
            "/api/workspaces/{workspace_id}/invitations",
            get(list_workspace_invitations).post(create_invitation),
        )
        .route(
            "/api/workspaces/{workspace_id}/invitations/{invitation_id}/accept",
            post(accept_invitation),
        )
        .route(
            "/api/workspaces/{workspace_id}/invitations/{invitation_id}/revoke",
            post(revoke_invitation),
        )
        .route(
            "/api/workspaces/{workspace_id}/envelopes",
            post(submit_envelope),
        )
        .route(
            "/api/workspaces/{workspace_id}/envelopes/mine",
            get(list_envelopes_mine),
        )
        .route(
            "/api/workspaces/{workspace_id}/recovery-package",
            get(get_recovery_package).put(put_recovery_package),
        )
        .route(
            "/api/workspaces/{workspace_id}/recovery-package/recovery",
            get(get_recovery_package_for_recovery),
        )
        .route(
            "/api/workspaces/{workspace_id}/recovery-claim",
            post(submit_recovery_claim)
                .layer(DefaultBodyLimit::max(MAX_RECOVERY_CLAIM_REQUEST_BYTES)),
        )
        .route("/api/workspaces/{workspace_id}/objects", get(list_objects))
        // 工作区插件作用域（S1 2C，ADR 0101 §4.8）
        .route(
            "/api/workspaces/{workspace_id}/plugins",
            get(list_workspace_plugins),
        )
        .route(
            "/api/workspaces/{workspace_id}/plugins/{plugin_id}",
            put(set_workspace_plugin),
        )
        .route(
            "/api/workspaces/{workspace_id}/plugins/{plugin_id}/open",
            post(open_workspace_plugin),
        )
        .route(
            "/api/workspaces/{workspace_id}/plugins/{plugin_id}/app/run",
            post(run_workspace_plugin_app),
        )
        .route(
            "/api/workspaces/{workspace_id}/plugins/{plugin_id}/engine/run",
            post(run_workspace_plugin_engine),
        )
        .route(
            "/api/workspaces/{workspace_id}/objects/{*object_key}",
            get(get_object_bytes)
                .put(put_object)
                .delete(delete_object)
                .layer(DefaultBodyLimit::max(MAX_OBJECT_FILE_BYTES)),
        )
        // 平台管理（protected_guard 已强制 instance_admin）
        .route(
            "/api/platform/admin/workspaces/purge",
            post(admin_purge_workspaces),
        )
        .route(
            "/api/platform/admin/workspaces/{workspace_id}/restore-access",
            post(admin_restore_workspace_access),
        )
}

// -------------------- 错误映射与响应辅助 --------------------

fn json_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    let message: String = message.into();
    (status, Json(json!({ "error": message, "code": code }))).into_response()
}

/// 仓储 `workspace.*` 错误 → 稳定 HTTP 状态与安全消息（不泄露 SQL/路径/堆栈）。
pub(crate) fn map_workspace_error(error: &WorkspaceError) -> (StatusCode, &'static str, String) {
    let code = error.code;
    let message = error.message.clone();
    match code {
        "workspace.forbidden"
        | "workspace.history-denied"
        | "workspace.device-revoked"
        | "workspace.plugin-disabled"
        | "workspace.plugin-permission" => (StatusCode::FORBIDDEN, code, message),
        "workspace.deleted" => (StatusCode::GONE, code, message),
        "workspace.plugin-not-installed" => (StatusCode::NOT_FOUND, code, message),
        "workspace.plugin-unavailable" => (StatusCode::CONFLICT, code, message),
        "workspace.plugin" => (StatusCode::BAD_REQUEST, code, message),
        "workspace.rotation-pending"
        | "workspace.rotation-incomplete"
        | "workspace.key-epoch"
        | "workspace.invite-pending"
        | "workspace.last-owner"
        | "workspace.object-conflict"
        | "workspace.key-unavailable"
        | "workspace.mode" => (StatusCode::CONFLICT, code, message),
        "workspace.quota" | "workspace.object-too-large" => {
            (StatusCode::PAYLOAD_TOO_LARGE, code, message)
        }
        "workspace.directory" => (StatusCode::BAD_REQUEST, code, message),
        "workspace.key-envelope" => {
            if message.contains("已存在") || message.contains("重复") || message.contains("不可变")
            {
                (StatusCode::CONFLICT, code, message)
            } else {
                (StatusCode::BAD_REQUEST, code, message)
            }
        }
        "workspace.object" => {
            if message.contains("不存在") {
                (StatusCode::NOT_FOUND, code, message)
            } else if message.contains("缺失")
                || message.contains("读取失败")
                || message.contains("写入")
                || message.contains("同步")
                || message.contains("提交")
                || message.contains("创建")
                || message.contains("不一致")
                || message.contains("结构非法")
            {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal.error",
                    "内部错误，请稍后重试".to_string(),
                )
            } else {
                (StatusCode::BAD_REQUEST, code, message)
            }
        }
        "workspace.recovery" => {
            if message.contains("不存在") {
                (StatusCode::NOT_FOUND, code, message)
            } else if message.contains("单调")
                || message.contains("已存在")
                || message.contains("不可覆盖")
            {
                (StatusCode::CONFLICT, code, message)
            } else {
                (StatusCode::BAD_REQUEST, code, message)
            }
        }
        "workspace.device-credential" => {
            if message.contains("重复") {
                (StatusCode::CONFLICT, code, message)
            } else {
                (StatusCode::BAD_REQUEST, code, message)
            }
        }
        "workspace.unsupported" | "workspace.shape" => (StatusCode::BAD_REQUEST, code, message),
        "workspace.request" => (StatusCode::UNAUTHORIZED, code, message),
        "workspace.request-replay" => (StatusCode::CONFLICT, code, message),
        "workspace.recovery-claim" => (StatusCode::BAD_REQUEST, code, message),
        "workspace.recovery-denied" => (StatusCode::FORBIDDEN, code, message),
        "workspace.recovery-conflict" => (StatusCode::CONFLICT, code, message),
        "workspace.recovery-rate-limited" => (StatusCode::TOO_MANY_REQUESTS, code, message),
        "platform.unavailable" => (StatusCode::SERVICE_UNAVAILABLE, code, message),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal.error",
            "内部错误，请稍后重试".to_string(),
        ),
    }
}

struct ProofFailure {
    status: StatusCode,
    code: &'static str,
    message: String,
    device_id: Option<String>,
}

impl ProofFailure {
    fn request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "workspace.request",
            message: message.into(),
            device_id: None,
        }
    }

    fn from_error(error: &WorkspaceError, device_id: Option<String>) -> Self {
        let (status, code, message) = map_workspace_error(error);
        Self {
            status,
            code,
            message,
            device_id,
        }
    }
}

async fn deny(
    state: &PlatformWebState,
    session: &PlatformSession,
    workspace_id: Option<&str>,
    action: &str,
    failure: ProofFailure,
    request_id: &str,
) -> Response {
    state
        .e2ee
        .audit_access_denied(
            workspace_id,
            &session.account_id,
            action,
            failure.code,
            failure.device_id.as_deref(),
            request_id,
        )
        .await;
    json_error(failure.status, failure.code, failure.message)
}

async fn deny_error(
    state: &PlatformWebState,
    session: &PlatformSession,
    workspace_id: Option<&str>,
    action: &str,
    error: WorkspaceError,
    device_id: Option<&str>,
    request_id: &str,
) -> Response {
    let (status, code, message) = map_workspace_error(&error);
    state
        .e2ee
        .audit_access_denied(
            workspace_id,
            &session.account_id,
            action,
            error.code,
            device_id,
            request_id,
        )
        .await;
    json_error(status, code, message)
}

fn parse_json_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    serde_json::from_slice::<T>(body).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "workspace.shape",
            "请求体不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

fn read_body_bytes(
    result: Result<Bytes, BytesRejection>,
    too_large_code: &'static str,
) -> Result<Bytes, Response> {
    match result {
        Ok(bytes) => Ok(bytes),
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            too_large_code,
            "请求体超过大小上限",
        )),
        Err(_) => Err(json_error(
            StatusCode::BAD_REQUEST,
            "workspace.shape",
            "请求体读取失败",
        )),
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

// -------------------- 恢复限速与准入辅助 --------------------

fn recovery_source_ip(peer: &PeerInfo) -> &str {
    let source = peer.source.trim();
    if source.is_empty() {
        "unknown"
    } else {
        source
    }
}

async fn recovery_rate_limited_response(
    state: &PlatformWebState,
    session: &PlatformSession,
    peer: &PeerInfo,
    workspace_id: &str,
    action: &str,
    device_id: &str,
    request_id: &str,
) -> Option<Response> {
    let attempt = RecoveryRateAttempt {
        account_id: &session.account_id,
        workspace_id,
        source_ip: recovery_source_ip(peer),
    };
    match state.recovery_rate_limiter.allow_attempt(&attempt).await {
        Ok(true) => None,
        Ok(false) => Some(
            rate_limited_response(state, session, workspace_id, action, device_id, request_id)
                .await,
        ),
        Err(_) => Some(json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "platform.unavailable",
            "平台服务暂不可用",
        )),
    }
}

async fn rate_limited_response(
    state: &PlatformWebState,
    session: &PlatformSession,
    workspace_id: &str,
    action: &str,
    device_id: &str,
    request_id: &str,
) -> Response {
    state
        .e2ee
        .audit_access_denied(
            Some(workspace_id),
            &session.account_id,
            action,
            "workspace.recovery-rate-limited",
            Some(device_id),
            request_id,
        )
        .await;
    json_error(
        StatusCode::TOO_MANY_REQUESTS,
        "workspace.recovery-rate-limited",
        "恢复操作过于频繁，请稍后重试",
    )
}

#[allow(clippy::too_many_arguments)]
async fn deny_with_status(
    state: &PlatformWebState,
    session: &PlatformSession,
    workspace_id: &str,
    action: &str,
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    device_id: Option<&str>,
    request_id: &str,
) -> Response {
    state
        .e2ee
        .audit_access_denied(
            Some(workspace_id),
            &session.account_id,
            action,
            code,
            device_id,
            request_id,
        )
        .await;
    json_error(status, code, message)
}

fn raw_json_ok(body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn kernel_claim_failure(error: hivepost_core::KernelError) -> (StatusCode, &'static str, String) {
    let message = match error {
        hivepost_core::KernelError::Coded { message, .. } => message,
        other => other.to_string(),
    };
    (StatusCode::BAD_REQUEST, "workspace.recovery-claim", message)
}

fn parse_recovery_claim_payload(
    body: &RecoveryClaimBody,
    proof_sig_public_key: &str,
) -> Result<ParsedRecoveryClaimPayload, (StatusCode, &'static str, String)> {
    let claim: WorkspaceRecoveryClaim =
        serde_json::from_value(body.claim.clone()).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "workspace.recovery-claim",
                "claim 字段非法或含未知字段".to_string(),
            )
        })?;
    claim.validate_shape().map_err(kernel_claim_failure)?;
    claim
        .verify_signature(proof_sig_public_key)
        .map_err(kernel_claim_failure)?;
    let directory: WorkspaceDirectory =
        serde_json::from_value(body.directory.clone()).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "workspace.recovery-claim",
                "directory 字段非法或含未知字段".to_string(),
            )
        })?;
    directory.validate_shape().map_err(kernel_claim_failure)?;
    let directory_bytes = directory.canonical_json().map_err(kernel_claim_failure)?;
    if directory_bytes.len() > MAX_DIRECTORY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace.quota",
            "恢复目录超过 256 KiB 上限".to_string(),
        ));
    }
    let mut envelopes = Vec::with_capacity(body.envelopes.len());
    for raw in &body.envelopes {
        let envelope: WorkspaceKeyEnvelope = serde_json::from_value(raw.clone()).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "workspace.recovery-claim",
                "envelope 字段非法或含未知字段".to_string(),
            )
        })?;
        envelope.validate_shape().map_err(kernel_claim_failure)?;
        let bytes = envelope.canonical_json().map_err(kernel_claim_failure)?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "workspace.quota",
                "密钥信封超过 16 KiB 上限".to_string(),
            ));
        }
        envelopes.push(envelope);
    }
    let recovery_package: WorkspaceRecoveryPackage =
        serde_json::from_value(body.recovery_package.clone()).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "workspace.recovery-claim",
                "recoveryPackage 字段非法或含未知字段".to_string(),
            )
        })?;
    recovery_package
        .validate_shape()
        .map_err(kernel_claim_failure)?;
    let package_bytes = recovery_package
        .canonical_json()
        .map_err(kernel_claim_failure)?;
    if package_bytes.len() > MAX_RECOVERY_PACKAGE_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace.quota",
            "恢复包超过 256 KiB 上限".to_string(),
        ));
    }
    let request_sha256 =
        recovery_claim_request_sha256(&claim, &directory, &envelopes, &recovery_package)
            .map_err(kernel_claim_failure)?;
    Ok(ParsedRecoveryClaimPayload {
        claim,
        directory,
        envelopes,
        recovery_package,
        request_sha256,
    })
}

// -------------------- 设备证明 --------------------

/// 校验设备请求签名与防重放；通过后返回登记设备视图。
#[allow(clippy::too_many_arguments)]
async fn verify_device_proof(
    state: &PlatformWebState,
    session: &PlatformSession,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    workspace_id_for_sig: &str,
    body: &[u8],
) -> Result<DeviceView, ProofFailure> {
    let device_id = match single_header(headers, HDR_DEVICE) {
        Ok(Some(value)) if !value.trim().is_empty() => value.trim().to_string(),
        _ => return Err(ProofFailure::request("缺少或畸形设备证明请求头")),
    };
    let timestamp_raw = match single_header(headers, HDR_TIMESTAMP) {
        Ok(Some(value)) if !value.trim().is_empty() => value.trim(),
        _ => return Err(ProofFailure::request("缺少或畸形设备证明请求头")),
    };
    let Ok(timestamp_ms) = timestamp_raw.parse::<u64>() else {
        return Err(ProofFailure::request("设备请求时间戳非法"));
    };
    let nonce = match single_header(headers, HDR_NONCE) {
        Ok(Some(value)) if !value.is_empty() => value.to_string(),
        _ => return Err(ProofFailure::request("缺少或畸形设备证明请求头")),
    };
    let signature = match single_header(headers, HDR_SIGNATURE) {
        Ok(Some(value)) if !value.is_empty() => value.to_string(),
        _ => return Err(ProofFailure::request("缺少或畸形设备证明请求头")),
    };
    let request = hivepost_core::workspace_vault::WorkspaceRequestSignature {
        method: method.to_string(),
        path: path.to_string(),
        workspace_id: workspace_id_for_sig.to_string(),
        device_id: device_id.clone(),
        timestamp_ms,
        nonce: nonce.clone(),
        body_sha256: workspace_request_body_sha256(body),
    };
    if request.validate_fields().is_err() {
        return Err(ProofFailure {
            device_id: Some(device_id),
            ..ProofFailure::request("设备请求签名头字段非法")
        });
    }
    let device = match state
        .e2ee
        .get_device_for_proof(&session.account_id, &device_id)
        .await
    {
        Ok(device) => device,
        Err(error) => {
            return Err(ProofFailure::from_error(&error, Some(device_id)));
        }
    };
    let now = now_ms();
    if let Err(error) = verify_workspace_request_at(
        &device.sig_public_key,
        &request,
        &signature,
        now,
        REQUEST_TIMESTAMP_WINDOW_MS,
    ) {
        let replay = error.code() == Some("workspace.request-replay");
        return Err(ProofFailure {
            status: if replay {
                StatusCode::CONFLICT
            } else {
                StatusCode::UNAUTHORIZED
            },
            code: if replay {
                "workspace.request-replay"
            } else {
                "workspace.request"
            },
            message: "设备请求签名校验失败或时间戳超出 ±5 分钟窗口".to_string(),
            device_id: Some(device_id),
        });
    }
    // ADR 0106：nonce 由 PG 共享表防重放（TTL 10 分钟，跨实例/重启生效）；存储故障 fail-closed。
    if let Err(error) = state
        .e2ee
        .record_device_request_nonce(&device_id, &request.nonce)
        .await
    {
        let replay = error.code == "workspace.request-replay";
        return Err(ProofFailure {
            status: if replay {
                StatusCode::CONFLICT
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            code: if replay {
                "workspace.request-replay"
            } else {
                "platform.unavailable"
            },
            message: if replay {
                "设备请求 nonce 在窗口内重放".to_string()
            } else {
                "平台服务暂不可用".to_string()
            },
            device_id: Some(device_id),
        });
    }
    Ok(device)
}

async fn require_route_device_access(
    state: &PlatformWebState,
    session: &PlatformSession,
    device_id: &str,
    workspace_id: &str,
    require_member: bool,
    action: &str,
    request_id: &str,
) -> Result<(), Response> {
    match state
        .e2ee
        .check_signed_route_access(&session.account_id, device_id, workspace_id, require_member)
        .await
    {
        Ok(()) => Ok(()),
        Err(error) => Err(deny(
            state,
            session,
            Some(workspace_id),
            action,
            ProofFailure::from_error(&error, Some(device_id.to_string())),
            request_id,
        )
        .await),
    }
}

// -------------------- 请求体 DTO --------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisterRootBody {
    root_public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterDeviceBody {
    credential: DeviceCredential,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateOrdinaryWorkspaceBody {
    slug: String,
    name: String,
    #[serde(default)]
    workspace_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateWorkspaceBody {
    slug: String,
    name: String,
    #[serde(default)]
    workspace_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InitializeBody {
    directory: WorkspaceDirectory,
    envelope: WorkspaceKeyEnvelope,
    recovery_package: WorkspaceRecoveryPackage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryBody {
    directory: WorkspaceDirectory,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateInvitationBody {
    invitee_account_id: String,
    role: String,
    #[serde(default)]
    history_scope: Option<String>,
    #[serde(default)]
    grant_history: Option<bool>,
    #[serde(default)]
    expires_in_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeBody {
    envelope: WorkspaceKeyEnvelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryPackageBody {
    package: WorkspaceRecoveryPackage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoveryClaimBody {
    claim: Value,
    directory: Value,
    envelopes: Vec<Value>,
    recovery_package: Value,
}

struct ParsedRecoveryClaimPayload {
    claim: WorkspaceRecoveryClaim,
    directory: WorkspaceDirectory,
    envelopes: Vec<WorkspaceKeyEnvelope>,
    recovery_package: WorkspaceRecoveryPackage,
    request_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteWorkspaceBody {
    confirm_name: String,
    #[serde(default)]
    retention_days: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetWorkspacePluginBody {
    enabled: bool,
    #[serde(default)]
    granted_permissions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspacePluginAppRunBody {
    input: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspacePluginEngineRunBody {
    #[serde(default)]
    label: Option<String>,
    input: String,
}

// -------------------- 账号与设备（实例级，平台会话） --------------------

/// `GET /api/account/root`：只读返回当前账号已登记账号根（无需设备签名）；
/// 未登记返回 404 `workspace.device-credential`（ADR 0104 §4.1）。
async fn get_account_root(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    match state.e2ee.get_account_root(&session.account_id).await {
        Ok(Some(view)) => Json(view).into_response(),
        Ok(None) => json_error(
            StatusCode::NOT_FOUND,
            "workspace.device-credential",
            "账号根尚未登记",
        ),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "account.root.read",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn register_account_root(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let parsed: RegisterRootBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .register_account_root(RegisterAccountRootRequest {
            account_id: session.account_id.clone(),
            root_public_key: parsed.root_public_key,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "account.root.register",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn register_device(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let parsed: RegisterDeviceBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .register_device(RegisterDeviceRequest {
            actor_account_id: session.account_id.clone(),
            credential: parsed.credential,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "account.device.register",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn list_account_devices(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    match state.e2ee.list_account_devices(&session.account_id).await {
        Ok(devices) => Json(json!({ "devices": devices })).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "account.device.list",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn revoke_device(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(device_id): AxumPath<String>,
) -> Response {
    match state
        .e2ee
        .revoke_device(RevokeDeviceRequest {
            actor_account_id: session.account_id.clone(),
            device_id,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "account.device.revoke",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

// -------------------- 工作区读取与创建 --------------------

async fn list_workspaces(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    match state.e2ee.list_workspaces(&session.account_id).await {
        Ok(workspaces) => Json(json!({ "workspaces": workspaces })).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "workspace.list",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn get_workspace(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(workspace_id): AxumPath<String>,
) -> Response {
    match state
        .e2ee
        .get_workspace_detail(&session.account_id, &workspace_id)
        .await
    {
        Ok(detail) => {
            let role = detail.role.as_deref();
            let full = matches!(role, Some("workspace_owner") | Some("workspace_admin"));
            let editor = role == Some("workspace_editor");
            let mut body = json!({
                "workspace": detail.workspace,
                "role": detail.role,
                "metadataOnly": detail.metadata_only,
                "directoryHead": detail.directory_head,
            });
            if !detail.metadata_only {
                if full || editor {
                    body["members"] = json!(detail.members);
                }
                if full {
                    body["keyEpochs"] = json!(detail.key_epochs);
                }
            }
            Json(body).into_response()
        }
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                "workspace.read",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn create_workspace_ordinary(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let parsed: CreateOrdinaryWorkspaceBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .create_workspace_ordinary(CreateOrdinaryWorkspaceRequest {
            actor_account_id: session.account_id.clone(),
            workspace_id: parsed.workspace_id,
            slug: parsed.slug,
            name: parsed.name,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(record) => Json(record).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "workspace.created",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn create_workspace(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.created";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let parsed: CreateWorkspaceBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let workspace_id_for_sig = parsed.workspace_id.clone().unwrap_or_default();
    let workspace_opt = parsed.workspace_id.clone();
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id_for_sig,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                workspace_opt.as_deref(),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    match state
        .e2ee
        .create_workspace_e2ee(CreateWorkspaceRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: parsed.workspace_id,
            slug: parsed.slug,
            name: parsed.name,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(record) => {
            let workspace_id = record.id.clone();
            let _ = workspace_id;
            Json(record).into_response()
        }
        Err(error) => {
            deny_error(
                &state,
                &session,
                workspace_opt.as_deref(),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn initialize_workspace(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.initialized";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: InitializeBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .initialize_workspace_e2ee(InitializeWorkspaceRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            directory: parsed.directory,
            envelope: parsed.envelope,
            recovery_package: parsed.recovery_package,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

// -------------------- 目录与成员 --------------------

async fn get_directory(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(workspace_id): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut version = None;
    for (key, raw) in &query {
        if key != "version" {
            return json_error(
                StatusCode::BAD_REQUEST,
                "workspace.shape",
                "查询参数仅支持 version",
            );
        }
        match raw.parse::<u64>() {
            Ok(value) if value >= 1 => version = Some(value),
            _ => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "workspace.shape",
                    "version 查询参数非法",
                )
            }
        }
    }
    match state
        .e2ee
        .get_directory(&session.account_id, &workspace_id, version)
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                "workspace.directory.read",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn submit_directory(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.directory.updated";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "PUT",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: DirectoryBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .submit_directory(SubmitDirectoryRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            directory: parsed.directory,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn remove_member(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, member_account_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.directory.updated";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: DirectoryBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .remove_member(RemoveMemberRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            member_account_id,
            directory: parsed.directory,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

// -------------------- 邀请 --------------------

async fn list_my_invitations(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    match state
        .e2ee
        .list_invitations_for_account(&session.account_id)
        .await
    {
        Ok(invitations) => Json(json!({ "invitations": invitations })).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "workspace.invitation.list",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn list_workspace_invitations(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(workspace_id): AxumPath<String>,
) -> Response {
    match state
        .e2ee
        .list_invitations_for_workspace(&session.account_id, &workspace_id)
        .await
    {
        Ok(invitations) => Json(json!({ "invitations": invitations })).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                "workspace.invitation.list",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn create_invitation(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.invitation.created";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: CreateInvitationBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .create_invitation(CreateInvitationRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            invitee_account_id: parsed.invitee_account_id,
            role: parsed.role,
            history_scope: parsed
                .history_scope
                .unwrap_or_else(|| "from_now".to_string()),
            grant_history: parsed.grant_history.unwrap_or(false),
            expires_in_secs: parsed.expires_in_secs,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn accept_invitation(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, invitation_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.member.joined";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    // 被邀请账号尚未成为成员：由邀请记录 + active 设备 + 目录包含该设备授权。
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        false,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    match state
        .e2ee
        .accept_invitation(AcceptInvitationRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            invitation_id,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn revoke_invitation(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, invitation_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.invitation.revoked";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    match state
        .e2ee
        .revoke_invitation(RevokeInvitationRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            invitation_id,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

// -------------------- 信封与恢复包 --------------------

async fn submit_envelope(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.key-envelope.created";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: EnvelopeBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .submit_envelope(SubmitEnvelopeRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            envelope: parsed.envelope,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn list_envelopes_mine(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let action = "workspace.key-envelope.read";
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "GET",
        uri.path(),
        &workspace_id,
        &[],
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    match state
        .e2ee
        .list_envelopes_for_device(&session.account_id, &proof.device_id, &workspace_id)
        .await
    {
        Ok(envelopes) => Json(json!({
            "workspaceId": workspace_id,
            "deviceId": proof.device_id,
            "envelopes": envelopes,
        }))
        .into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn put_recovery_package(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.recovery-package.updated";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "PUT",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: RecoveryPackageBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .submit_recovery_package(SubmitRecoveryPackageRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            package: parsed.package,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn get_recovery_package(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let action = "workspace.recovery-package.read";
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "GET",
        uri.path(),
        &workspace_id,
        &[],
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    match state
        .e2ee
        .get_latest_recovery_package(&session.account_id, &proof.device_id, &workspace_id)
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

// -------------------- 工作区恢复模式读取与恢复准入（ADR 0104 §4.2/§4.3） --------------------

async fn get_recovery_package_for_recovery(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(peer): Extension<PeerInfo>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let action = "workspace.recovery.read";
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "GET",
        uri.path(),
        &workspace_id,
        &[],
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Some(response) = recovery_rate_limited_response(
        &state,
        &session,
        &peer,
        &workspace_id,
        action,
        &proof.device_id,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    match state
        .e2ee
        .get_recovery_package_for_recovery(&session.account_id, &proof.device_id, &workspace_id)
        .await
    {
        Ok(view) => Json(view).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn submit_recovery_claim(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(peer): Extension<PeerInfo>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.recovery.claim";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    let parsed_body: RecoveryClaimBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(_) => {
            if let Some(response) = recovery_rate_limited_response(
                &state,
                &session,
                &peer,
                &workspace_id,
                action,
                &proof.device_id,
                &request_ctx.request_id,
            )
            .await
            {
                return response;
            }
            return deny_with_status(
                &state,
                &session,
                &workspace_id,
                action,
                StatusCode::BAD_REQUEST,
                "workspace.shape",
                "请求体不是合法 JSON、缺少必填字段或含未知字段",
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await;
        }
    };
    let parsed = match parse_recovery_claim_payload(&parsed_body, &proof.sig_public_key) {
        Ok(parsed) => parsed,
        Err((status, code, message)) => {
            if let Some(response) = recovery_rate_limited_response(
                &state,
                &session,
                &peer,
                &workspace_id,
                action,
                &proof.device_id,
                &request_ctx.request_id,
            )
            .await
            {
                return response;
            }
            return deny_with_status(
                &state,
                &session,
                &workspace_id,
                action,
                status,
                code,
                message,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await;
        }
    };
    if parsed.claim.account_id != session.account_id {
        if let Some(response) = recovery_rate_limited_response(
            &state,
            &session,
            &peer,
            &workspace_id,
            action,
            &proof.device_id,
            &request_ctx.request_id,
        )
        .await
        {
            return response;
        }
        return deny_with_status(
            &state,
            &session,
            &workspace_id,
            action,
            StatusCode::FORBIDDEN,
            "workspace.forbidden",
            "claim.accountId 与当前会话账号不一致",
            Some(&proof.device_id),
            &request_ctx.request_id,
        )
        .await;
    }
    if parsed.claim.new_device_id != proof.device_id {
        if let Some(response) = recovery_rate_limited_response(
            &state,
            &session,
            &peer,
            &workspace_id,
            action,
            &proof.device_id,
            &request_ctx.request_id,
        )
        .await
        {
            return response;
        }
        return deny_with_status(
            &state,
            &session,
            &workspace_id,
            action,
            StatusCode::FORBIDDEN,
            "workspace.recovery-denied",
            "claim.newDeviceId 与设备请求证明不一致",
            Some(&proof.device_id),
            &request_ctx.request_id,
        )
        .await;
    }
    // 幂等快速路径：命中同 claimId + 同语义指纹时原字节返回，不计数/不写审计/不受限。
    match state
        .e2ee
        .lookup_recovery_claim(&workspace_id, &parsed.claim.claim_id)
        .await
    {
        Ok(Some(existing)) => {
            if existing.request_sha256 == parsed.request_sha256 {
                return raw_json_ok(existing.result_json);
            }
            return deny_with_status(
                &state,
                &session,
                &workspace_id,
                action,
                StatusCode::CONFLICT,
                "workspace.recovery-conflict",
                "同一 claimId 的请求内容与已接受记录不一致",
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await;
        }
        Ok(None) => {}
        Err(error) => {
            if let Some(response) = recovery_rate_limited_response(
                &state,
                &session,
                &peer,
                &workspace_id,
                action,
                &proof.device_id,
                &request_ctx.request_id,
            )
            .await
            {
                return response;
            }
            return deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await;
        }
    }
    if let Some(response) = recovery_rate_limited_response(
        &state,
        &session,
        &peer,
        &workspace_id,
        action,
        &proof.device_id,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    match state
        .e2ee
        .submit_recovery_claim(SubmitRecoveryClaimRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            claim: parsed.claim,
            directory: parsed.directory,
            envelopes: parsed.envelopes,
            recovery_package: parsed.recovery_package,
            request_sha256: parsed.request_sha256,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(outcome) => raw_json_ok(outcome.result_json),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

// -------------------- 工作区密文对象 --------------------

fn parse_object_metadata_header(headers: &HeaderMap) -> Result<Option<Value>, Response> {
    let raw = match single_header(headers, HDR_OBJECT_METADATA_B64) {
        Ok(None) => return Ok(None),
        Ok(Some(value)) => value.trim(),
        Err(()) => {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                "workspace.shape",
                "对象 metadata 请求头重复",
            ))
        }
    };
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() > MAX_OBJECT_METADATA_B64_LEN {
        return Err(json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace.quota",
            "对象 metadata 超过上限",
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|_| {
            json_error(
                StatusCode::BAD_REQUEST,
                "workspace.shape",
                "对象 metadata 不是合法 base64",
            )
        })?;
    if decoded.len() > MAX_OBJECT_METADATA_BYTES {
        return Err(json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace.quota",
            "对象 metadata 超过 8 KiB 上限",
        ));
    }
    let value: Value = serde_json::from_slice(&decoded).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "workspace.shape",
            "对象 metadata 不是合法 JSON",
        )
    })?;
    if !value.is_object() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "workspace.shape",
            "对象 metadata 必须是 JSON 对象",
        ));
    }
    Ok(Some(value))
}

async fn put_object(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, object_key_raw)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.object.put";
    let object_key = object_key_raw.trim_start_matches('/').to_string();
    let body = match read_body_bytes(body, "workspace.object-too-large") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "PUT",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let metadata = match parse_object_metadata_header(&headers) {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    if let Ok(parsed_container) = hivepost_core::workspace_vault::parse_workspace_object(&body) {
        if parsed_container.header.object_key != object_key {
            return deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                WorkspaceError::new("workspace.object", "对象路径与容器 objectKey 不一致"),
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await;
        }
    }
    match state
        .e2ee
        .put_object(PutObjectRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            container: body.to_vec(),
            metadata,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn delete_object(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, object_key_raw)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let action = "workspace.object.deleted";
    let object_key = object_key_raw.trim_start_matches('/').to_string();
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "DELETE",
        uri.path(),
        &workspace_id,
        &[],
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    match state
        .e2ee
        .delete_object(DeleteObjectRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            object_key,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn get_object_bytes(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, object_key_raw)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let action = "workspace.object.read";
    let object_key = object_key_raw.trim_start_matches('/').to_string();
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "GET",
        uri.path(),
        &workspace_id,
        &[],
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    match state
        .e2ee
        .get_object_bytes(
            &session.account_id,
            &proof.device_id,
            &workspace_id,
            &object_key,
        )
        .await
    {
        Ok(bytes) => {
            let mut response = Response::new(Body::from(bytes));
            *response.status_mut() = StatusCode::OK;
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn list_objects(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(workspace_id): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    match state
        .e2ee
        .list_objects(&session.account_id, &workspace_id)
        .await
    {
        Ok(records) => {
            // 可选 `?purpose=export|import`：尽力而为的活动标记（ADR 0110 §5.8）。
            // 仅 Owner/Admin 可触发；服务端当场自算对象计数/总字节/密文清单摘要并写入
            // `workspace.exported` / `workspace.imported`。该标记只表示触发者在此时刻获取了
            // 导出/导入所需的对象清单（服务端记录了该时刻的清单摘要），不代表导出包已生成、
            // 落盘、校验或离开实例；可因重试/重放重复产生，非取证级，不作为安全事件取证或
            // 防抵赖依据。未知 purpose 忽略；审计写失败则列表请求失败（fail-closed）。
            if let Some(purpose) = query.get("purpose") {
                if purpose == "export" || purpose == "import" {
                    if let Err(error) = state
                        .e2ee
                        .record_workspace_export_import_audit(
                            &session.account_id,
                            &workspace_id,
                            purpose,
                            &request_ctx.request_id,
                        )
                        .await
                    {
                        return deny_error(
                            &state,
                            &session,
                            Some(&workspace_id),
                            if purpose == "export" {
                                "workspace.exported"
                            } else {
                                "workspace.imported"
                            },
                            error,
                            None,
                            &request_ctx.request_id,
                        )
                        .await;
                    }
                }
            }
            let objects: Vec<Value> = records
                .into_iter()
                .map(|record| {
                    json!({
                        "workspaceId": record.workspace_id,
                        "objectKey": record.object_key,
                        "objectType": record.object_type,
                        "keyEpoch": record.key_epoch,
                        "cipherSha256": record.cipher_sha256,
                        "byteSize": record.byte_size,
                        "metadata": record.metadata,
                        "createdAtMs": record.created_at_ms,
                    })
                })
                .collect();
            let mut response =
                Json(json!({ "workspaceId": workspace_id, "objects": objects })).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                "workspace.object.list",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

// -------------------- 工作区插件作用域（S1 2C，ADR 0101 §4.8） --------------------

fn inspect_plugin_instance_gate(
    view: &PluginView,
    required_permissions: &[String],
) -> Result<(), WorkspaceError> {
    if view.manifest.runs == "remote-entry" {
        return Err(WorkspaceError::new(
            "workspace.unsupported",
            "工作区插件作用域暂不支持远程入口插件",
        ));
    }
    if !view.enabled {
        return Err(WorkspaceError::new(
            "workspace.plugin-unavailable",
            "插件未在实例级启用",
        ));
    }
    for permission in required_permissions {
        if !view.manifest.declares_permission(permission) {
            return Err(WorkspaceError::new(
                "workspace.plugin-permission",
                "插件清单未声明所需权限",
            ));
        }
        if !view
            .granted_permissions
            .iter()
            .any(|item| item == permission)
        {
            return Err(WorkspaceError::new(
                "workspace.plugin-permission",
                "实例级未授予插件所需权限",
            ));
        }
        let tier = view
            .permission_tiers
            .get(permission)
            .map(String::as_str)
            .unwrap_or("");
        if tier != "permanent" {
            return Err(WorkspaceError::new(
                "workspace.plugin-permission",
                "工作区插件执行需要实例级永久授权",
            ));
        }
    }
    Ok(())
}

fn installed_plugin_views(state: &PlatformWebState) -> Result<Vec<PluginView>, Response> {
    let kernel = state.kernel.lock().map_err(|_| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "kernel.unavailable",
            "内核状态锁不可用",
        )
    })?;
    kernel
        .state()
        .map(|view| view.installed)
        .map_err(super::workspace::kernel_error_response)
}

async fn audit_plugin_success(
    state: &PlatformWebState,
    session: &PlatformSession,
    workspace_id: &str,
    request_id: &str,
    action: &str,
    plugin_id: &str,
    detail: Value,
) {
    state
        .auth
        .record_workspace_audit(
            workspace_id,
            &session.account_id,
            action,
            "success",
            request_id,
            Some("plugin"),
            Some(plugin_id),
            detail,
        )
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn kernel_plugin_error_response(
    state: &PlatformWebState,
    session: &PlatformSession,
    workspace_id: &str,
    action: &str,
    device_id: &str,
    request_ctx: &RequestContext,
    error: hivepost_core::KernelError,
) -> Response {
    let code = error.code().unwrap_or("workspace.plugin");
    state
        .e2ee
        .audit_access_denied(
            Some(workspace_id),
            &session.account_id,
            action,
            code,
            Some(device_id),
            &request_ctx.request_id,
        )
        .await;
    super::workspace::kernel_error_response(error)
}

/// 工作区已启用/已授权 + 实例级插件门控（AND 关系）：任一不满足即拒绝并写拒绝审计。
#[allow(clippy::too_many_arguments)]
async fn authorize_plugin_execution_or_deny(
    state: &PlatformWebState,
    session: &PlatformSession,
    workspace_id: &str,
    plugin_id: &str,
    min_role: WorkspacePluginMinRole,
    required_permissions: &[String],
    allow_archived: bool,
    action: &str,
    device_id: &str,
    request_id: &str,
) -> Result<(), Response> {
    if let Err(error) = state
        .e2ee
        .authorize_workspace_plugin_execution(
            &session.account_id,
            workspace_id,
            plugin_id,
            min_role,
            required_permissions,
            allow_archived,
        )
        .await
    {
        return Err(deny_error(
            state,
            session,
            Some(workspace_id),
            action,
            error,
            Some(device_id),
            request_id,
        )
        .await);
    }
    let gate = {
        let kernel = match state.kernel.lock() {
            Ok(kernel) => kernel,
            Err(_) => {
                return Err(json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "kernel.unavailable",
                    "内核状态锁不可用",
                ));
            }
        };
        match kernel.state() {
            Ok(view) => match view.installed.iter().find(|p| p.manifest.id == plugin_id) {
                Some(plugin) => inspect_plugin_instance_gate(plugin, required_permissions),
                None => Err(WorkspaceError::new(
                    "workspace.plugin-not-installed",
                    "插件未在实例级安装",
                )),
            },
            Err(error) => return Err(super::workspace::kernel_error_response(error)),
        }
    };
    if let Err(error) = gate {
        return Err(deny_error(
            state,
            session,
            Some(workspace_id),
            action,
            error,
            Some(device_id),
            request_id,
        )
        .await);
    }
    Ok(())
}

async fn list_workspace_plugins(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(workspace_id): AxumPath<String>,
) -> Response {
    let view = match state
        .e2ee
        .list_workspace_plugins(&session.account_id, &workspace_id)
        .await
    {
        Ok(view) => view,
        Err(error) => {
            return deny_error(
                &state,
                &session,
                Some(&workspace_id),
                "workspace.plugin.list",
                error,
                None,
                &request_ctx.request_id,
            )
            .await;
        }
    };
    let installed = match installed_plugin_views(&state) {
        Ok(views) => views,
        Err(response) => return response,
    };
    let mut by_id: BTreeMap<String, &WorkspacePluginRecord> = BTreeMap::new();
    for record in &view.plugins {
        by_id.insert(record.plugin_id.clone(), record);
    }
    let mut entries: Vec<(String, Value)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for plugin in &installed {
        let id = plugin.manifest.id.clone();
        seen.insert(id.clone());
        let workspace = match by_id.get(&id) {
            Some(record) => json!({
                "enabled": record.enabled,
                "grantedPermissions": record.granted_permissions,
                "updatedBy": record.updated_by,
                "updatedAtMs": record.updated_at_ms,
            }),
            None => json!({
                "enabled": false,
                "grantedPermissions": [],
                "updatedBy": null,
                "updatedAtMs": null,
            }),
        };
        let declared: Vec<Value> = plugin
            .manifest
            .permissions
            .iter()
            .map(|permission| json!({ "id": permission.id, "why": permission.why }))
            .collect();
        entries.push((
            id.clone(),
            json!({
                "pluginId": id,
                "installed": true,
                "name": plugin.manifest.name,
                "version": plugin.manifest.version,
                "runs": plugin.manifest.runs,
                "instanceEnabled": plugin.enabled,
                "declaredPermissions": declared,
                "workspace": workspace,
            }),
        ));
    }
    for record in &view.plugins {
        if seen.contains(&record.plugin_id) {
            continue;
        }
        entries.push((
            record.plugin_id.clone(),
            json!({
                "pluginId": record.plugin_id,
                "installed": false,
                "name": null,
                "version": null,
                "runs": null,
                "instanceEnabled": false,
                "declaredPermissions": [],
                "workspace": {
                    "enabled": record.enabled,
                    "grantedPermissions": record.granted_permissions,
                    "updatedBy": record.updated_by,
                    "updatedAtMs": record.updated_at_ms,
                },
            }),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let plugins: Vec<Value> = entries.into_iter().map(|(_, value)| value).collect();
    Json(json!({
        "workspaceId": view.workspace_id,
        "role": view.role,
        "plugins": plugins,
    }))
    .into_response()
}

async fn set_workspace_plugin(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, plugin_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.plugin.updated";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "PUT",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: SetWorkspacePluginBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    if let Err(error) = validate_workspace_plugin_id(&plugin_id) {
        return deny_error(
            &state,
            &session,
            Some(&workspace_id),
            action,
            error,
            Some(&proof.device_id),
            &request_ctx.request_id,
        )
        .await;
    }
    if parsed.enabled {
        let gate = {
            let installed = match installed_plugin_views(&state) {
                Ok(views) => views,
                Err(response) => return response,
            };
            match installed.iter().find(|p| p.manifest.id == plugin_id) {
                Some(view) => match inspect_plugin_instance_gate(view, &[]) {
                    Ok(()) => {
                        let mut undeclared = false;
                        for permission in &parsed.granted_permissions {
                            if !view.manifest.declares_permission(permission.trim()) {
                                undeclared = true;
                                break;
                            }
                        }
                        if undeclared {
                            Err(WorkspaceError::new(
                                "workspace.plugin",
                                "权限未在插件清单中声明",
                            ))
                        } else {
                            Ok(())
                        }
                    }
                    Err(error) => Err(error),
                },
                None => Err(WorkspaceError::new(
                    "workspace.plugin-not-installed",
                    "插件未在实例级安装",
                )),
            }
        };
        if let Err(error) = gate {
            return deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await;
        }
    }
    match state
        .e2ee
        .set_workspace_plugin(SetWorkspacePluginRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            plugin_id,
            enabled: parsed.enabled,
            granted_permissions: parsed.granted_permissions,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(record) => Json(record).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn open_workspace_plugin(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, plugin_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.plugin.opened";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    if !body.is_empty() && body.as_ref() != b"{}" {
        return json_error(
            StatusCode::BAD_REQUEST,
            "workspace.shape",
            "请求体必须为空或 {}",
        );
    }
    if let Err(response) = authorize_plugin_execution_or_deny(
        &state,
        &session,
        &workspace_id,
        &plugin_id,
        WorkspacePluginMinRole::Viewer,
        &[],
        true,
        action,
        &proof.device_id,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let outcome = {
        let mut kernel = match state.kernel.lock() {
            Ok(kernel) => kernel,
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "kernel.unavailable",
                    "内核状态锁不可用",
                )
            }
        };
        kernel.open_panel_for_host(&plugin_id)
    };
    match outcome {
        Ok(panel) => {
            audit_plugin_success(
                &state,
                &session,
                &workspace_id,
                &request_ctx.request_id,
                action,
                &plugin_id,
                json!({ "pluginId": plugin_id }),
            )
            .await;
            Json(panel).into_response()
        }
        Err(error) => {
            kernel_plugin_error_response(
                &state,
                &session,
                &workspace_id,
                action,
                &proof.device_id,
                &request_ctx,
                error,
            )
            .await
        }
    }
}

async fn run_workspace_plugin_app(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, plugin_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.plugin.app.run";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: WorkspacePluginAppRunBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let required = vec!["read-local".to_string()];
    if let Err(response) = authorize_plugin_execution_or_deny(
        &state,
        &session,
        &workspace_id,
        &plugin_id,
        WorkspacePluginMinRole::Editor,
        &required,
        false,
        action,
        &proof.device_id,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let username = session.username.clone();
    let outcome = {
        let mut kernel = match state.kernel.lock() {
            Ok(kernel) => kernel,
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "kernel.unavailable",
                    "内核状态锁不可用",
                )
            }
        };
        kernel.run_app_workspace_scoped(&plugin_id, &parsed.input, &username)
    };
    match outcome {
        Ok(result) => {
            audit_plugin_success(
                &state,
                &session,
                &workspace_id,
                &request_ctx.request_id,
                action,
                &plugin_id,
                json!({ "pluginId": plugin_id }),
            )
            .await;
            Json(json!({ "result": result })).into_response()
        }
        Err(error) => {
            kernel_plugin_error_response(
                &state,
                &session,
                &workspace_id,
                action,
                &proof.device_id,
                &request_ctx,
                error,
            )
            .await
        }
    }
}

async fn run_workspace_plugin_engine(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath((workspace_id, plugin_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.plugin.engine.run";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "POST",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: WorkspacePluginEngineRunBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let required = vec!["read-local".to_string()];
    if let Err(response) = authorize_plugin_execution_or_deny(
        &state,
        &session,
        &workspace_id,
        &plugin_id,
        WorkspacePluginMinRole::Editor,
        &required,
        false,
        action,
        &proof.device_id,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let label = parsed.label.unwrap_or_else(|| "input.txt".to_string());
    let outcome = {
        let mut kernel = match state.kernel.lock() {
            Ok(kernel) => kernel,
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "kernel.unavailable",
                    "内核状态锁不可用",
                )
            }
        };
        kernel.run_engine_workspace_scoped(&plugin_id, &label, &parsed.input)
    };
    match outcome {
        Ok(result) => {
            audit_plugin_success(
                &state,
                &session,
                &workspace_id,
                &request_ctx.request_id,
                action,
                &plugin_id,
                json!({ "pluginId": plugin_id }),
            )
            .await;
            Json(json!({ "result": result })).into_response()
        }
        Err(error) => {
            kernel_plugin_error_response(
                &state,
                &session,
                &workspace_id,
                action,
                &proof.device_id,
                &request_ctx,
                error,
            )
            .await
        }
    }
}

// -------------------- 工作区删除与平台管理 --------------------

async fn delete_workspace(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let action = "workspace.deleted";
    let body = match read_body_bytes(body, "workspace.quota") {
        Ok(body) => body,
        Err(response) => return response,
    };
    let proof = match verify_device_proof(
        &state,
        &session,
        &headers,
        "DELETE",
        uri.path(),
        &workspace_id,
        &body,
    )
    .await
    {
        Ok(device) => device,
        Err(failure) => {
            return deny(
                &state,
                &session,
                Some(&workspace_id),
                action,
                failure,
                &request_ctx.request_id,
            )
            .await
        }
    };
    if let Err(response) = require_route_device_access(
        &state,
        &session,
        &proof.device_id,
        &workspace_id,
        true,
        action,
        &request_ctx.request_id,
    )
    .await
    {
        return response;
    }
    let parsed: DeleteWorkspaceBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state
        .e2ee
        .delete_workspace(DeleteWorkspaceRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: proof.device_id.clone(),
            workspace_id: workspace_id.clone(),
            confirm_name: parsed.confirm_name,
            retention_days: parsed.retention_days,
            request_id: request_ctx.request_id.clone(),
        })
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                action,
                error,
                Some(&proof.device_id),
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn admin_purge_workspaces(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    // protected_guard 已校验 instance_admin + CSRF；到期清理以服务器当前时钟触发。
    let as_of_ms = now_ms().min(i64::MAX as u64) as i64;
    match state.e2ee.purge_expired_deleted_workspaces(as_of_ms).await {
        Ok(reports) => Json(json!({ "purged": reports })).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                None,
                "workspace.purged",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}

async fn admin_restore_workspace_access(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(workspace_id): AxumPath<String>,
) -> Response {
    match state
        .e2ee
        .restore_deleted_workspace_access(
            &session.account_id,
            &workspace_id,
            &request_ctx.request_id,
        )
        .await
    {
        Ok(record) => Json(record).into_response(),
        Err(error) => {
            deny_error(
                &state,
                &session,
                Some(&workspace_id),
                "workspace.delete.access-restored",
                error,
                None,
                &request_ctx.request_id,
            )
            .await
        }
    }
}
