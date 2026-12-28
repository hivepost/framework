//! S2-C Runtime A 通用分发网关与只读页面/资产路由（ADR 0109 §4.3、§5.2、§7.3）。
//!
//! 挂载在平台 `protected` 组（Host/Origin、平台会话、写请求 CSRF/Content-Type 守卫之后）：
//! - `ANY /api/apps/{app_id}/workspaces/{workspace_id}/{*path}`：工作区/成员/角色门控 →
//!   应用安装/启用/同意门控 → 清单路由匹配 → 基础角色到应用角色映射/权限 → 窄 SDK 能力门控；
//! - `GET /apps/{workspace_id}/{app_id}` 与 `/assets/{*path}`：成员 + 应用启用后读取快照白名单 UI。
//!
//! 每请求独立作用域事务（成功提交，错误/超时/panic 回滚）；模块调用带墙钟超时与
//! `catch_unwind` 边界；拒绝审计在独立事务提交且 `detail` 仅白名单字段；错误响应统一
//! `{error, code}` 固定脱敏消息，不泄露 SQL/表名/行值/请求体/查询串/头/堆栈/路径。

use super::super::auth::PlatformSession;
use super::super::db::{begin_scoped_tx, DbScope};
use super::super::logging::{RequestContext, RequestLogContext};
use super::super::web::PlatformWebState;
use super::super::PlatformError;
use super::manifest::{
    app_err, parse_app_manifest, parse_strict_json_bytes, AppManifest, AppRoute,
    PLATFORM_MAX_REQUEST_BYTES,
};
use super::runtime::{AppRequestContext, AppRuntimeRegistry};
use super::sdk::AppSdk;
use super::snapshot::{read_snapshot_index, read_snapshot_ui_file, snapshot_root};
use axum::body::{to_bytes, Body, Bytes};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Extension, Json, Router};
use futures_util::FutureExt;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::{Client, Transaction};

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route(
            "/api/apps/{app_id}/workspaces/{workspace_id}/{*path}",
            any(app_api_dispatch),
        )
        .route(
            "/api/apps/{app_id}/workspaces/{workspace_id}",
            any(app_api_root_dispatch),
        )
        .route("/apps/{workspace_id}/{app_id}", get(app_page))
        .route(
            "/apps/{workspace_id}/{app_id}/assets/{*path}",
            get(app_asset),
        )
}

// ───────────────────────── 错误映射/响应辅助 ─────────────────────────

fn internal_error() -> PlatformError {
    app_err("internal.error", "内部错误，请稍后重试")
}

fn workspace_forbidden() -> PlatformError {
    app_err("workspace.forbidden", "工作区不存在或无权访问")
}

fn workspace_deleted() -> PlatformError {
    app_err("workspace.deleted", "工作区已删除或内容访问受限")
}

/// 稳定错误码 → (HTTP 状态, 固定脱敏消息)。未知码一律 `internal.error`。
pub fn error_http_status(error: &PlatformError) -> (StatusCode, &'static str, &'static str) {
    match error.code {
        "workspace.forbidden" => (
            StatusCode::FORBIDDEN,
            "workspace.forbidden",
            "工作区不存在或无权访问",
        ),
        "workspace.deleted" => (
            StatusCode::GONE,
            "workspace.deleted",
            "工作区已删除或内容访问受限",
        ),
        "app.not-found" => (StatusCode::NOT_FOUND, "app.not-found", "未找到应用资源"),
        "app.install-invalid" => (
            StatusCode::BAD_REQUEST,
            "app.install-invalid",
            "应用包或清单校验失败",
        ),
        "app.signature-invalid" => (
            StatusCode::FORBIDDEN,
            "app.signature-invalid",
            "应用签名校验失败",
        ),
        "app.compat" => (StatusCode::CONFLICT, "app.compat", "应用与当前平台不兼容"),
        "app.not-enabled" => (
            StatusCode::FORBIDDEN,
            "app.not-enabled",
            "应用未对当前工作区启用",
        ),
        "app.permission-denied" => (
            StatusCode::FORBIDDEN,
            "app.permission-denied",
            "应用角色无此操作权限",
        ),
        "app.capability-denied" => (
            StatusCode::FORBIDDEN,
            "app.capability-denied",
            "应用能力调用被拒绝",
        ),
        "app.data-domain-denied" => (
            StatusCode::FORBIDDEN,
            "app.data-domain-denied",
            "应用数据域访问被拒绝",
        ),
        "app.delisted" => (StatusCode::FORBIDDEN, "app.delisted", "应用已下架"),
        "app.advisory-blocked" => (
            StatusCode::FORBIDDEN,
            "app.advisory-blocked",
            "应用被安全公告阻断",
        ),
        "app.migration" => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "app.migration",
            "应用迁移或结构校验失败",
        ),
        "app.hook" => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "app.hook",
            "应用钩子执行失败",
        ),
        "app.lifecycle" => (
            StatusCode::CONFLICT,
            "app.lifecycle",
            "应用生命周期状态冲突",
        ),
        "app.quota" => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "app.quota",
            "请求超出应用配额限制",
        ),
        "app.shape" => (
            StatusCode::BAD_REQUEST,
            "app.shape",
            "应用请求参数或数据格式非法",
        ),
        "platform.unavailable" => (
            StatusCode::SERVICE_UNAVAILABLE,
            "platform.unavailable",
            "平台暂时不可用，请稍后重试",
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal.error",
            "内部错误，请稍后重试",
        ),
    }
}

pub fn platform_error_response(error: &PlatformError) -> Response {
    let (status, code, message) = error_http_status(error);
    let mut response = (status, Json(json!({ "error": message, "code": code }))).into_response();
    no_store(&mut response);
    response
}

fn no_store(response: &mut Response) {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

// ───────────────────────── 审计（白名单 detail，独立提交） ─────────────────────────

#[derive(Clone)]
struct AuditContext {
    app_id: String,
    workspace_id: String,
    account_id: String,
    request_id: String,
}

#[derive(Clone)]
struct AuditSpec {
    action: &'static str,
    code: &'static str,
    app_id: Option<String>,
    app_version: Option<String>,
    route_id: Option<String>,
}

fn sanitize_audit_app_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 6 || trimmed.len() > 40 || !trimmed.starts_with("app-") {
        return None;
    }
    if trimmed
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn audit_spec_for(
    context: &AuditContext,
    code: &'static str,
    app_version: Option<String>,
    route_id: Option<String>,
) -> Option<AuditSpec> {
    let action = match code {
        "internal.error" => return None,
        "app.permission-denied" => "app.permission-denied",
        "app.capability-denied" => "app.capability-denied",
        "app.delisted" => "app.delisted",
        "app.advisory-blocked" => "app.advisory-blocked",
        "app.data-domain-denied" => "app.data-domain-denied",
        "app.migration" => "app.migration-failed",
        "app.hook" => "app.hook-failed",
        _ => "app.api-denied",
    };
    Some(AuditSpec {
        action,
        code,
        app_id: sanitize_audit_app_id(&context.app_id),
        app_version,
        route_id,
    })
}

async fn write_audit(
    client: &mut Client,
    context: &AuditContext,
    spec: AuditSpec,
) -> Result<(), tokio_postgres::Error> {
    let tx = begin_scoped_tx(client, &DbScope::Workspace(context.workspace_id.clone())).await?;
    let mut detail = Map::new();
    detail.insert("workspaceId".to_string(), json!(context.workspace_id));
    if let Some(app_id) = spec.app_id.as_ref() {
        detail.insert("appId".to_string(), json!(app_id));
    }
    if let Some(version) = spec.app_version.as_ref() {
        detail.insert("appVersion".to_string(), json!(version));
    }
    detail.insert("code".to_string(), json!(spec.code));
    if let Some(route_id) = spec.route_id.as_ref() {
        detail.insert("routeId".to_string(), json!(route_id));
    }
    tx.execute(
        "INSERT INTO hivepost_platform.audit_events \
         (scope, workspace_id, actor_type, actor_id, action, outcome, request_id, \
          target_type, target_id, detail) \
         VALUES ('workspace', $1, 'account', $2, $3, 'denied', $4, 'app', $5, $6)",
        &[
            &context.workspace_id,
            &context.account_id,
            &spec.action,
            &context.request_id,
            &spec.app_id,
            &Value::Object(detail),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

// ───────────────────────── 通用前置门控（真实 PG，业务事务内） ─────────────────────────

struct LoadedApp {
    manifest: AppManifest,
    installed_version: String,
    server_status: String,
    artifact_sha256: String,
}

async fn workspace_gate(tx: &Transaction<'_>, workspace_id: &str) -> Result<(), PlatformError> {
    let row = tx
        .query_opt(
            "SELECT status, content_restricted FROM hivepost_platform.workspaces WHERE id = $1",
            &[&workspace_id],
        )
        .await
        .map_err(|_| internal_error())?;
    let Some(row) = row else {
        return Err(workspace_forbidden());
    };
    let status: String = row.get(0);
    let restricted: bool = row.get(1);
    if status == "deleted" || restricted {
        return Err(workspace_deleted());
    }
    Ok(())
}

async fn member_gate(
    tx: &Transaction<'_>,
    workspace_id: &str,
    account_id: &str,
) -> Result<String, PlatformError> {
    let row = tx
        .query_opt(
            "SELECT role_id, status FROM hivepost_platform.workspace_memberships \
             WHERE workspace_id = $1 AND account_id = $2",
            &[&workspace_id, &account_id],
        )
        .await
        .map_err(|_| internal_error())?;
    let Some(row) = row else {
        return Err(workspace_forbidden());
    };
    let role_id: String = row.get(0);
    let status: String = row.get(1);
    if status != "active" {
        return Err(workspace_forbidden());
    }
    Ok(role_id)
}

async fn load_app(tx: &Transaction<'_>, app_id: &str) -> Result<LoadedApp, PlatformError> {
    let row = tx
        .query_opt(
            "SELECT version, status, manifest_json, artifact_sha256 \
             FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&app_id],
        )
        .await
        .map_err(|_| internal_error())?;
    let Some(row) = row else {
        return Err(app_err("app.not-found", "未找到应用资源"));
    };
    let installed_version: String = row.get(0);
    let server_status: String = row.get(1);
    let manifest_json: String = row.get(2);
    let artifact_sha256: String = row.get(3);
    let manifest = match parse_app_manifest(manifest_json.as_bytes()) {
        Ok(manifest) => manifest,
        Err(error) if error.code == "app.compat" => return Err(error),
        Err(_) => return Err(app_err("app.migration", "应用清单不可用")),
    };
    if manifest.id != app_id || manifest.version != installed_version {
        return Err(app_err("app.migration", "应用安装记录与清单不一致"));
    }
    Ok(LoadedApp {
        manifest,
        installed_version,
        server_status,
        artifact_sha256,
    })
}

async fn enabled_gate(
    tx: &Transaction<'_>,
    workspace_id: &str,
    loaded: &LoadedApp,
) -> Result<(), PlatformError> {
    if loaded.server_status != "installed" {
        return Err(app_err("app.not-enabled", "应用未启用"));
    }
    let expected_consent = super::consent::compute_app_consent_sha256(&loaded.manifest)?;
    let row = tx
        .query_opt(
            "SELECT status, enabled_version, consent_sha256 \
             FROM hivepost_platform.workspace_apps \
             WHERE workspace_id = $1 AND app_id = $2",
            &[&workspace_id, &loaded.manifest.id],
        )
        .await
        .map_err(|_| internal_error())?;
    let Some(row) = row else {
        return Err(app_err("app.not-enabled", "工作区未启用该应用"));
    };
    let status: String = row.get(0);
    let enabled_version: Option<String> = row.get(1);
    let consent: Option<String> = row.get(2);
    if status != "enabled"
        || enabled_version.as_deref() != Some(loaded.installed_version.as_str())
        || consent.as_deref() != Some(expected_consent.as_str())
    {
        return Err(app_err("app.not-enabled", "工作区应用未启用或需要重新同意"));
    }
    Ok(())
}

// ───────────────────────── 路由匹配 ─────────────────────────

fn sanitize_route_rest(rest: &str) -> Option<String> {
    let trimmed = rest.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.ends_with('/')
        || trimmed.contains("//")
        || trimmed.contains('\\')
        || trimmed.contains('%')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
        if !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return None;
        }
    }
    Some(format!("/{trimmed}"))
}

fn match_manifest_route<'a>(
    manifest: &'a AppManifest,
    method: &str,
    rest: &str,
) -> Option<(&'a AppRoute, BTreeMap<String, String>)> {
    let path = sanitize_route_rest(rest)?;
    let incoming: Vec<&str> = path[1..].split('/').collect();
    for route in &manifest.routes {
        if route.method != method {
            continue;
        }
        let template: Vec<&str> = route.path[1..].split('/').collect();
        if template.len() != incoming.len() {
            continue;
        }
        let mut params = BTreeMap::new();
        let mut matched = true;
        for (template_segment, value_segment) in template.iter().zip(incoming.iter()) {
            if template_segment.starts_with('{') && template_segment.ends_with('}') {
                let name = &template_segment[1..template_segment.len() - 1];
                if name.is_empty()
                    || params
                        .insert(name.to_string(), value_segment.to_string())
                        .is_some()
                {
                    matched = false;
                    break;
                }
            } else if template_segment != value_segment {
                matched = false;
                break;
            }
        }
        if matched {
            return Some((route, params));
        }
    }
    None
}

// ───────────────────────── 通用分发入口 ─────────────────────────

#[derive(Clone)]
struct ApiCall {
    app_id: String,
    workspace_id: String,
    method: String,
    rest: String,
    query: BTreeMap<String, String>,
    body_bytes: Vec<u8>,
    account_id: String,
    request_id: String,
}

impl ApiCall {
    fn audit_context(&self) -> AuditContext {
        AuditContext {
            app_id: self.app_id.clone(),
            workspace_id: self.workspace_id.clone(),
            account_id: self.account_id.clone(),
            request_id: self.request_id.clone(),
        }
    }
}

enum TxOutcome {
    Committed(Response),
    Rejected {
        error: PlatformError,
        audit: Option<AuditSpec>,
    },
}

async fn rollback_reject(
    tx: Transaction<'_>,
    error: PlatformError,
    audit: Option<AuditSpec>,
) -> Result<TxOutcome, tokio_postgres::Error> {
    tx.rollback().await?;
    Ok(TxOutcome::Rejected { error, audit })
}

async fn app_api_dispatch(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
    AxumPath((app_id, workspace_id, rest)): AxumPath<(String, String, String)>,
    method: Method,
    query: Result<Query<HashMap<String, String>>, QueryRejection>,
    body: Body,
) -> Response {
    let query_map: BTreeMap<String, String> = match query {
        Ok(Query(map)) => map.into_iter().collect(),
        Err(_) => return platform_error_response(&app_err("app.shape", "查询参数非法")),
    };
    let body_bytes: Bytes = match to_bytes(body, PLATFORM_MAX_REQUEST_BYTES as usize).await {
        Ok(bytes) => bytes,
        Err(_) => return platform_error_response(&app_err("app.quota", "请求体超过平台上限")),
    };
    dispatch_api(
        state,
        session,
        request_ctx,
        log_ctx,
        app_id,
        workspace_id,
        rest,
        method,
        query_map,
        body_bytes.to_vec(),
    )
    .await
}

async fn app_api_root_dispatch(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
    AxumPath((app_id, workspace_id)): AxumPath<(String, String)>,
    method: Method,
) -> Response {
    dispatch_api(
        state,
        session,
        request_ctx,
        log_ctx,
        app_id,
        workspace_id,
        String::new(),
        method,
        BTreeMap::new(),
        Vec::new(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_api(
    state: PlatformWebState,
    session: PlatformSession,
    request_ctx: RequestContext,
    log_ctx: RequestLogContext,
    app_id: String,
    workspace_id: String,
    rest: String,
    method: Method,
    query_map: BTreeMap<String, String>,
    body_bytes: Vec<u8>,
) -> Response {
    let call = ApiCall {
        app_id,
        workspace_id: workspace_id.clone(),
        method: method.as_str().to_string(),
        rest,
        query: query_map,
        body_bytes,
        account_id: session.account_id,
        request_id: request_ctx.request_id,
    };
    log_ctx.set_workspace(&workspace_id);
    let db = state.db.clone();
    let runtime = state.app_runtime.clone();
    let timeout = state.app_request_timeout;
    let registry_path = state.app_publisher_registry.clone();
    match db
        .run(move |client| {
            let call = call.clone();
            let runtime = runtime.clone();
            let registry_path = registry_path.clone();
            Box::pin(
                async move { execute_api_tx(client, call, runtime, timeout, registry_path).await },
            )
        })
        .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => platform_error_response(&error),
        Err(_) => platform_error_response(&internal_error()),
    }
}

async fn execute_api_tx(
    client: &mut Client,
    call: ApiCall,
    runtime: Arc<AppRuntimeRegistry>,
    timeout: Duration,
    registry_path: Option<std::path::PathBuf>,
) -> Result<Result<Response, PlatformError>, tokio_postgres::Error> {
    let audit_context = call.audit_context();
    let tx_result: Result<TxOutcome, tokio_postgres::Error> = async {
        let ws = call.workspace_id.as_str();
        let tx = begin_scoped_tx(client, &DbScope::Workspace(ws.to_string())).await?;

        if let Err(error) = workspace_gate(&tx, ws).await {
            // 不存在的工区无法写入 workspace 审计外键，不伪造审计；已存在但删除/受限则审计。
            let audit = if error.code == "workspace.forbidden" {
                None
            } else {
                audit_spec_for(&audit_context, error.code, None, None)
            };
            return rollback_reject(tx, error, audit).await;
        }
        let role_id = match member_gate(&tx, ws, &call.account_id).await {
            Ok(role_id) => role_id,
            Err(error) => {
                let audit = audit_spec_for(&audit_context, error.code, None, None);
                return rollback_reject(tx, error, audit).await;
            }
        };
        let loaded = match load_app(&tx, &call.app_id).await {
            Ok(loaded) => loaded,
            Err(error) => {
                let audit = audit_spec_for(&audit_context, error.code, None, None);
                return rollback_reject(tx, error, audit).await;
            }
        };
        let installed_version = loaded.installed_version.clone();
        if let Err(error) = runtime.validate_module(&loaded.manifest) {
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                None,
            );
            return rollback_reject(tx, error, audit).await;
        }
        let Some(module) = runtime.module(&loaded.manifest.entry.runtime_module) else {
            let error = app_err("app.compat", "应用运行时模块未编入当前服务端");
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                None,
            );
            return rollback_reject(tx, error, audit).await;
        };
        if let Err(error) = super::lifecycle::check_app_registry_path(
            registry_path.as_deref(),
            &loaded.manifest,
            &loaded.artifact_sha256,
        ) {
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                None,
            );
            return rollback_reject(tx, error, audit).await;
        }
        if let Err(error) = enabled_gate(&tx, ws, &loaded).await {
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                None,
            );
            return rollback_reject(tx, error, audit).await;
        }
        // 请求前 schema/RLS 健康校验（ADR 0109 §7.4）：损坏应用返回 app.migration。
        let schema_health = match super::manifest::app_schema_name(&loaded.manifest.id) {
            Ok(schema_name) => {
                super::migrator::validate_app_schema_for_manifest(
                    &tx,
                    &schema_name,
                    &loaded.manifest,
                )
                .await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = schema_health {
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                None,
            );
            return rollback_reject(tx, error, audit).await;
        }
        let Some((route, params)) =
            match_manifest_route(&loaded.manifest, &call.method, &call.rest)
        else {
            let error = app_err("app.not-found", "未找到应用路由");
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                None,
            );
            return rollback_reject(tx, error, audit).await;
        };
        let route_id = format!("{} {}", route.method, route.path);
        let Some(app_role) = loaded.manifest.resolve_app_role(&role_id) else {
            let error = app_err("app.permission-denied", "平台角色无匹配应用角色");
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                Some(route_id.clone()),
            );
            return rollback_reject(tx, error, audit).await;
        };
        if !app_role
            .permissions
            .iter()
            .any(|permission| permission == &route.permission)
        {
            let error = app_err("app.permission-denied", "应用角色无此操作权限");
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                Some(route_id.clone()),
            );
            return rollback_reject(tx, error, audit).await;
        }
        if call.body_bytes.len() as u64 > loaded.manifest.effective_limits.max_request_bytes {
            let error = app_err("app.quota", "请求体超过应用配额");
            let audit = audit_spec_for(
                &audit_context,
                error.code,
                Some(installed_version.clone()),
                Some(route_id.clone()),
            );
            return rollback_reject(tx, error, audit).await;
        }
        let body_value: Value = if call.body_bytes.is_empty() {
            Value::Null
        } else {
            match parse_strict_json_bytes(&call.body_bytes) {
                Ok(value) => value,
                Err(_) => {
                    let error = app_err("app.shape", "请求体 JSON 非法");
                    let audit = audit_spec_for(
                        &audit_context,
                        error.code,
                        Some(installed_version.clone()),
                        Some(route_id.clone()),
                    );
                    return rollback_reject(tx, error, audit).await;
                }
            }
        };
        let sdk = match AppSdk::open(&tx, &loaded.manifest, ws).await {
            Ok(sdk) => sdk,
            Err(error) => {
                let audit = audit_spec_for(
                    &audit_context,
                    error.code,
                    Some(installed_version.clone()),
                    Some(route_id.clone()),
                );
                return rollback_reject(tx, error, audit).await;
            }
        };
        let ctx = AppRequestContext::new(
            &call.account_id,
            ws,
            &loaded.manifest.id,
            &loaded.manifest.version,
            &call.request_id,
            &call.method,
            &route.path,
            &role_id,
            &app_role.id,
            &app_role.permissions,
            &params,
            &call.query,
            &body_value,
            sdk,
        );
        let bounded = AssertUnwindSafe(module.handle_request(ctx)).catch_unwind();
        let handler_result = match tokio::time::timeout(timeout, bounded).await {
            Ok(Ok(Ok(response))) => Ok(response),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_panic)) => Err(internal_error()),
            Err(_elapsed) => Err(internal_error()),
        };
        match handler_result {
            Ok(response) => {
                if !(200..=299).contains(&response.status) {
                    return rollback_reject(tx, internal_error(), None).await;
                }
                let status = StatusCode::from_u16(response.status).unwrap_or(StatusCode::OK);
                let mut http_response = match response.body {
                    Some(body) => (status, Json(body)).into_response(),
                    None => status.into_response(),
                };
                no_store(&mut http_response);
                tx.commit().await?;
                Ok(TxOutcome::Committed(http_response))
            }
            Err(error) => {
                let audit = audit_spec_for(
                    &audit_context,
                    error.code,
                    Some(installed_version.clone()),
                    Some(route_id.clone()),
                );
                rollback_reject(tx, error, audit).await
            }
        }
    }
    .await;

    match tx_result? {
        TxOutcome::Committed(response) => Ok(Ok(response)),
        TxOutcome::Rejected { error, audit } => {
            if let Some(spec) = audit {
                write_audit(client, &audit_context, spec).await?;
            }
            Ok(Err(error))
        }
    }
}

// ───────────────────────── 只读页面与静态资源 ─────────────────────────

#[derive(Clone)]
struct PageCall {
    app_id: String,
    workspace_id: String,
    account_id: String,
    request_id: String,
}

impl PageCall {
    fn audit_context(&self) -> AuditContext {
        AuditContext {
            app_id: self.app_id.clone(),
            workspace_id: self.workspace_id.clone(),
            account_id: self.account_id.clone(),
            request_id: self.request_id.clone(),
        }
    }
}

enum PageOutcome {
    Ready(std::path::PathBuf),
    Rejected {
        error: PlatformError,
        audit: Option<AuditSpec>,
    },
}

async fn page_precheck(
    state: &PlatformWebState,
    call: PageCall,
) -> Result<std::path::PathBuf, PlatformError> {
    let audit_context = call.audit_context();
    let audit_for_tx = audit_context.clone();
    let data_dir = state.data_dir.clone();
    let db = state.db.clone();
    let runtime = state.app_runtime.clone();
    let registry_path = state.app_publisher_registry.clone();
    let outcome = match db
        .run(move |client| {
            let call = call.clone();
            let audit_for_tx = audit_for_tx.clone();
            let data_dir = data_dir.clone();
            let runtime = runtime.clone();
            let registry_path = registry_path.clone();
            Box::pin(async move {
                let ws = call.workspace_id.as_str();
                let tx = begin_scoped_tx(client, &DbScope::Workspace(ws.to_string())).await?;
                if let Err(error) = workspace_gate(&tx, ws).await {
                    let audit = if error.code == "workspace.forbidden" {
                        None
                    } else {
                        audit_spec_for(&audit_for_tx, error.code, None, None)
                    };
                    tx.rollback().await?;
                    return Ok(PageOutcome::Rejected { error, audit });
                }
                if let Err(error) = member_gate(&tx, ws, &call.account_id).await {
                    let audit = audit_spec_for(&audit_for_tx, error.code, None, None);
                    tx.rollback().await?;
                    return Ok(PageOutcome::Rejected { error, audit });
                }
                let loaded = match load_app(&tx, &call.app_id).await {
                    Ok(loaded) => loaded,
                    Err(error) => {
                        let audit = audit_spec_for(&audit_for_tx, error.code, None, None);
                        tx.rollback().await?;
                        return Ok(PageOutcome::Rejected { error, audit });
                    }
                };
                let version = loaded.installed_version.clone();
                if let Err(error) = runtime.validate_module(&loaded.manifest) {
                    let audit = audit_spec_for(&audit_for_tx, error.code, Some(version), None);
                    tx.rollback().await?;
                    return Ok(PageOutcome::Rejected { error, audit });
                }
                if let Err(error) = super::lifecycle::check_app_registry_path(
                    registry_path.as_deref(),
                    &loaded.manifest,
                    &loaded.artifact_sha256,
                ) {
                    let audit = audit_spec_for(&audit_for_tx, error.code, Some(version), None);
                    tx.rollback().await?;
                    return Ok(PageOutcome::Rejected { error, audit });
                }
                if let Err(error) = enabled_gate(&tx, ws, &loaded).await {
                    let audit = audit_spec_for(&audit_for_tx, error.code, Some(version), None);
                    tx.rollback().await?;
                    return Ok(PageOutcome::Rejected { error, audit });
                }
                let schema_health = match super::manifest::app_schema_name(&loaded.manifest.id) {
                    Ok(schema_name) => {
                        super::migrator::validate_app_schema_for_manifest(
                            &tx,
                            &schema_name,
                            &loaded.manifest,
                        )
                        .await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = schema_health {
                    let audit = audit_spec_for(&audit_for_tx, error.code, Some(version), None);
                    tx.rollback().await?;
                    return Ok(PageOutcome::Rejected { error, audit });
                }
                let root =
                    match snapshot_root(&data_dir, &loaded.manifest.id, &loaded.artifact_sha256) {
                        Ok(root) => root,
                        Err(error) => {
                            let audit =
                                audit_spec_for(&audit_for_tx, error.code, Some(version), None);
                            tx.rollback().await?;
                            return Ok(PageOutcome::Rejected { error, audit });
                        }
                    };
                tx.commit().await?;
                Ok(PageOutcome::Ready(root))
            })
        })
        .await
    {
        Ok(outcome) => outcome,
        Err(_) => return Err(internal_error()),
    };
    match outcome {
        PageOutcome::Ready(root) => Ok(root),
        PageOutcome::Rejected { error, audit } => {
            if let Some(spec) = audit {
                let audit_context = audit_context.clone();
                let _ = db
                    .run(move |client| {
                        let audit_context = audit_context.clone();
                        let spec = spec.clone();
                        Box::pin(async move { write_audit(client, &audit_context, spec).await })
                    })
                    .await;
            }
            Err(error)
        }
    }
}

async fn app_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
    AxumPath((workspace_id, app_id)): AxumPath<(String, String)>,
) -> Response {
    log_ctx.set_workspace(&workspace_id);
    let call = PageCall {
        app_id: app_id.clone(),
        workspace_id: workspace_id.clone(),
        account_id: session.account_id.clone(),
        request_id: request_ctx.request_id.clone(),
    };
    let root = match page_precheck(&state, call).await {
        Ok(root) => root,
        Err(error) => return platform_error_response(&error),
    };
    let bytes = match read_snapshot_index(&root) {
        Ok(Some(bytes)) => bytes,
        _ => return platform_error_response(&app_err("app.not-found", "应用页面不可用")),
    };
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        bytes,
    )
        .into_response();
    no_store(&mut response);
    response
}

async fn app_asset(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((workspace_id, app_id, asset_path)): AxumPath<(String, String, String)>,
) -> Response {
    let call = PageCall {
        app_id,
        workspace_id,
        account_id: session.account_id.clone(),
        request_id: request_ctx.request_id.clone(),
    };
    let root = match page_precheck(&state, call).await {
        Ok(root) => root,
        Err(error) => return platform_error_response(&error),
    };
    let Some((content_type, bytes)) = read_snapshot_ui_file(&root, &asset_path).unwrap_or_default()
    else {
        return platform_error_response(&app_err("app.not-found", "应用资源不存在"));
    };
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, content_type.as_str())],
        bytes,
    )
        .into_response();
    no_store(&mut response);
    response
}
