//! 控制台「系统 → 路由与域名」：路由绑定表的只读视图、编辑写回 `config/routes.json`、
//! Host+method+path 解析预览、危险变更二次确认与 `routing.binding.*` 审计。
//!
//! 控制台只是绑定表（`platform/routing.rs`）的编辑器与预览器：不改变分发规则、
//! 不增加全量 API 兜底；保存前强制 `RoutingTable::from_json` 校验，原子写入（Unix 0600），
//! 写入后热加载立即生效。危险变更（删/换 canonical 绑定、改 `primaryHost`、开启 `shared-parent`）
//! 需客户端显式二次确认（`confirmDangerous: true`）。审计仅记录元信息（绑定数量、变更字段键、
//! 主域名、别名重定向策略等），不落整张绑定表。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::routing::{HostAction, RoutingSource, RoutingTable, RoutingTableView, BASE_DOMAIN_ENV};
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::extract::State;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route(
            "/api/console/routing",
            get(routing_get).post(routing_save).delete(routing_reset),
        )
        .route("/api/console/routing/preview", post(routing_preview))
        .route(
            "/api/console/routing/tenant-bindings/sync-handle",
            post(routing_sync_tenant_handle),
        )
}

fn require_admin(session: &PlatformSession, message: &'static str) -> Result<(), Response> {
    if session.instance_admin {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            message,
        ))
    }
}

fn env_lock_error() -> Response {
    json_error(
        StatusCode::CONFLICT,
        "routing.env-conflict",
        format!(
            "已配置环境变量 {BASE_DOMAIN_ENV}，与 config/routes.json 互斥；请先移除该环境变量再在控制台编辑"
        ),
    )
}

pub(crate) fn routing_view(state: &PlatformWebState) -> Value {
    // 先取当前表触发热加载检查，确保 last_error 反映最新文件状态。
    let table = state.routing.current();
    let source = state.routing.source();
    let env_locked = state.routing.env_locked();
    json!({
        "source": source.as_str(),
        "file": "config/routes.json",
        "envVariable": BASE_DOMAIN_ENV,
        "envLocked": env_locked,
        "canEdit": !env_locked,
        "scheme": if state.cookie_secure { "https" } else { "http" },
        "lastError": state.routing.last_error(),
        "table": table.to_view(),
    })
}

async fn routing_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可查看路由与域名配置")
    {
        return response;
    }
    Json(routing_view(&state)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RoutingSaveRequest {
    #[serde(default)]
    schema: Option<u32>,
    #[serde(default)]
    primary_host: Option<String>,
    #[serde(default)]
    alias_redirect: Option<String>,
    bindings: Vec<Value>,
    #[serde(default)]
    confirm_dangerous: bool,
}

/// 解析请求体中的表字段（剥离 `confirmDangerous`），交给 `RoutingTable::from_json` 统一校验
/// （含未知字段、类型、业务面、canonical 唯一、挂载点唯一、共享父域越界等）。
fn table_input_text(request: &RoutingSaveRequest) -> String {
    let mut map = Map::new();
    if let Some(schema) = request.schema {
        map.insert("schema".to_string(), json!(schema));
    }
    if let Some(primary) = request.primary_host.as_deref() {
        let trimmed = primary.trim();
        if !trimmed.is_empty() {
            map.insert("primaryHost".to_string(), json!(trimmed));
        }
    }
    if let Some(alias) = request.alias_redirect.as_deref() {
        map.insert("aliasRedirect".to_string(), json!(alias));
    }
    map.insert(
        "bindings".to_string(),
        Value::Array(request.bindings.clone()),
    );
    Value::Object(map).to_string()
}

/// 绑定表变更元信息（只记数量与字段键，不记整表）：控制台保存与恢复默认共用。
pub(crate) fn diff_metadata(old: &RoutingTableView, next: &RoutingTableView) -> Value {
    let mut changed_fields: Vec<&'static str> = Vec::new();
    if old.primary_host != next.primary_host {
        changed_fields.push("primaryHost");
    }
    if old.alias_redirect != next.alias_redirect {
        changed_fields.push("aliasRedirect");
    }
    let old_map: BTreeMap<&str, &super::routing::BindingView> =
        old.bindings.iter().map(|b| (b.id.as_str(), b)).collect();
    let next_map: BTreeMap<&str, &super::routing::BindingView> =
        next.bindings.iter().map(|b| (b.id.as_str(), b)).collect();
    let mut added = 0usize;
    let mut updated = 0usize;
    let mut removed = 0usize;
    let mut binding_fields: BTreeSet<&'static str> = BTreeSet::new();
    for (id, binding) in &next_map {
        match old_map.get(id) {
            None => {
                added += 1;
                for key in [
                    "id",
                    "host",
                    "pathPrefix",
                    "surface",
                    "canonical",
                    "sessionScope",
                    "handle",
                ] {
                    binding_fields.insert(key);
                }
            }
            Some(previous) => {
                let mut changed = false;
                if previous.host != binding.host {
                    binding_fields.insert("host");
                    changed = true;
                }
                if previous.path_prefix != binding.path_prefix {
                    binding_fields.insert("pathPrefix");
                    changed = true;
                }
                if previous.surface != binding.surface {
                    binding_fields.insert("surface");
                    changed = true;
                }
                if previous.canonical != binding.canonical {
                    binding_fields.insert("canonical");
                    changed = true;
                }
                if previous.session_scope != binding.session_scope {
                    binding_fields.insert("sessionScope");
                    changed = true;
                }
                if previous.handle != binding.handle {
                    binding_fields.insert("handle");
                    changed = true;
                }
                if changed {
                    updated += 1;
                }
            }
        }
    }
    for id in old_map.keys() {
        if !next_map.contains_key(id) {
            removed += 1;
        }
    }
    if added > 0 || updated > 0 || removed > 0 {
        changed_fields.push("bindings");
    }
    json!({
        "bindingCount": next.bindings.len(),
        "previousBindingCount": old.bindings.len(),
        "addedCount": added,
        "updatedCount": updated,
        "removedCount": removed,
        "changedFields": changed_fields,
        "bindingFieldKeys": binding_fields.into_iter().collect::<Vec<_>>(),
        "primaryHost": next.primary_host,
        "aliasRedirect": next.alias_redirect,
    })
}

async fn routing_save(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可修改路由与域名配置")
    {
        return response;
    }
    if state.routing.env_locked() {
        return env_lock_error();
    }
    let request: RoutingSaveRequest = match serde_json::from_value(body) {
        Ok(request) => request,
        Err(error) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "routing.config",
                format!("请求体不合法：{error}"),
            )
        }
    };
    let raw_input = table_input_text(&request);
    let next_table = match super::routing::RoutingTable::from_json(&raw_input) {
        Ok(table) => table,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, "routing.config", message),
    };
    let old_table = state.routing.current();
    let dangers = old_table.dangerous_changes(&next_table);
    if !dangers.is_empty() && !request.confirm_dangerous {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "code": "routing.confirm-required",
                "error": "保存包含危险变更，请二次确认后再提交（confirmDangerous=true）",
                "dangers": dangers,
            })),
        )
            .into_response();
    }
    if let Err(message) = write_routing_table(&state, &next_table) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "routing.io", message);
    }
    let old_view = old_table.to_view();
    let new_view = next_table.to_view();
    record_routing_change_audit(
        &state,
        &session,
        &request_ctx,
        &old_view,
        &new_view,
        &dangers,
        request.confirm_dangerous,
        None,
    )
    .await;
    Json(routing_view(&state)).into_response()
}

/// 共享写盘入口：序列化绑定表并原子写入 `config/routes.json` + 更新缓存热加载。
/// 控制台保存与租户自定义域审批共同调用（审批在事务内完成校验后写入同一文件）。
pub(crate) fn write_routing_table(
    state: &PlatformWebState,
    table: &RoutingTable,
) -> Result<(), String> {
    let raw_output = table.to_json_text()?;
    state.routing.write_table(table, &raw_output)
}

/// 共享审计入口：`routing.binding.update`（元信息 diff）+ 有删除时 `routing.binding.delete`。
/// 控制台保存、恢复默认与租户自定义域审批共用；`extra` 仅允许合并额外元信息字段（不落整表）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_routing_change_audit(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    old_view: &RoutingTableView,
    new_view: &RoutingTableView,
    dangers: &[&'static str],
    confirm_dangerous: bool,
    extra: Option<Map<String, Value>>,
) -> Value {
    let mut metadata = diff_metadata(old_view, new_view);
    metadata["dangerousKinds"] = json!(dangers);
    metadata["confirmDangerous"] = json!(confirm_dangerous);
    if let (Some(extra), Some(object)) = (extra, metadata.as_object_mut()) {
        for (key, value) in extra {
            object.insert(key, value);
        }
    }
    let removed = metadata["removedCount"].as_u64().unwrap_or(0);
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "routing.binding.update",
            "success",
            Some(&request_ctx.request_id),
            Some("routing"),
            Some("routes"),
            metadata.clone(),
        )
        .await;
    if removed > 0 {
        state
            .auth
            .record_instance_audit(
                Some(&session.account_id),
                "account",
                "routing.binding.delete",
                "success",
                Some(&request_ctx.request_id),
                Some("routing"),
                Some("routes"),
                json!({
                    "removedCount": removed,
                    "bindingCount": new_view.bindings.len(),
                    "changedFields": metadata["changedFields"],
                    "bindingFieldKeys": metadata["bindingFieldKeys"],
                    "primaryHost": new_view.primary_host,
                    "aliasRedirect": new_view.alias_redirect,
                }),
            )
            .await;
    }
    metadata
}

/// 站点健康检查「路由与租户域」项（只读探针；控制台与宿主内置工具共用，不修改配置与账号）：
/// - `routes.json` 运行期热加载失败（`last_error`）：`error`（仍沿用上一份有效绑定表，但重启会拒绝启动）；
/// - 现存租户绑定中 `handle` 已不是启用账号的当前公开 handle：`warning`，给出数量、首个示例 `host`
///   与结构化 `staleBindings`。精确自定义域绑定按绑定里的 `handle` 判定；通配 `*.base` 绑定不含固定
///   `handle`，仅停用账号（且未被启用账号占用）的公开 handle 会推导为 `{handle}.<base>` 并 404，记为失效；
///   启用账号改名后的旧 handle 子域仍按既有设计 302 到当前规范入口，不算失效（不误报）；
/// - 全部有效或未启用租户绑定：`ok`。
///
/// 判定口径复用 `content::active_public_handle_exists` / `inactive_public_handles` 与
/// `routing::valid_tenant_handle`，不新造口径，不在 `resolve` 中查库。
pub(crate) async fn routing_health_check(state: &PlatformWebState) -> Value {
    let table = state.routing.current();
    if let Some(error) = state.routing.last_error() {
        return super::console::health_check(
            "routing",
            "路由与租户域",
            "error",
            "config/routes.json 热加载失败，仍沿用上一份有效绑定表（重启将无法启动）".into(),
            &format!(
                "{error}。请在「系统 → 路由与域名」检查并重新保存，或修复 config/routes.json 后自动热加载。"
            ),
        );
    }
    let custom = table.tenant_custom_domains();
    let wildcards = table.tenant_wildcard_bases();
    let mut stale: Vec<Value> = Vec::new();
    let mut stale_hosts: Vec<String> = Vec::new();

    for (binding_id, host, handle) in &custom {
        match super::content::active_public_handle_exists(state, handle).await {
            Ok(true) => {}
            Ok(false) => {
                let sync_handle = sync_target_handle(state, &custom, handle)
                    .await
                    .ok()
                    .flatten();
                stale_hosts.push(host.clone());
                stale.push(json!({
                    "bindingId": binding_id,
                    "host": host,
                    "kind": "custom-domain",
                    "handle": handle,
                    "syncHandle": sync_handle,
                }));
            }
            Err(_) => return routing_account_check_incomplete(),
        }
    }
    if !wildcards.is_empty() {
        let handles = match super::content::inactive_public_handles(state).await {
            Ok(handles) => handles,
            Err(_) => return routing_account_check_incomplete(),
        };
        for (binding_id, base) in &wildcards {
            for handle in &handles {
                if !super::routing::valid_tenant_handle(handle) {
                    continue;
                }
                let host = format!("{handle}.{base}");
                stale_hosts.push(host.clone());
                stale.push(json!({
                    "bindingId": binding_id,
                    "host": host,
                    "kind": "wildcard",
                    "handle": handle,
                    "syncHandle": Value::Null,
                }));
            }
        }
    }

    if stale.is_empty() {
        let summary = if custom.is_empty() && wildcards.is_empty() {
            "路由绑定表正常（未启用租户绑定）".to_string()
        } else {
            "路由绑定表正常，租户绑定全部有效".to_string()
        };
        return super::console::health_check("routing", "路由与租户域", "ok", summary, "");
    }
    let first_host = stale_hosts.first().cloned().unwrap_or_default();
    let mut check = super::console::health_check(
        "routing",
        "路由与租户域",
        "warning",
        format!(
            "发现 {} 个失效租户绑定（首个：{first_host}）",
            stale.len()
        ),
        "失效绑定中的 handle 已不是启用账号的当前公开 handle（账号改名、停用或不存在），对应租户主机会继续改写为 /space/{旧 handle} 后 302 或 404。请到「系统 → 路由与域名」处理：自定义域可同步 handle 或删除/替换对应绑定；停用账号子域需在账号管理恢复启用或调整账号 handle。",
    );
    check["staleBindings"] = Value::Array(stale);
    check
}

fn routing_account_check_incomplete() -> Value {
    super::console::health_check(
        "routing",
        "路由与租户域",
        "warning",
        "无法读取账号状态，租户绑定校验未完成".into(),
        "请先确认「数据库」检查项正常；修复后重新检查站点健康。",
    )
}

/// 陈旧自定义域绑定的同步目标：旧 handle 仅对应唯一启用账号的当前公开 handle（合法租户 label、
/// 不等于旧 handle、未被其它绑定占用）时才可自动同步；否则返回 `None`（由管理员手动编辑或删除）。
async fn sync_target_handle(
    state: &PlatformWebState,
    custom: &[(String, String, String)],
    old_handle: &str,
) -> Result<Option<String>, String> {
    let candidates = super::content::current_handles_for_previous(state, old_handle).await?;
    let unique: BTreeSet<String> = candidates
        .into_iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect();
    if unique.len() != 1 {
        return Ok(None);
    }
    let candidate = unique.into_iter().next().unwrap_or_default();
    if candidate == old_handle || !super::routing::valid_tenant_handle(&candidate) {
        return Ok(None);
    }
    if custom.iter().any(|(_, _, handle)| handle == &candidate) {
        return Ok(None);
    }
    Ok(Some(candidate))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncTenantHandleRequest {
    binding_id: String,
    #[serde(default)]
    confirm_dangerous: bool,
}

/// 管理员显式动作（仅实例管理员 + CSRF）：把失效自定义域绑定的 `handle` 同步为原账号改名后的
/// 当前公开 handle。仅在 `routes.json` 模式可用；写盘复用 `write_routing_table`（原子写 Unix 0600 +
/// 热加载），危险变更（`tenant-domain`）需 `confirmDangerous: true`，审计复用
/// `record_routing_change_audit`（仅元信息、`via: "tenant-handle-sync"`，不落整表）。
async fn routing_sync_tenant_handle(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<SyncTenantHandleRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可同步租户绑定 handle")
    {
        return response;
    }
    if state.routing.env_locked() {
        return env_lock_error();
    }
    if state.routing.source() != RoutingSource::RoutesFile {
        return json_error(
            StatusCode::CONFLICT,
            "routing.not-configured",
            "当前未使用 config/routes.json（内置默认或环境变量模式），没有可同步的自定义域绑定",
        );
    }
    let old_table = state.routing.current();
    let old_view = old_table.to_view();
    let custom = old_table.tenant_custom_domains();
    let Some((_, host, old_handle)) = custom
        .iter()
        .find(|(id, _, _)| id == &request.binding_id)
        .cloned()
    else {
        if old_view
            .bindings
            .iter()
            .any(|binding| binding.id == request.binding_id)
        {
            return json_error(
                StatusCode::CONFLICT,
                "routing.sync-not-applicable",
                "仅带 handle 的精确自定义域绑定支持同步 handle",
            );
        }
        return json_error(
            StatusCode::NOT_FOUND,
            "routing.binding-not-found",
            "路由绑定不存在",
        );
    };
    match super::content::active_public_handle_exists(&state, &old_handle).await {
        Ok(true) => {
            return json_error(
                StatusCode::CONFLICT,
                "routing.handle-current",
                "该绑定的 handle 已是启用账号的当前公开 handle，无需同步",
            )
        }
        Ok(false) => {}
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "routing.db",
                "读取账号状态失败，未修改 config/routes.json",
            )
        }
    }
    let candidate = match sync_target_handle(&state, &custom, &old_handle).await {
        Ok(Some(candidate)) => candidate,
        Ok(None) => {
            return json_error(
                StatusCode::CONFLICT,
                "routing.handle-sync-unavailable",
                "找不到唯一的当前 handle（账号可能已停用、当前 handle 不能作为租户映射，或新 handle 已被其它绑定占用）；请在「系统 → 路由与域名」手动编辑 handle 或删除该绑定",
            )
        }
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "routing.db",
                "读取账号状态失败，未修改 config/routes.json",
            )
        }
    };
    let mut next_view = old_view.clone();
    let Some(binding) = next_view
        .bindings
        .iter_mut()
        .find(|binding| binding.id == request.binding_id)
    else {
        return json_error(
            StatusCode::NOT_FOUND,
            "routing.binding-not-found",
            "路由绑定不存在",
        );
    };
    binding.handle = Some(candidate);
    let raw = match serde_json::to_string_pretty(&next_view) {
        Ok(raw) => raw,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "routing.io",
                "序列化路由绑定表失败",
            )
        }
    };
    let next_table = match RoutingTable::from_json(&raw) {
        Ok(table) => table,
        Err(message) => {
            return json_error(
                StatusCode::CONFLICT,
                "routing.handle-sync-conflict",
                format!("同步后的绑定表未通过校验：{message}"),
            )
        }
    };
    let dangers = old_table.dangerous_changes(&next_table);
    if !dangers.is_empty() && !request.confirm_dangerous {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "code": "routing.confirm-required",
                "error": "同步 handle 属于危险变更，请二次确认后再提交（confirmDangerous=true）",
                "dangers": dangers,
            })),
        )
            .into_response();
    }
    if let Err(message) = write_routing_table(&state, &next_table) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "routing.io", message);
    }
    let new_view = next_table.to_view();
    let mut extra = Map::new();
    extra.insert("via".to_string(), json!("tenant-handle-sync"));
    extra.insert("bindingId".to_string(), json!(request.binding_id));
    extra.insert("host".to_string(), json!(host));
    record_routing_change_audit(
        &state,
        &session,
        &request_ctx,
        &old_view,
        &new_view,
        &dangers,
        request.confirm_dangerous,
        Some(extra),
    )
    .await;
    Json(routing_view(&state)).into_response()
}

async fn routing_reset(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可恢复路由与域名默认配置")
    {
        return response;
    }
    if state.routing.env_locked() {
        return env_lock_error();
    }
    if state.routing.source() != RoutingSource::RoutesFile {
        return json_error(
            StatusCode::CONFLICT,
            "routing.not-configured",
            "当前未使用 config/routes.json（已是内置默认或环境变量模式），无需恢复默认",
        );
    }
    let old_view = state.routing.current().to_view();
    if let Err(message) = state.routing.reset_to_default() {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "routing.io", message);
    }
    let new_view = state.routing.current().to_view();
    let mut metadata = diff_metadata(&old_view, &new_view);
    metadata["resetToDefault"] = json!(true);
    metadata["removedCount"] = json!(old_view.bindings.len());
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            "routing.binding.delete",
            "success",
            Some(&request_ctx.request_id),
            Some("routing"),
            Some("routes"),
            metadata,
        )
        .await;
    Json(routing_view(&state)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PreviewRequest {
    host: String,
    #[serde(default)]
    method: Option<String>,
    path: String,
}

fn preview_input_error(message: &'static str) -> Response {
    json_error(StatusCode::BAD_REQUEST, "routing.preview", message)
}

/// Host + method + path 解析预览：按真实请求顺序先做 Host 守卫（403 `auth.host`），再走当前生效
/// 绑定表的 `resolve` 纯函数，返回直通 / 内部改写 / 跳转（含状态码与缓存策略）/ 拒绝结果。
async fn routing_preview(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Json(request): Json<PreviewRequest>,
) -> Response {
    if let Err(response) = require_admin(&session, "仅实例管理员可预览路由解析") {
        return response;
    }
    let host = request.host.trim().to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 300
        || host
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '\\'))
    {
        return preview_input_error("Host 不能为空、过长或包含空白/路径字符（可带端口）");
    }
    let method_text = request
        .method
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let method = match Method::from_bytes(method_text.as_bytes()) {
        Ok(method) => method,
        Err(_) => return preview_input_error("HTTP 方法不合法（如 GET / HEAD / POST）"),
    };
    let path = request.path.trim();
    if !path.starts_with('/') || path.len() > 2048 {
        return preview_input_error("路径必须以 / 开头且不超过 2048 字符（可带查询串）");
    }
    if path.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return preview_input_error("路径不能包含空白或控制字符");
    }
    let scheme = if state.cookie_secure { "https" } else { "http" };
    let base = json!({
        "scheme": scheme,
        "host": host,
        "method": method.as_str(),
        "path": path,
    });
    if !state.host_allowed(Some(&host)) {
        let mut body = base;
        body["action"] = json!("reject");
        body["status"] = json!(StatusCode::FORBIDDEN.as_u16());
        body["code"] = json!("auth.host");
        body["message"] = json!("Host 不在允许列表内（防 DNS rebinding）");
        body["rewrittenPath"] = Value::Null;
        body["location"] = Value::Null;
        body["cacheControl"] = Value::Null;
        return Json(body).into_response();
    }
    let table = state.routing.current();
    let mut body = base;
    match table.resolve(scheme, Some(&host), &method, path) {
        HostAction::Continue { rewritten_path } => {
            body["action"] = json!("continue");
            body["status"] = json!(StatusCode::OK.as_u16());
            body["rewrittenPath"] = rewritten_path.map(Value::String).unwrap_or(Value::Null);
            body["location"] = Value::Null;
            body["cacheControl"] = Value::Null;
            body["code"] = Value::Null;
            body["message"] = Value::Null;
        }
        HostAction::Redirect { location, status } => {
            body["action"] = json!("redirect");
            body["status"] = json!(status.as_u16());
            body["rewrittenPath"] = Value::Null;
            body["location"] = json!(location);
            body["cacheControl"] = if status == StatusCode::FOUND {
                json!("no-store")
            } else {
                Value::Null
            };
            body["code"] = Value::Null;
            body["message"] = Value::Null;
        }
        HostAction::Reject {
            status,
            code,
            message,
        } => {
            body["action"] = json!("reject");
            body["status"] = json!(status.as_u16());
            body["rewrittenPath"] = Value::Null;
            body["location"] = Value::Null;
            body["cacheControl"] = Value::Null;
            body["code"] = json!(code);
            body["message"] = json!(message);
        }
    }
    Json(body).into_response()
}
