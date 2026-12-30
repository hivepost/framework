//! S3-B 平台级插件管理面（ADR 0110 §3.8 / D6）。
//!
//! - HTTP：`/api/platform/admin/plugins*`，仅 `instance_admin` 会话 + CSRF（由
//!   `protected_guard` 强制）；仅从服务端 `--plugins-dir` 本地源安装（无上传/URL/路径参数）；
//! - 复用内核 `install`/`enable`/`disable`/`uninstall`/`grant_with_tier`/`revoke`/`deny`
//!   的验签、信任根、下架公告、生命周期与权限门控；卸载清理全部 `workspace_plugins`
//!   行并保留 `keeps` 数据；
//! - 审计 scope=`instance`（HTTP actor_type=`account`；ops CLI actor_type=`service`），
//!   detail 仅白名单字段（pluginId/permission/tier/sourceId），不含秘密。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::kernel::{HostProfile, Kernel};
use hivepost_core::manifest::PermissionTier;
use hivepost_core::KernelError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// 服务器宿主声明的真实能力集（ADR 0084：能力由宿主侧声明并注入 HostProfile）。
pub const SERVER_CAPABILITIES: &[&str] = &[
    "wasm-engine",
    "crypto-sha256",
    "js-runtime",
    "cloud-recovery",
    "always-online",
    "pick-write",
    "network",
    "public-entry",
];

/// 服务器参考宿主 profile（主程序与 ops CLI 共用；默认插件 fact-log/user-admin）。
pub fn server_host_profile(platform_hsm_key_hex: &str) -> HostProfile {
    HostProfile::new(
        "服务器参考宿主",
        env!("CARGO_PKG_VERSION"),
        SERVER_CAPABILITIES,
    )
    .with_platform_hsm_key(platform_hsm_key_hex)
    .with_default_plugins(&["fact-log", "user-admin"])
}

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/platform/admin/plugins", get(list_plugins))
        .route("/api/platform/admin/plugins/install", post(install_plugin))
        .route(
            "/api/platform/admin/plugins/{plugin_id}/enable",
            post(enable_plugin),
        )
        .route(
            "/api/platform/admin/plugins/{plugin_id}/disable",
            post(disable_plugin),
        )
        .route(
            "/api/platform/admin/plugins/{plugin_id}/uninstall",
            post(uninstall_plugin),
        )
        .route(
            "/api/platform/admin/plugins/{plugin_id}/permissions/{permission}/grant",
            post(grant_permission),
        )
        .route(
            "/api/platform/admin/plugins/{plugin_id}/permissions/{permission}/revoke",
            post(revoke_permission),
        )
        .route(
            "/api/platform/admin/plugins/{plugin_id}/permissions/{permission}/deny",
            post(deny_permission),
        )
}

fn json_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": message.into(), "code": code })),
    )
        .into_response()
}

fn with_kernel<T>(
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
    operation(&mut kernel).map_err(super::workspace::kernel_error_response)
}

fn plugins_value(kernel: &mut Kernel) -> Result<Value, KernelError> {
    let state = kernel.state()?;
    let value = serde_json::to_value(state)?;
    Ok(json!({ "plugins": value.get("installed").cloned().unwrap_or(json!([])) }))
}

async fn audit_instance(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    target_id: &str,
    detail: Value,
) {
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            action,
            "success",
            Some(&request_ctx.request_id),
            Some("plugin"),
            Some(target_id),
            detail,
        )
        .await;
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstallPluginBody {
    source_id: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantPermissionBody {
    #[serde(default)]
    tier: Option<String>,
}

fn parse_json_body<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    serde_json::from_slice::<T>(body).map_err(|error| {
        json_error(
            StatusCode::BAD_REQUEST,
            "plugin.shape",
            format!("请求体不是合法 JSON 或含未知/缺失字段：{error}"),
        )
    })
}

fn parse_optional_body<T: serde::de::DeserializeOwned + Default>(
    body: &Bytes,
) -> Result<T, Response> {
    let text = std::str::from_utf8(body)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "plugin.shape", "请求体不是 UTF-8"))?;
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str::<T>(text).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "plugin.shape",
            "请求体不是合法 JSON 或含未知字段",
        )
    })
}

async fn list_plugins(State(state): State<PlatformWebState>) -> Response {
    match with_kernel(&state, plugins_value) {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

async fn install_plugin(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let request: InstallPluginBody = match parse_json_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let source_id = request.source_id.trim().to_string();
    let outcome = with_kernel(&state, |kernel| {
        kernel.install(&source_id)?;
        plugins_value(kernel)
    });
    match outcome {
        Ok(mut view) => {
            audit_instance(
                &state,
                &session,
                &request_ctx,
                "plugin.install",
                &source_id,
                json!({ "sourceId": source_id }),
            )
            .await;
            view["pluginId"] = json!(source_id);
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn enable_plugin(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    let outcome = with_kernel(&state, |kernel| {
        kernel.enable(&plugin_id)?;
        plugins_value(kernel)
    });
    match outcome {
        Ok(view) => {
            audit_instance(
                &state,
                &session,
                &request_ctx,
                "plugin.enable",
                &plugin_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn disable_plugin(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    let outcome = with_kernel(&state, |kernel| {
        kernel.disable(&plugin_id, "user")?;
        plugins_value(kernel)
    });
    match outcome {
        Ok(view) => {
            audit_instance(
                &state,
                &session,
                &request_ctx,
                "plugin.disable",
                &plugin_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn uninstall_plugin(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    // 卸载即撤销该插件在所有工作区的启用/授权（重装后需各工作区重新启用授权）；keeps 数据保留。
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
        plugins_value(kernel)
    });
    match outcome {
        Ok(view) => {
            audit_instance(
                &state,
                &session,
                &request_ctx,
                "plugin.uninstall",
                &plugin_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn grant_permission(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((plugin_id, permission)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    let request: GrantPermissionBody = match parse_optional_body(&body) {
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
                    "plugin.shape",
                    "tier 只能是 permanent 或 once",
                )
            }
        },
    };
    let outcome = with_kernel(&state, |kernel| {
        kernel.grant_with_tier(&plugin_id, &permission, tier)?;
        plugins_value(kernel)
    });
    match outcome {
        Ok(view) => {
            let mut detail = json!({ "permission": permission });
            if let Some(tier) = request.tier.as_deref() {
                detail["tier"] = json!(tier);
            }
            audit_instance(
                &state,
                &session,
                &request_ctx,
                "plugin.permission.grant",
                &plugin_id,
                detail,
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn revoke_permission(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((plugin_id, permission)): AxumPath<(String, String)>,
) -> Response {
    let outcome = with_kernel(&state, |kernel| {
        kernel.revoke(&plugin_id, &permission)?;
        plugins_value(kernel)
    });
    match outcome {
        Ok(view) => {
            audit_instance(
                &state,
                &session,
                &request_ctx,
                "plugin.permission.revoke",
                &plugin_id,
                json!({ "permission": permission }),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

async fn deny_permission(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath((plugin_id, permission)): AxumPath<(String, String)>,
) -> Response {
    let outcome = with_kernel(&state, |kernel| {
        kernel.deny(&plugin_id, &permission)?;
        plugins_value(kernel)
    });
    match outcome {
        Ok(view) => {
            audit_instance(
                &state,
                &session,
                &request_ctx,
                "plugin.permission.deny",
                &plugin_id,
                json!({ "permission": permission }),
            )
            .await;
            Json(view).into_response()
        }
        Err(response) => response,
    }
}

// ───────────────────────── ops CLI 支持（actor_type='service'） ─────────────────────────

/// 为 `hivepost-server-ops plugin-*` 构造与主程序一致的服务器内核（同一 data_dir/
/// plugins_dir/发布者信任根/默认插件；调用方负责单实例/停服约束）。
pub fn open_ops_kernel(
    data_dir: &Path,
    plugins_dir: &Path,
    publisher_registry: Option<&Path>,
    platform_hsm_key_hex: Option<&str>,
) -> Result<Kernel, String> {
    let hsm_key = match platform_hsm_key_hex {
        Some(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => {
            let path = data_dir.join("platform-hsm.key");
            match std::fs::read_to_string(&path) {
                Ok(raw) if !raw.trim().is_empty() => raw.trim().to_string(),
                _ => {
                    use rand::rngs::OsRng;
                    use rand::RngCore;
                    let mut buf = [0u8; 32];
                    OsRng.fill_bytes(&mut buf);
                    hex::encode(buf)
                }
            }
        }
    };
    let kernel = Kernel::new(
        data_dir.to_path_buf(),
        plugins_dir.to_path_buf(),
        server_host_profile(&hsm_key).apply_dev_capability_opt_in(),
    )
    .map_err(|error| format!("打开内核失败：{error}"))?;
    let mut kernel = crate::ext::product().configure_kernel(kernel);
    if let Some(path) = publisher_registry {
        kernel = kernel
            .with_publisher_registry_file(path)
            .map_err(|error| format!("发布者信任根不可用：{error}"))?;
    }
    kernel
        .align_state()
        .map_err(|error| format!("状态对齐失败：{error}"))?;
    kernel
        .bootstrap_default_plugins()
        .map_err(|error| format!("默认插件引导失败：{error}"))?;
    Ok(kernel)
}

pub fn ops_plugins_value(kernel: &mut Kernel) -> Result<Value, String> {
    plugins_value(kernel).map_err(|error| format!("读取插件状态失败：{error}"))
}

/// 以 `actor_type='service'` 写入 instance 作用域插件运维审计（`database_url` 必填）。
pub async fn record_service_plugin_audit(
    database_url: &str,
    action: &str,
    outcome: &str,
    target_id: &str,
    detail: Value,
) -> Result<(), String> {
    use super::config::DatabaseConfig;
    use super::db::{begin_scoped_tx, connect_verified, DbScope};
    let config = DatabaseConfig::parse(database_url).map_err(|error| error.message)?;
    let mut client = connect_verified(&config)
        .await
        .map_err(|error| error.message)?;
    let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
        .await
        .map_err(|_| "连接数据库失败".to_string())?;
    let inserted = tx
        .execute(
            "INSERT INTO hivepost_platform.audit_events \
             (scope, workspace_id, actor_type, actor_id, action, outcome, request_id, \
              target_type, target_id, detail) \
             VALUES ('instance', NULL, 'service', NULL, $1, $2, NULL, 'plugin', $3, $4)",
            &[&action, &outcome, &target_id, &detail],
        )
        .await;
    match inserted {
        Ok(_) => tx.commit().await.map_err(|_| "审计提交失败".to_string()),
        Err(_) => {
            let _ = tx.rollback().await;
            Err("审计写入失败".to_string())
        }
    }
}

/// 供 ops CLI 卸载时清理所有工作区插件启用/授权（等价服务端卸载语义，并写脱敏审计）。
pub async fn ops_clear_workspace_plugins(
    database_url: &str,
    plugin_id: &str,
) -> Result<u64, String> {
    use super::config::DatabaseConfig;
    use super::db::{begin_scoped_tx, connect_verified, DbScope};
    let config = DatabaseConfig::parse(database_url).map_err(|error| error.message)?;
    let mut client = connect_verified(&config)
        .await
        .map_err(|error| error.message)?;
    let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
        .await
        .map_err(|_| "连接数据库失败".to_string())?;
    let deleted = tx
        .execute(
            "DELETE FROM hivepost_platform.workspace_plugins WHERE plugin_id = $1",
            &[&plugin_id],
        )
        .await
        .map_err(|_| "清理工作区插件授权失败".to_string())? as u64;
    if deleted > 0 {
        let detail = json!({ "pluginId": plugin_id, "workspacesCleared": deleted });
        if tx
            .execute(
                "INSERT INTO hivepost_platform.audit_events \
                 (scope, workspace_id, actor_type, actor_id, action, outcome, request_id, \
                  target_type, target_id, detail) \
                 VALUES ('instance', NULL, 'service', NULL, \
                  'workspace.plugin.authorization-revoked', 'success', NULL, 'plugin', $1, $2)",
                &[&plugin_id, &detail],
            )
            .await
            .is_err()
        {
            let _ = tx.rollback().await;
            return Err("写入插件授权撤销审计失败".to_string());
        }
    }
    tx.commit()
        .await
        .map_err(|_| "提交工作区插件清理失败".to_string())?;
    Ok(deleted)
}

/// 供 ops CLI 安装本地插件包时解析默认插件目录（与主程序一致：exe 相邻 `plugins/` 优先，
/// 开发期回退到本仓 `packages/core/plugins`）。
pub fn default_plugins_dir() -> PathBuf {
    crate::ext::default_plugin_sources()
}
