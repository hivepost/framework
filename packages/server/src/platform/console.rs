//! 站点控制台（后台）API 与页面入口：总览、站点设置、主题装配与应用目录。
//!
//! 归属通用服务器宿主（HivePost），不写死任何产品域；视图框架与「扩展」页消费的
//! 内核状态（插件/应用/工作区）来自既有工作区 API。所有接口在平台会话守卫之后，
//! 写入要求工作区写权限并记录平台审计事件。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::{audit_workspace, json_error, kernel_error_response, workspace_access};
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::web_assets::PANEL_SDK_JS;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

const CONSOLE_SETTINGS_SCHEMA: u32 = 1;
const CONSOLE_SETTINGS_REL: &str = "console/settings.json";
const SITE_NAME_MAX_CHARS: usize = 80;
const MAINTENANCE_MESSAGE_MAX_CHARS: usize = 200;
pub(crate) const DEFAULT_MAINTENANCE_MESSAGE: &str = "站点正在维护，请稍后再试。";

/// 控制台插件面板页 CSP：与内核面板 CSP 一致（内联脚本/样式），仅允许被同源控制台嵌入。
pub const PANEL_PAGE_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";

/// 面板页在 </head> 前注入 SDK 与运行时引导（沙箱 iframe 内运行，仅能经宿主桥读数据）。
const PANEL_SDK_BOOTSTRAP: &str = r#"<script data-tl-sdk="v1">(function(){var s=window.TimeloamPanelSdk;if(!s||typeof s.css!=='string'||typeof s.runtime!=='string')return;var st=document.createElement('style');st.setAttribute('data-tl-sdk','v1');st.textContent=s.css;document.head.appendChild(st);var sc=document.createElement('script');sc.setAttribute('data-tl-sdk','v1');sc.textContent=s.runtime;document.head.appendChild(sc);})();</script>"#;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConsoleSettingsFile {
    #[serde(default = "default_schema")]
    schema: u32,
    /// 站点名称覆盖；`None` 时使用产品品牌名作为站点名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    site_name: Option<String>,
    /// 维护模式：开启后非实例管理员访问站点受保护页面/接口一律 503（仅实例管理员可切换）。
    #[serde(default)]
    maintenance_enabled: bool,
    /// 维护提示文案；`None` 时使用默认提示。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maintenance_message: Option<String>,
}

fn default_schema() -> u32 {
    CONSOLE_SETTINGS_SCHEMA
}

fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONSOLE_SETTINGS_REL)
}

fn load_settings(data_dir: &Path) -> ConsoleSettingsFile {
    let path = settings_path(data_dir);
    let Ok(raw) = fs::read_to_string(&path) else {
        return ConsoleSettingsFile::default();
    };
    let Ok(parsed) = serde_json::from_str::<ConsoleSettingsFile>(&raw) else {
        return ConsoleSettingsFile::default();
    };
    if parsed.schema != CONSOLE_SETTINGS_SCHEMA {
        return ConsoleSettingsFile::default();
    }
    parsed
}

fn validate_site_name(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > SITE_NAME_MAX_CHARS || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "站点名称需为 1–{SITE_NAME_MAX_CHARS} 个字符且不含控制字符"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_maintenance_message(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAINTENANCE_MESSAGE_MAX_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(format!(
            "维护提示需为 1–{MAINTENANCE_MESSAGE_MAX_CHARS} 个字符且不含控制字符"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn save_settings(data_dir: &Path, settings: &ConsoleSettingsFile) -> Result<(), String> {
    let path = settings_path(data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建控制台设置目录失败：{e}"))?;
    }
    let body = serde_json::to_vec_pretty(settings).map_err(|e| format!("序列化设置失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body).map_err(|e| format!("写入设置失败：{e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("替换设置文件失败：{e}"))?;
    Ok(())
}

/// 站点配置（`<site>/config/hivepost.json`）里的站点名称（安装向导/手工配置写入）。
/// `data_dir` 位于站点目录的 `data/` 子目录下时才读取站点配置；环境变量模式下无站点配置。
fn config_site_name(data_dir: &Path) -> Option<String> {
    if data_dir.file_name().and_then(|name| name.to_str()) != Some("data") {
        return None;
    }
    let root = data_dir.parent()?;
    let layout = hivepost_host::site::SiteLayout::new(root);
    match hivepost_host::site::SiteConfig::load(&layout) {
        Ok(Some(config)) => config
            .site_name
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty()),
        _ => None,
    }
}

/// 站点默认名称：站点配置的 `siteName` 优先，其次产品品牌名。
pub fn default_site_name(data_dir: &Path) -> String {
    config_site_name(data_dir).unwrap_or_else(|| crate::ext::product().brand().to_string())
}

/// 站点生效名称：控制台设置覆盖优先，其次站点配置，最后产品品牌名。
pub fn effective_site_name(data_dir: &Path) -> String {
    load_settings(data_dir)
        .site_name
        .unwrap_or_else(|| default_site_name(data_dir))
}

fn settings_view(data_dir: &Path) -> Value {
    let default_name = default_site_name(data_dir);
    let file = load_settings(data_dir);
    let custom = file.site_name.clone();
    json!({
        "siteName": custom.clone().unwrap_or(default_name.clone()),
        "custom": custom.is_some(),
        "defaultSiteName": default_name,
        "maxLength": SITE_NAME_MAX_CHARS,
        "maintenance": {
            "enabled": file.maintenance_enabled,
            "message": file.maintenance_message.clone().unwrap_or_default(),
            "defaultMessage": DEFAULT_MAINTENANCE_MESSAGE,
            "maxLength": MAINTENANCE_MESSAGE_MAX_CHARS,
        },
    })
}

/// 维护模式运行态（`protected_guard` 用来拦截非实例管理员请求）。
/// 设置文件缺失/损坏时回退为关闭（不因坏文件把所有人锁在门外）。
pub fn maintenance_status(data_dir: &Path) -> (bool, Option<String>) {
    let file = load_settings(data_dir);
    (file.maintenance_enabled, file.maintenance_message)
}

/// 站点控制台路由（保护路由内合并）。
pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/overview", get(overview))
        .route(
            "/api/console/settings",
            get(settings_get).post(settings_set),
        )
        .route("/api/console/maintenance", post(maintenance_set))
        .route("/api/themes", get(themes_get))
        .route("/api/themes/active", post(theme_activate))
        .route("/api/themes/settings", post(theme_settings))
        .route("/api/apps", get(apps_get))
        .route("/api/console/sections", get(sections_get))
        .route("/console/plugin/{plugin_id}", get(plugin_panel_page))
}

/// 站点控制台页面（`/console`，需登录；严格 CSP 外置资产）。
pub async fn console_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let workspace = session.workspace_name.as_deref().unwrap_or("");
    let site_name = effective_site_name(&state.data_dir);
    let html = state
        .web_app
        .render_console_page(&session.username, workspace, &site_name);
    let mut response = Html(html).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SiteSettingsRequest {
    site_name: String,
}

async fn settings_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    Json(settings_view(&state.data_dir)).into_response()
}

async fn settings_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<SiteSettingsRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let site_name = match validate_site_name(&request.site_name) {
        Ok(value) => value,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, "console.settings", message),
    };
    let mut next = load_settings(&state.data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.site_name = site_name.clone();
    if let Err(message) = save_settings(&state.data_dir, &next) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", message);
    }
    audit_workspace(
        &state,
        &session,
        &workspace_id,
        &request_ctx,
        "console.settings.update",
        "site",
        "settings",
        json!({ "siteName": site_name }),
    )
    .await;
    Json(settings_view(&state.data_dir)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MaintenanceRequest {
    enabled: bool,
    #[serde(default)]
    message: Option<String>,
}

async fn maintenance_set(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<MaintenanceRequest>,
) -> Response {
    if !session.instance_admin {
        return json_error(
            StatusCode::FORBIDDEN,
            "console.forbidden",
            "仅实例管理员可修改维护模式",
        );
    }
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let message = match validate_maintenance_message(request.message.as_deref().unwrap_or("")) {
        Ok(value) => value,
        Err(text) => return json_error(StatusCode::BAD_REQUEST, "console.settings", text),
    };
    let mut next = load_settings(&state.data_dir);
    next.schema = CONSOLE_SETTINGS_SCHEMA;
    next.maintenance_enabled = request.enabled;
    next.maintenance_message = message.clone();
    if let Err(text) = save_settings(&state.data_dir, &next) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "console.io", text);
    }
    audit_workspace(
        &state,
        &session,
        &workspace_id,
        &request_ctx,
        "console.maintenance.update",
        "site",
        "maintenance",
        json!({ "enabled": request.enabled, "customMessage": message.is_some() }),
    )
    .await;
    Json(settings_view(&state.data_dir)).into_response()
}

async fn overview(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let workspace_id = match workspace_access(&session, false) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let kernel_state = match super::workspace::with_kernel(&state, |kernel| {
        super::workspace::state_value(kernel, &workspace_id)
    }) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let installed = kernel_state["installed"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let plugins_enabled = installed
        .iter()
        .filter(|item| item["enabled"] == Value::Bool(true))
        .count();
    let themes = hivepost_host::theme::theme_view(&state.data_dir).unwrap_or_else(|_| json!({}));
    let theme_count = themes["themes"]
        .as_array()
        .map(Vec::len)
        .unwrap_or_default();
    let apps_count = hivepost_host::app_manifest::apps_view()
        .map(|view| view["apps"].as_array().map(Vec::len).unwrap_or_default())
        .unwrap_or_default();
    let brand = crate::ext::product().brand();
    let workspace_view = kernel_state.get("host").cloned().unwrap_or(Value::Null);
    let _ = workspace_view;
    Json(json!({
        "brand": brand,
        "siteName": effective_site_name(&state.data_dir),
        "version": env!("CARGO_PKG_VERSION"),
        "workspace": {
            "id": workspace_id,
            "name": session.workspace_name,
            "role": session.workspace_role,
        },
        "account": {
            "username": session.username,
            "displayName": session.display_name,
            "instanceAdmin": session.instance_admin,
            "totpEnabled": session.totp_enabled,
        },
        "stats": {
            "pluginsInstalled": installed.len(),
            "pluginsEnabled": plugins_enabled,
            "themes": theme_count,
            "apps": apps_count,
            "activeThemeId": themes["activeThemeId"],
        },
        "links": {
            "workspace": "/app",
            "console": "/console",
            "instanceAdmin": state.admin_path,
        }
    }))
    .into_response()
}

async fn themes_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    match hivepost_host::theme::theme_view(&state.data_dir) {
        Ok(view) => Json(view).into_response(),
        Err(error) => kernel_error_response(error),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThemeActiveRequest {
    theme_id: String,
}

async fn theme_activate(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<ThemeActiveRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match hivepost_host::theme::set_active_theme(&state.data_dir, &request.theme_id) {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "theme.activate",
                "theme",
                &request.theme_id,
                json!({}),
            )
            .await;
            Json(view).into_response()
        }
        Err(error) => kernel_error_response(error),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThemeSettingsRequest {
    theme_id: String,
    values: Map<String, Value>,
}

async fn theme_settings(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Json(request): Json<ThemeSettingsRequest>,
) -> Response {
    let workspace_id = match workspace_access(&session, true) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match hivepost_host::theme::set_theme_settings(
        &state.data_dir,
        &request.theme_id,
        &request.values,
    ) {
        Ok(view) => {
            audit_workspace(
                &state,
                &session,
                &workspace_id,
                &request_ctx,
                "theme.settings.update",
                "theme",
                &request.theme_id,
                json!({ "keys": request.values.keys().collect::<Vec<_>>() }),
            )
            .await;
            Json(view).into_response()
        }
        Err(error) => kernel_error_response(error),
    }
}

async fn apps_get(Extension(session): Extension<PlatformSession>) -> Response {
    if let Err(response) = workspace_access(&session, false) {
        return response;
    }
    match hivepost_host::app_manifest::apps_view() {
        Ok(view) => Json(view).into_response(),
        Err(error) => kernel_error_response(error),
    }
}

/// 从内核状态视图提取已启用的 console-section 插件（按槽位、插件 id 稳定排序）。
pub fn console_sections_from_state(state: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(items) = state["installed"].as_array() else {
        return out;
    };
    for item in items {
        if item["enabled"] != Value::Bool(true) {
            continue;
        }
        let manifest = &item["manifest"];
        let provides = manifest["provides"]
            .as_array()
            .map(|roles| roles.iter().any(|role| role == "console-section"))
            .unwrap_or(false);
        if !provides {
            continue;
        }
        let Some(section) = manifest["console"].as_object() else {
            continue;
        };
        let slot = section.get("slot").and_then(Value::as_str).unwrap_or("");
        let title = section.get("title").and_then(Value::as_str).unwrap_or("");
        if slot.is_empty() || title.is_empty() {
            continue;
        }
        let apis: Vec<Value> = manifest["consoleApis"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        out.push(json!({
            "pluginId": manifest["id"],
            "pluginName": manifest["name"],
            "version": manifest["version"],
            "slot": slot,
            "title": title,
            "apis": apis,
        }));
    }
    out.sort_by_key(|item| {
        (
            item["slot"].as_str().unwrap_or("").to_string(),
            item["pluginId"].as_str().unwrap_or("").to_string(),
        )
    });
    out
}

/// 把面板 SDK 与运行时引导注入插件面板 HTML（在 </head> 前；没有 head 时前置）。
pub fn inject_panel_sdk(html: &str) -> String {
    let payload =
        format!("<script data-tl-sdk=\"v1\">{PANEL_SDK_JS}</script>\n{PANEL_SDK_BOOTSTRAP}");
    let lower = html.to_ascii_lowercase();
    if let Some(pos) = lower.find("</head>") {
        let mut out = String::with_capacity(html.len() + payload.len());
        out.push_str(&html[..pos]);
        out.push_str(&payload);
        out.push_str(&html[pos..]);
        out
    } else {
        format!("{payload}{html}")
    }
}

async fn sections_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
) -> Response {
    let workspace_id = match workspace_access(&session, false) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let kernel_state = match super::workspace::with_kernel(&state, |kernel| {
        super::workspace::state_value(kernel, &workspace_id)
    }) {
        Ok(value) => value,
        Err(response) => return response,
    };
    Json(json!({ "sections": console_sections_from_state(&kernel_state) })).into_response()
}

/// 控制台插件面板页（供同源 iframe 加载）：仅允许已启用的 console-section 插件，
/// 内核只读读取面板 HTML（不写事实、不建数据目录、不触发权限），宿主注入面板 SDK。
async fn plugin_panel_page(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(plugin_id): AxumPath<String>,
) -> Response {
    let workspace_id = match workspace_access(&session, false) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let allowed = match super::workspace::with_kernel(&state, |kernel| {
        super::workspace::state_value(kernel, &workspace_id)
    }) {
        Ok(view) => console_sections_from_state(&view)
            .iter()
            .any(|item| item["pluginId"] == plugin_id),
        Err(response) => return response,
    };
    if !allowed {
        return panel_not_found();
    }
    match super::workspace::with_kernel(&state, |kernel| kernel.open_panel_for_host(&plugin_id)) {
        Ok(panel) => {
            let html = Html(inject_panel_sdk(&panel.html)).into_response();
            let mut response = html;
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(response) => response,
    }
}

fn panel_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Html("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>面板不可用</title></head><body><p>插件未安装、未启用或不提供控制台视图。</p></body></html>"),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn site_name_defaults_to_brand_and_persists_custom_value() {
        let tmp = tempdir().unwrap();
        let brand = crate::ext::product().brand();
        let initial = settings_view(tmp.path());
        assert_eq!(initial["siteName"], brand);
        assert_eq!(initial["custom"], false);

        let custom = validate_site_name("  我的站点  ").unwrap();
        assert_eq!(custom.as_deref(), Some("我的站点"));
        let mut file = load_settings(tmp.path());
        file.schema = CONSOLE_SETTINGS_SCHEMA;
        file.site_name = custom;
        save_settings(tmp.path(), &file).unwrap();

        let saved = settings_view(tmp.path());
        assert_eq!(saved["siteName"], "我的站点");
        assert_eq!(saved["custom"], true);
        assert_eq!(saved["defaultSiteName"], brand);

        // 空串表示恢复默认（删除覆盖）。
        assert_eq!(validate_site_name("   ").unwrap(), None);
    }

    #[test]
    fn site_name_rejects_too_long_and_control_characters() {
        assert!(validate_site_name(&"x".repeat(81)).is_err());
        assert!(validate_site_name("bad\nname").is_err());
        assert_eq!(
            validate_site_name(&"x".repeat(80)).unwrap().unwrap().len(),
            80
        );
    }

    #[test]
    fn maintenance_defaults_off_and_roundtrips_with_validation() {
        let tmp = tempdir().unwrap();
        let initial = settings_view(tmp.path());
        assert_eq!(initial["maintenance"]["enabled"], false);
        assert_eq!(initial["maintenance"]["message"], "");
        assert_eq!(
            initial["maintenance"]["defaultMessage"],
            DEFAULT_MAINTENANCE_MESSAGE
        );
        assert_eq!(maintenance_status(tmp.path()), (false, None));

        assert_eq!(validate_maintenance_message("   ").unwrap(), None);
        assert_eq!(
            validate_maintenance_message("  系统升级中，稍后回来  ").unwrap(),
            Some("系统升级中，稍后回来".to_string())
        );
        assert!(validate_maintenance_message(&"x".repeat(201)).is_err());
        assert!(validate_maintenance_message("bad\nmessage").is_err());

        let mut file = load_settings(tmp.path());
        file.schema = CONSOLE_SETTINGS_SCHEMA;
        file.maintenance_enabled = true;
        file.maintenance_message =
            validate_maintenance_message("  系统升级中，稍后回来  ").unwrap();
        save_settings(tmp.path(), &file).unwrap();
        let saved = settings_view(tmp.path());
        assert_eq!(saved["maintenance"]["enabled"], true);
        assert_eq!(saved["maintenance"]["message"], "系统升级中，稍后回来");
        assert_eq!(
            maintenance_status(tmp.path()),
            (true, Some("系统升级中，稍后回来".to_string()))
        );

        // 旧设置文件没有维护字段：默认关闭，不影响既有站点名设置。
        fs::write(
            settings_path(tmp.path()),
            r#"{"schema":1,"siteName":"旧站点"}"#,
        )
        .unwrap();
        let legacy = load_settings(tmp.path());
        assert_eq!(legacy.site_name.as_deref(), Some("旧站点"));
        assert!(!legacy.maintenance_enabled);
        assert!(legacy.maintenance_message.is_none());
    }

    #[test]
    fn site_name_falls_back_to_site_config_then_console_override() {
        let tmp = tempdir().unwrap();
        let site_root = tmp.path().join("site");
        let data_dir = site_root.join("data");
        fs::create_dir_all(site_root.join("config")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        // 非 data/ 目录（环境变量模式）：只认控制台覆盖或品牌名。
        let brand = crate::ext::product().brand();
        assert_eq!(default_site_name(tmp.path()), brand);
        assert_eq!(effective_site_name(tmp.path()), brand);

        // 站点配置写入了安装时的站点名：作为默认名称（无需控制台覆盖）。
        fs::write(
            site_root.join("config/hivepost.json"),
            r#"{"schema":1,"listen":"127.0.0.1:4318","databaseUrl":"postgres://a:b@127.0.0.1:5432/db?sslmode=disable","siteName":"安装时站点名"}"#,
        )
        .unwrap();
        assert_eq!(default_site_name(&data_dir), "安装时站点名");
        assert_eq!(effective_site_name(&data_dir), "安装时站点名");
        let view = settings_view(&data_dir);
        assert_eq!(view["siteName"], "安装时站点名");
        assert_eq!(view["defaultSiteName"], "安装时站点名");
        assert_eq!(view["custom"], false);

        // 控制台设置覆盖优先；清空覆盖后回到站点配置的名称。
        let mut file = load_settings(&data_dir);
        file.schema = CONSOLE_SETTINGS_SCHEMA;
        file.site_name = Some("控制台改名".into());
        save_settings(&data_dir, &file).unwrap();
        assert_eq!(effective_site_name(&data_dir), "控制台改名");
        assert_eq!(default_site_name(&data_dir), "安装时站点名");
        file.site_name = None;
        save_settings(&data_dir, &file).unwrap();
        assert_eq!(effective_site_name(&data_dir), "安装时站点名");

        // 配置无 siteName → 回到品牌名；配置损坏同样安全回退。
        fs::write(
            site_root.join("config/hivepost.json"),
            r#"{"schema":1,"listen":"127.0.0.1:4318","databaseUrl":"postgres://a:b@127.0.0.1:5432/db?sslmode=disable"}"#,
        )
        .unwrap();
        assert_eq!(default_site_name(&data_dir), brand);
        fs::write(site_root.join("config/hivepost.json"), "{broken").unwrap();
        assert_eq!(default_site_name(&data_dir), brand);
    }

    #[test]
    fn corrupt_settings_file_falls_back_to_defaults() {
        let tmp = tempdir().unwrap();
        let path = settings_path(tmp.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{not json").unwrap();
        let view = settings_view(tmp.path());
        assert_eq!(view["custom"], false);
        // 覆盖写后恢复正常。
        let mut file = load_settings(tmp.path());
        file.schema = CONSOLE_SETTINGS_SCHEMA;
        file.site_name = Some("恢复后".into());
        save_settings(tmp.path(), &file).unwrap();
        assert_eq!(settings_view(tmp.path())["siteName"], "恢复后");
    }

    #[test]
    fn sections_only_include_enabled_console_section_plugins() {
        let state = json!({
            "installed": [
                {
                    "enabled": true,
                    "manifest": {
                        "id": "fact-log", "name": "官方事实日志", "version": "0.4.0",
                        "provides": ["console-section"],
                        "console": {"slot": "facts", "title": "事实日志"},
                        "consoleApis": ["facts.read"]
                    }
                },
                {
                    "enabled": true,
                    "manifest": {
                        "id": "user-admin", "name": "官方用户管理", "version": "0.4.0",
                        "provides": ["console-section"],
                        "console": {"slot": "users", "title": "用户管理"},
                        "consoleApis": ["users.read", "users.manage"]
                    }
                },
                {
                    "enabled": false,
                    "manifest": {
                        "id": "disabled-section", "name": "停用的视图", "version": "0.1.0",
                        "provides": ["console-section"],
                        "console": {"slot": "facts", "title": "停用的视图"}
                    }
                },
                {
                    "enabled": true,
                    "manifest": {
                        "id": "layout-editor", "name": "布局编辑器", "version": "0.2.0",
                        "provides": ["layout-editor"]
                    }
                }
            ]
        });
        let sections = console_sections_from_state(&state);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0]["pluginId"], "fact-log");
        assert_eq!(sections[0]["slot"], "facts");
        assert_eq!(sections[0]["title"], "事实日志");
        assert_eq!(sections[0]["apis"][0], "facts.read");
        assert_eq!(sections[1]["pluginId"], "user-admin");
        assert_eq!(sections[1]["slot"], "users");
        assert_eq!(console_sections_from_state(&json!({})).len(), 0);
    }

    #[test]
    fn panel_sdk_is_injected_before_head_end_idempotently_marked() {
        let html = inject_panel_sdk(
            "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>panel</body></html>",
        );
        assert!(html.contains("data-tl-sdk=\"v1\""));
        assert!(html.contains("window.TimeloamPanelSdk"));
        assert!(html.contains("s.runtime"));
        let head_end = html.find("</head>").unwrap();
        let sdk_at = html.find("data-tl-sdk=\"v1\"").unwrap();
        assert!(sdk_at < head_end);
        // 无 head 的片段式 HTML 前置注入。
        let fragment = inject_panel_sdk("<div>panel</div>");
        assert!(fragment.starts_with("<script data-tl-sdk=\"v1\">"));
        assert!(fragment.ends_with("<div>panel</div>"));
    }
}
