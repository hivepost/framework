//! 公开只读页服务层（对外服务面最小纵切）：
//! - `GET /p/{*path}`：无需登录的公开只读页；只匹配插件清单 `publicPages[]` 声明的路径；
//! - 每次请求委托内核 `Kernel::run_public_page`：校验插件启用/宿主能力/策略/权限（`network` +
//!   只读动作所需权限）并调用只读动作（`{"path": "<route>"}`），未公开/未授权一律 fail-closed 404，
//!   不跳转登录、不泄露插件信息；
//! - 动作输出按宿主页面文档契约（[`hivepost_host::public_page::PublicPageDocument`]）严格解析，
//!   解析/执行失败返回不泄露细节的 500 通用错误页；
//! - 当前启用主题的 `publicLayout`（缺省用内置默认外壳）在服务端渲染，全部文本 HTML 转义，
//!   响应带严格 CSP（无脚本、仅同源外置样式表）与 `Cache-Control: no-store`；
//! - 维护模式开启时返回 503 维护提示页（与受保护页面一致）。

use super::console;
use super::web::{maintenance_response, PlatformWebState};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use hivepost_host::public_page::{
    render_public_page, PublicBlock, PublicLayout, PublicPageDocument, PublicRenderContext,
    PUBLIC_PAGE_CSP,
};
use serde_json::{json, Map, Value};
use std::path::Path;

const TITLE_NOT_FOUND: &str = "页面不存在";
const MESSAGE_NOT_FOUND: &str = "你访问的页面不存在或未公开。";
const TITLE_UNAVAILABLE: &str = "页面暂不可用";
const MESSAGE_UNAVAILABLE: &str = "页面暂时无法显示，请稍后再试。";

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/p", get(public_page_missing))
        .route("/p/{*path}", get(public_page))
        .route("/c", get(public_page_missing))
        .route("/c/{type_key}/", get(public_page_missing))
        .route("/c/{type_key}", get(content_list))
        .route("/c/{type_key}/{slug}", get(content_detail))
}

#[derive(serde::Deserialize, Default)]
struct ContentPageQuery {
    #[serde(default)]
    page: Option<String>,
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_string();
    }
    let mut out: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn content_maintenance_or_none(state: &PlatformWebState) -> Option<Response> {
    let (maintenance, message) = console::maintenance_status(&state.data_dir);
    if !maintenance {
        return None;
    }
    let site_name = console::effective_site_name(&state.data_dir);
    Some(maintenance_response(
        "/c/page",
        &site_name,
        message.as_deref(),
    ))
}

fn render_document_response(
    state: &PlatformWebState,
    status: StatusCode,
    document: &Value,
) -> Response {
    match PublicPageDocument::parse(document) {
        Ok(page) => render_page_response(state, status, &page),
        Err(_) => error_page_response(
            state,
            StatusCode::INTERNAL_SERVER_ERROR,
            TITLE_UNAVAILABLE,
            MESSAGE_UNAVAILABLE,
        ),
    }
}

async fn content_list(
    State(state): State<PlatformWebState>,
    AxumPath(type_key): AxumPath<String>,
    Query(query): Query<ContentPageQuery>,
) -> Response {
    if let Some(response) = content_maintenance_or_none(&state) {
        return response;
    }
    let page = query
        .page
        .as_deref()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .unwrap_or(1)
        .clamp(1, 100_000);
    let list = match super::content::public_list(&state, &type_key, page).await {
        Ok(Some(list)) => list,
        Ok(None) => {
            return error_page_response(
                &state,
                StatusCode::NOT_FOUND,
                TITLE_NOT_FOUND,
                MESSAGE_NOT_FOUND,
            )
        }
        Err(_) => {
            return error_page_response(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                TITLE_UNAVAILABLE,
                MESSAGE_UNAVAILABLE,
            )
        }
    };
    let mut blocks: Vec<Value> = Vec::new();
    if list.entries.is_empty() {
        blocks.push(json!({ "type": "note", "text": "暂无已发布内容。" }));
    } else {
        let cards: Vec<Value> = list
            .entries
            .iter()
            .map(|entry| {
                let mut meta = entry.published_date.clone();
                if let Some(category) = entry.categories.first() {
                    meta.push_str(" · ");
                    meta.push_str(category);
                }
                let mut card = Map::new();
                card.insert(
                    "title".into(),
                    Value::String(truncate_chars(&entry.title, 80)),
                );
                card.insert("meta".into(), Value::String(truncate_chars(&meta, 60)));
                if !entry.excerpt.trim().is_empty() {
                    card.insert(
                        "text".into(),
                        Value::String(truncate_chars(&entry.excerpt, 400)),
                    );
                }
                card.insert(
                    "href".into(),
                    Value::String(format!("/c/{}/{}", list.type_key, entry.slug)),
                );
                Value::Object(card)
            })
            .collect();
        blocks.push(json!({ "type": "cards", "items": cards }));
    }
    let total_pages = ((list.total + list.page_size - 1) / list.page_size).max(1);
    if list.total > list.page_size {
        blocks.push(json!({
            "type": "paragraph",
            "text": format!("第 {} / {} 页，共 {} 条", list.page, total_pages, list.total)
        }));
        let mut links: Vec<Value> = Vec::new();
        if list.page > 1 {
            let target = (list.page - 1).max(1);
            links.push(json!({
                "label": "上一页",
                "href": format!("/c/{}?page={}", list.type_key, target)
            }));
        }
        if list.page < total_pages {
            links.push(json!({
                "label": "下一页",
                "href": format!("/c/{}?page={}", list.type_key, list.page + 1)
            }));
        }
        if !links.is_empty() {
            blocks.push(json!({ "type": "links", "items": links }));
        }
    }
    let description = if list.type_description.trim().is_empty() {
        format!("共 {} 条已发布内容", list.total)
    } else {
        list.type_description.clone()
    };
    let document = json!({
        "title": list.type_label,
        "description": truncate_chars(&description, 300),
        "blocks": blocks,
    });
    render_document_response(&state, StatusCode::OK, &document)
}

fn display_field_value(def: &super::content::ContentFieldDef, value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            let text = text.trim();
            if text.is_empty() {
                None
            } else {
                Some(truncate_chars(text, 300))
            }
        }
        Value::Bool(flag) => Some(if *flag { "是" } else { "否" }.to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => {
            let _ = def;
            None
        }
    }
}

async fn content_detail(
    State(state): State<PlatformWebState>,
    AxumPath((type_key, slug)): AxumPath<(String, String)>,
) -> Response {
    if let Some(response) = content_maintenance_or_none(&state) {
        return response;
    }
    let detail = match super::content::public_detail(&state, &type_key, &slug).await {
        Ok(Some(detail)) => detail,
        Ok(None) => {
            return error_page_response(
                &state,
                StatusCode::NOT_FOUND,
                TITLE_NOT_FOUND,
                MESSAGE_NOT_FOUND,
            )
        }
        Err(_) => {
            return error_page_response(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                TITLE_UNAVAILABLE,
                MESSAGE_UNAVAILABLE,
            )
        }
    };
    let mut blocks: Vec<Value> = Vec::new();
    for block in &detail.body_blocks {
        blocks.push(block.clone());
    }
    let mut definitions: Vec<Value> = Vec::new();
    definitions.push(json!({
        "term": "发布日期",
        "detail": truncate_chars(&detail.published_date, 300),
    }));
    if !detail.categories.is_empty() {
        definitions.push(json!({
            "term": "分类",
            "detail": truncate_chars(&detail.categories.join("、"), 300),
        }));
    }
    if !detail.tags.is_empty() {
        definitions.push(json!({
            "term": "标签",
            "detail": truncate_chars(&detail.tags.join("、"), 300),
        }));
    }
    for def in &detail.field_defs {
        let Some(value) = detail.fields.get(&def.key) else {
            continue;
        };
        let Some(display) = display_field_value(def, value) else {
            continue;
        };
        definitions.push(json!({
            "term": truncate_chars(&def.label, 60),
            "detail": display,
        }));
    }
    if !definitions.is_empty() && definitions.len() <= 24 {
        blocks.push(json!({ "type": "definitions", "items": definitions }));
    }
    let back_label = truncate_chars(&format!("← 返回{}", detail.type_label), 60);
    blocks.push(json!({
        "type": "links",
        "items": [{ "label": back_label, "href": format!("/c/{}", detail.type_key) }]
    }));
    let description = if detail.excerpt.trim().is_empty() {
        Value::Null
    } else {
        Value::String(truncate_chars(&detail.excerpt, 300))
    };
    let mut document = Map::new();
    document.insert(
        "title".into(),
        Value::String(truncate_chars(&detail.title, 120)),
    );
    if !description.is_null() {
        document.insert("description".into(), description);
    }
    document.insert("blocks".into(), Value::Array(blocks));
    render_document_response(&state, StatusCode::OK, &Value::Object(document))
}

struct ActiveThemeRender {
    id: String,
    name: String,
    layout: Option<PublicLayout>,
    settings: Map<String, Value>,
}

fn active_theme_render(data_dir: &Path) -> ActiveThemeRender {
    let fallback = || ActiveThemeRender {
        id: "hivepost-default".to_string(),
        name: "HivePost".to_string(),
        layout: None,
        settings: Map::new(),
    };
    let Ok(view) = hivepost_host::theme::theme_view(data_dir) else {
        return fallback();
    };
    let active_id = view
        .get("activeThemeId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(theme) = view
        .get("themes")
        .and_then(Value::as_array)
        .and_then(|themes| {
            themes
                .iter()
                .find(|item| item.get("id").and_then(Value::as_str) == Some(active_id))
                .or_else(|| themes.first())
        })
    else {
        return fallback();
    };
    ActiveThemeRender {
        id: theme
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("hivepost-default")
            .to_string(),
        name: theme
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("HivePost")
            .to_string(),
        layout: theme
            .get("publicLayout")
            .and_then(|raw| PublicLayout::parse(raw).ok()),
        settings: theme
            .get("values")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default(),
    }
}

fn render_page_response(
    state: &PlatformWebState,
    status: StatusCode,
    page: &PublicPageDocument,
) -> Response {
    let site_name = console::effective_site_name(&state.data_dir);
    let theme = active_theme_render(&state.data_dir);
    let stylesheet = state.web_app.public_css_url();
    let html = render_public_page(&PublicRenderContext {
        site_name: &site_name,
        theme_id: &theme.id,
        theme_name: &theme.name,
        settings: &theme.settings,
        layout: theme.layout.as_ref(),
        page,
        stylesheet: &stylesheet,
    });
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, PUBLIC_PAGE_CSP),
        ],
        html,
    )
        .into_response()
}

fn error_page_response(
    state: &PlatformWebState,
    status: StatusCode,
    title: &str,
    message: &str,
) -> Response {
    let page = PublicPageDocument {
        title: title.to_string(),
        description: None,
        blocks: vec![PublicBlock::Paragraph {
            text: message.to_string(),
        }],
    };
    render_page_response(state, status, &page)
}

async fn public_page_missing(State(state): State<PlatformWebState>) -> Response {
    error_page_response(
        &state,
        StatusCode::NOT_FOUND,
        TITLE_NOT_FOUND,
        MESSAGE_NOT_FOUND,
    )
}

async fn public_page(
    State(state): State<PlatformWebState>,
    AxumPath(rest): AxumPath<String>,
) -> Response {
    if rest.is_empty() {
        return error_page_response(
            &state,
            StatusCode::NOT_FOUND,
            TITLE_NOT_FOUND,
            MESSAGE_NOT_FOUND,
        );
    }
    let path = format!("/p/{rest}");
    if !hivepost_core::manifest::is_valid_public_page_path(&path) {
        return error_page_response(
            &state,
            StatusCode::NOT_FOUND,
            TITLE_NOT_FOUND,
            MESSAGE_NOT_FOUND,
        );
    }
    let (maintenance, message) = console::maintenance_status(&state.data_dir);
    if maintenance {
        let site_name = console::effective_site_name(&state.data_dir);
        return maintenance_response(&path, &site_name, message.as_deref());
    }
    let outcome = {
        let mut kernel = match state.kernel.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return error_page_response(
                    &state,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    TITLE_UNAVAILABLE,
                    MESSAGE_UNAVAILABLE,
                )
            }
        };
        kernel.run_public_page(&path)
    };
    match outcome {
        Ok(value) => match PublicPageDocument::parse(&value) {
            Ok(page) => render_page_response(&state, StatusCode::OK, &page),
            Err(_) => error_page_response(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                TITLE_UNAVAILABLE,
                MESSAGE_UNAVAILABLE,
            ),
        },
        Err(error) if error.code() == Some("public.not-found") => error_page_response(
            &state,
            StatusCode::NOT_FOUND,
            TITLE_NOT_FOUND,
            MESSAGE_NOT_FOUND,
        ),
        Err(_) => error_page_response(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            TITLE_UNAVAILABLE,
            MESSAGE_UNAVAILABLE,
        ),
    }
}
