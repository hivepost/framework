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
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use hivepost_host::public_page::{
    render_public_page, PublicBlock, PublicLayout, PublicPageDocument, PublicRenderContext,
    PUBLIC_PAGE_CSP,
};
use serde_json::{Map, Value};
use std::path::Path;

const TITLE_NOT_FOUND: &str = "页面不存在";
const MESSAGE_NOT_FOUND: &str = "你访问的页面不存在或未公开。";
const TITLE_UNAVAILABLE: &str = "页面暂不可用";
const MESSAGE_UNAVAILABLE: &str = "页面暂时无法显示，请稍后再试。";

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/p", get(public_page_missing))
        .route("/p/{*path}", get(public_page))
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
