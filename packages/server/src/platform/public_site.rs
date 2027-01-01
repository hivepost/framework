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
use super::logging::{RequestContext, RequestLogContext};
use super::routing::Surface;
use super::web::{maintenance_response, PlatformWebState};
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use hivepost_host::public_page::{
    render_public_page, PublicFeedLink, PublicLayout, PublicPageDocument, PublicRenderContext,
    PUBLIC_PAGE_CSP,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

const TITLE_NOT_FOUND: &str = "页面不存在";
const MESSAGE_NOT_FOUND: &str = "你访问的页面不存在或未公开。";
const TITLE_UNAVAILABLE: &str = "页面暂不可用";
const MESSAGE_UNAVAILABLE: &str = "页面暂时无法显示，请稍后再试。";
/// 租户主机登录交接落地失败：通用错误页文案（不区分过期/已用/主机不符/伪造/空 code/停用/受限等具体原因，不回显 code）。
const TITLE_HANDOFF_FAILED: &str = "登录未完成";
const MESSAGE_HANDOFF_FAILED: &str = "登录交接信息无效或已过期，请返回登录页重新登录。";
/// 落地表单 code 最大字节数（超过按无效处理）。
const MAX_HANDOFF_FORM_CODE_BYTES: usize = 256;
/// 落地表单请求体最大字节数（防滥用；超限按无效处理）。
const MAX_HANDOFF_FORM_BODY_BYTES: usize = 4096;

pub fn routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/", get(public_home))
        .route("/space", get(public_page_missing))
        .route("/space/", get(public_page_missing))
        .route("/space/{username}", get(public_space))
        .route("/p", get(public_page_missing))
        .route("/p/{*path}", get(public_page))
        .route("/c", get(public_page_missing))
        .route("/c/{type_key}/", get(public_page_missing))
        .route("/c/{type_key}", get(content_list))
        .route("/c/{type_key}/{slug}", get(content_detail))
        .route("/c/{type_key}/feed.xml", get(type_feed))
        .route("/space/{username}/feed.xml", get(space_feed))
        .route("/feed.xml", get(site_feed))
        .route("/_handoff", post(tenant_handoff_landing))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
}

fn request_scheme(state: &PlatformWebState) -> &'static str {
    if state.cookie_secure {
        "https"
    } else {
        "http"
    }
}

/// 当前请求主机（净化后小写；非法或缺失 `Host` 返回 `None`）。
fn request_host(headers: &HeaderMap) -> Option<String> {
    super::routing::request_host_lower(headers)
}

/// 某业务面的规范来源（`scheme://host`，不含结尾 `/`）：由路由绑定表按 canonical 绑定计算
///（默认纯路径模型取当前请求主机；绑定到精确主机时取该主机；配置了 `primaryHost` 时 `*` 绑定取主域名）。
fn canonical_origin(
    state: &PlatformWebState,
    headers: &HeaderMap,
    surface: Surface,
) -> Option<String> {
    let host = request_host(headers);
    state
        .routing
        .current()
        .canonical_origin(request_scheme(state), host.as_deref(), surface)
}

/// 业务面原生路径（含可选查询串）的规范绝对地址（canonical / RSS / 订阅源自动发现 / 站点地图）。
fn canonical_url(
    state: &PlatformWebState,
    headers: &HeaderMap,
    surface: Surface,
    native_path_and_query: &str,
) -> String {
    let host = request_host(headers);
    state.routing.current().canonical_url(
        request_scheme(state),
        host.as_deref(),
        surface,
        native_path_and_query,
    )
}

/// 个人空间的规范地址（由 `space` 业务面的 canonical 绑定决定挂载前缀与主机）。
fn space_public_url(state: &PlatformWebState, headers: &HeaderMap, handle: &str) -> String {
    let encoded = path_segment_encode(handle);
    canonical_url(state, headers, Surface::Space, &format!("/space/{encoded}"))
}

/// 作者订阅源的规范地址（与 [`space_public_url`] 同一绑定规则）。
fn space_feed_url(state: &PlatformWebState, headers: &HeaderMap, handle: &str) -> String {
    let encoded = path_segment_encode(handle);
    canonical_url(
        state,
        headers,
        Surface::Space,
        &format!("/space/{encoded}/feed.xml"),
    )
}

/// 站点地图条目：`/space/{handle}` 走 `space` 业务面规范地址，其余走 `public-site` 规范地址。
fn sitemap_location(state: &PlatformWebState, headers: &HeaderMap, path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/space/") {
        return canonical_url(state, headers, Surface::Space, &format!("/space/{rest}"));
    }
    canonical_url(state, headers, Surface::PublicSite, path)
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

async fn robots_txt(State(state): State<PlatformWebState>, headers: HeaderMap) -> Response {
    if console::maintenance_status(&state.data_dir).0 {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from("Service Unavailable\n"))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    let origin = canonical_origin(&state, &headers, Surface::PublicSite);
    let sitemap = origin
        .map(|value| format!("{value}/sitemap.xml"))
        .unwrap_or_else(|| "/sitemap.xml".to_string());
    let body = format!("User-agent: *\nAllow: /\nSitemap: {sitemap}\n");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "public, max-age=3600")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn sitemap_xml(State(state): State<PlatformWebState>, headers: HeaderMap) -> Response {
    if console::maintenance_status(&state.data_dir).0 {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from("Service Unavailable\n"))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    let entries = match super::content::public_sitemap(&state).await {
        Ok(entries) => entries,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::from("Service Unavailable\n"))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    };
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for (path, lastmod) in entries {
        let loc = sitemap_location(&state, &headers, &path);
        xml.push_str(&format!(
            "<url><loc>{}</loc><lastmod>{}</lastmod></url>\n",
            xml_escape(&loc),
            xml_escape(&lastmod)
        ));
    }
    xml.push_str("</urlset>\n");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .body(Body::from(xml))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Unix 秒 → RFC 2822 日期串（RSS 2.0 `pubDate`，UTC `+0000`）。
fn rfc822_from_unix(epoch: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let weekday = WEEKDAYS[((days + 4).rem_euclid(7)) as usize];
    format!(
        "{weekday}, {day:02} {} {year:04} {:02}:{:02}:{:02} +0000",
        MONTHS[(month - 1) as usize],
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// 公历日期（Howard Hinnant 算法；`z` 为 1970-01-01 起的天数）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (year + i64::from(month <= 2), month as u32, day as u32)
}

fn render_rss_xml(
    origin: &str,
    title: &str,
    link: &str,
    description: &str,
    self_url: &str,
    items: &[super::content::PublicRssItem],
) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\">\n<channel>\n",
    );
    xml.push_str(&format!("<title>{}</title>\n", xml_escape(title)));
    xml.push_str(&format!("<link>{}</link>\n", xml_escape(link)));
    xml.push_str(&format!(
        "<description>{}</description>\n",
        xml_escape(description)
    ));
    xml.push_str(&format!(
        "<atom:link href=\"{}\" rel=\"self\" type=\"application/rss+xml\"/>\n",
        xml_escape(self_url)
    ));
    if let Some(latest) = items.iter().map(|item| item.published_epoch).max() {
        xml.push_str(&format!(
            "<lastBuildDate>{}</lastBuildDate>\n",
            rfc822_from_unix(latest)
        ));
    }
    for item in items {
        let item_link = format!("{origin}/c/{}/{}", item.type_key, item.slug);
        xml.push_str("<item>\n");
        xml.push_str(&format!("<title>{}</title>\n", xml_escape(&item.title)));
        xml.push_str(&format!("<link>{}</link>\n", xml_escape(&item_link)));
        xml.push_str(&format!(
            "<guid isPermaLink=\"true\">{}</guid>\n",
            xml_escape(&item_link)
        ));
        xml.push_str(&format!(
            "<pubDate>{}</pubDate>\n",
            rfc822_from_unix(item.published_epoch)
        ));
        xml.push_str(&format!(
            "<description>{}</description>\n",
            xml_escape(&item.excerpt)
        ));
        for category in &item.categories {
            xml.push_str(&format!("<category>{}</category>\n", xml_escape(category)));
        }
        xml.push_str("</item>\n");
    }
    xml.push_str("</channel>\n</rss>\n");
    xml
}

fn rss_plain_response(status: StatusCode, body: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn rss_ok_response(xml: String, if_none_match: Option<&str>) -> Response {
    let etag = format!("\"{}\"", hex::encode(Sha256::digest(xml.as_bytes())));
    let cache = "public, max-age=0, must-revalidate";
    let matches_etag = if_none_match
        .map(|value| value.split(',').any(|item| item.trim() == etag))
        .unwrap_or(false);
    if matches_etag {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .header(header::CACHE_CONTROL, cache)
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/rss+xml; charset=utf-8")
        .header(header::CACHE_CONTROL, cache)
        .header(header::ETAG, etag)
        .body(Body::from(xml))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn header_if_none_match(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
}

async fn site_feed(State(state): State<PlatformWebState>, headers: HeaderMap) -> Response {
    if console::maintenance_status(&state.data_dir).0 {
        return rss_plain_response(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n");
    }
    let items = match super::content::public_rss_site(&state).await {
        Ok(items) => items,
        Err(_) => {
            return rss_plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Service Unavailable\n")
        }
    };
    let site_name = console::effective_site_name(&state.data_dir);
    let origin = canonical_origin(&state, &headers, Surface::PublicSite).unwrap_or_default();
    let description = format!("{site_name} 最新发布内容");
    let xml = render_rss_xml(
        &origin,
        &site_name,
        &format!("{origin}/"),
        &description,
        &format!("{origin}/feed.xml"),
        &items,
    );
    rss_ok_response(xml, header_if_none_match(&headers))
}

async fn type_feed(
    State(state): State<PlatformWebState>,
    AxumPath(type_key): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if console::maintenance_status(&state.data_dir).0 {
        return rss_plain_response(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n");
    }
    let channel = match super::content::public_rss_type(&state, &type_key).await {
        Ok(Some(channel)) => channel,
        Ok(None) => return rss_plain_response(StatusCode::NOT_FOUND, "Not Found\n"),
        Err(_) => {
            return rss_plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Service Unavailable\n")
        }
    };
    let site_name = console::effective_site_name(&state.data_dir);
    let origin = canonical_origin(&state, &headers, Surface::PublicSite).unwrap_or_default();
    let description = if channel.description.trim().is_empty() {
        format!("{} 栏目最新内容", channel.title)
    } else {
        channel.description.clone()
    };
    let xml = render_rss_xml(
        &origin,
        &format!("{} - {site_name}", channel.title),
        &format!("{origin}/c/{type_key}"),
        &description,
        &format!("{origin}/c/{type_key}/feed.xml"),
        &channel.items,
    );
    rss_ok_response(xml, header_if_none_match(&headers))
}

async fn space_feed(
    State(state): State<PlatformWebState>,
    AxumPath(handle): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if console::maintenance_status(&state.data_dir).0 {
        return rss_plain_response(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable\n");
    }
    let (current_handle, channel) = match super::content::public_rss_author(&state, &handle).await {
        Ok(super::content::PublicRssAuthorLookup::Found { handle, channel }) => (handle, channel),
        Ok(super::content::PublicRssAuthorLookup::Redirect(current)) => {
            // 旧 handle 跳转到当前 handle 的租户规范入口（无租户映射时回退既有 space 绑定语义）。
            let location = state.routing.current().space_redirect_url(
                request_scheme(&state),
                request_host(&headers).as_deref(),
                &current,
                true,
            );
            return Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, location)
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        Ok(super::content::PublicRssAuthorLookup::NotFound) => {
            return rss_plain_response(StatusCode::NOT_FOUND, "Not Found\n")
        }
        Err(_) => {
            return rss_plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Service Unavailable\n")
        }
    };
    let site_name = console::effective_site_name(&state.data_dir);
    let item_origin = canonical_origin(&state, &headers, Surface::PublicSite).unwrap_or_default();
    let display = channel.title.trim();
    let label = if display.is_empty() {
        current_handle.as_str()
    } else {
        display
    };
    let description = if channel.description.trim().is_empty() {
        format!("{label} 的公开空间最新内容")
    } else {
        channel.description.clone()
    };
    let xml = render_rss_xml(
        &item_origin,
        &format!("{label} - {site_name}"),
        &space_public_url(&state, &headers, &current_handle),
        &description,
        &space_feed_url(&state, &headers, &current_handle),
        &channel.items,
    );
    rss_ok_response(xml, header_if_none_match(&headers))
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

fn feed_link(origin: Option<&str>, path: &str, title: &str) -> PublicFeedLink {
    let href = match origin {
        Some(value) => format!("{value}{path}"),
        None => path.to_string(),
    };
    PublicFeedLink {
        title: title.to_string(),
        href,
    }
}

fn site_feed_link(origin: Option<&str>, site_name: &str) -> PublicFeedLink {
    feed_link(origin, "/feed.xml", site_name)
}

fn type_feed_link(
    origin: Option<&str>,
    type_key: &str,
    type_label: &str,
    site_name: &str,
) -> PublicFeedLink {
    feed_link(
        origin,
        &format!("/c/{}/feed.xml", type_key),
        &format!("{type_label} - {site_name}"),
    )
}

fn author_feed_link(
    state: &PlatformWebState,
    headers: &HeaderMap,
    handle: &str,
    display_name: &str,
    site_name: &str,
) -> PublicFeedLink {
    let label = if display_name.trim().is_empty() {
        handle
    } else {
        display_name.trim()
    };
    PublicFeedLink {
        title: format!("{label} - {site_name}"),
        href: space_feed_url(state, headers, handle),
    }
}

fn render_content_document_response(
    state: &PlatformWebState,
    status: StatusCode,
    document: &Value,
    canonical: Option<String>,
    og_type: Option<&'static str>,
    og_image: Option<String>,
    feeds: Vec<PublicFeedLink>,
    if_none_match: Option<&str>,
    cacheable: bool,
) -> Response {
    let block_registry = super::plugin_blocks::registry_for_state(state);
    match PublicPageDocument::parse_with_registry(document, &block_registry, true) {
        Ok(page) => {
            let seo = PublicSeo {
                canonical,
                robots: "index,follow",
                og_type,
                og_image,
                cacheable,
                feeds,
            };
            render_public_response(state, status, &page, &seo, if_none_match)
        }
        Err(_) => error_page_response(
            state,
            StatusCode::INTERNAL_SERVER_ERROR,
            TITLE_UNAVAILABLE,
            MESSAGE_UNAVAILABLE,
        ),
    }
}

fn path_segment_encode(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn feed_cards(entries: &[super::content::PublicFeedEntry]) -> Vec<Value> {
    entries
        .iter()
        .map(|entry| {
            let mut meta = format!("{} · {}", entry.type_label, entry.published_date);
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
                Value::String(format!("/c/{}/{}", entry.type_key, entry.slug)),
            );
            Value::Object(card)
        })
        .collect()
}

async fn public_home(State(state): State<PlatformWebState>, headers: HeaderMap) -> Response {
    if let Some(response) = content_maintenance_or_none(&state) {
        return response;
    }
    let entries = match super::content::public_home_entries(&state, 12).await {
        Ok(entries) => entries,
        Err(_) => {
            return error_page_response(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                TITLE_UNAVAILABLE,
                MESSAGE_UNAVAILABLE,
            )
        }
    };
    let site_name = console::effective_site_name(&state.data_dir);
    let mut blocks: Vec<Value> = Vec::new();
    if entries.is_empty() {
        blocks.push(json!({ "type": "note", "text": "暂无已发布内容。" }));
    } else {
        blocks.push(json!({ "type": "cards", "items": feed_cards(&entries) }));
    }
    let document = json!({
        "title": truncate_chars(&site_name, 120),
        "description": "最新发布内容",
        "blocks": blocks,
    });
    let origin = canonical_origin(&state, &headers, Surface::PublicSite);
    let canonical = origin
        .as_deref()
        .map(|value| format!("{value}/"))
        .unwrap_or_else(|| "/".to_string());
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok());
    let feeds = vec![site_feed_link(origin.as_deref(), &site_name)];
    render_content_document_response(
        &state,
        StatusCode::OK,
        &document,
        Some(canonical),
        Some("website"),
        None,
        feeds,
        if_none_match,
        true,
    )
}

async fn public_space(
    State(state): State<PlatformWebState>,
    AxumPath(handle): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = content_maintenance_or_none(&state) {
        return response;
    }
    let space = match super::content::public_space(&state, &handle).await {
        Ok(super::content::PublicSpaceLookup::Found(space)) => space,
        Ok(super::content::PublicSpaceLookup::Redirect(current)) => {
            // 旧 handle 跳转到当前 handle 的租户规范入口（无租户映射时回退既有 space 绑定语义）。
            let location = state.routing.current().space_redirect_url(
                request_scheme(&state),
                request_host(&headers).as_deref(),
                &current,
                false,
            );
            return Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, location)
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        Ok(super::content::PublicSpaceLookup::NotFound) => {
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
    let viewer = match super::web::cookie_session_token(&headers) {
        Some(token) => state.auth.authenticate(&token).await.ok().flatten(),
        None => None,
    };
    let is_owner = viewer
        .as_ref()
        .is_some_and(|session| session.account_id == space.account_id);
    let mut blocks: Vec<Value> = Vec::new();
    if let Some(sha) = space
        .avatar_sha256
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let display = space.display_name.trim();
        let alt = truncate_chars(
            if display.is_empty() {
                space.handle.as_str()
            } else {
                display
            },
            200,
        );
        let mut avatar = Map::new();
        avatar.insert("type".into(), Value::String("image".into()));
        avatar.insert("src".into(), Value::String(format!("/media/{sha}")));
        avatar.insert("alt".into(), Value::String(alt));
        if let (Some(width), Some(height)) = (space.avatar_width, space.avatar_height) {
            if width > 0 && height > 0 {
                let (scaled_width, scaled_height) = if width > 96 {
                    (
                        96u32,
                        ((u64::from(height) * 96) / u64::from(width)).max(1) as u32,
                    )
                } else {
                    (width, height)
                };
                avatar.insert("width".into(), Value::from(scaled_width));
                avatar.insert("height".into(), Value::from(scaled_height));
            }
        }
        blocks.push(Value::Object(avatar));
    }
    let bio = space.bio.trim();
    if !bio.is_empty() {
        blocks.push(json!({ "type": "paragraph", "text": truncate_chars(bio, 500) }));
    }
    if space.entries.is_empty() {
        blocks.push(json!({ "type": "note", "text": "暂无已发布内容。" }));
    } else {
        blocks.push(json!({ "type": "cards", "items": feed_cards(&space.entries) }));
    }
    if is_owner {
        blocks.push(json!({
            "type": "links",
            "items": [
                { "label": "进入工作区", "href": "/workspace" },
                { "label": "创作台", "href": "/studio" },
                { "label": "账户设置", "href": "/account" }
            ]
        }));
    }
    // 租户主机访客视图：最小登录入口。公开页产品 CSP 保持无脚本（`script-src` 缺省即禁止），
    // 链接仅写站内相对路径（公开页 href 契约只允许以单个 `/` 开头），由租户主机回主域名
    // 302 保留查询串落到主域名 `/login?returnToTenant=<当前租户主机>`。
    let tenant_host = request_host(&headers);
    let on_tenant_host = state
        .routing
        .current()
        .tenant_handle_for_host(tenant_host.as_deref())
        .is_some();
    if viewer.is_none() && on_tenant_host {
        if let Some(host) = tenant_host.as_deref() {
            blocks.push(json!({
                "type": "links",
                "items": [{
                    "label": "登录",
                    "href": format!("/login?returnToTenant={host}")
                }]
            }));
        }
    }
    let canonical = space_public_url(&state, &headers, &space.handle);
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok());
    let display = space.display_name.trim();
    let description = truncate_chars(
        &if !display.is_empty() && display != space.handle {
            format!("{}（@{}）的公开主页", display, space.handle)
        } else {
            format!("{} 的公开主页", space.handle)
        },
        300,
    );
    let document = json!({
        "title": truncate_chars(&format!("@{}", space.handle), 120),
        "description": description,
        "blocks": blocks,
    });
    let site_name = console::effective_site_name(&state.data_dir);
    let site_origin = canonical_origin(&state, &headers, Surface::PublicSite);
    let feeds = vec![
        site_feed_link(site_origin.as_deref(), &site_name),
        author_feed_link(
            &state,
            &headers,
            &space.handle,
            &space.display_name,
            &site_name,
        ),
    ];
    render_content_document_response(
        &state,
        StatusCode::OK,
        &document,
        Some(canonical),
        Some("profile"),
        None,
        feeds,
        if_none_match,
        !is_owner,
    )
}

async fn content_list(
    State(state): State<PlatformWebState>,
    AxumPath(type_key): AxumPath<String>,
    Query(query): Query<ContentPageQuery>,
    headers: HeaderMap,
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
    let mut canonical_path = format!("/c/{}", list.type_key);
    if list.page > 1 {
        canonical_path.push_str(&format!("?page={}", list.page));
    }
    let origin = canonical_origin(&state, &headers, Surface::PublicSite);
    let canonical = origin
        .as_deref()
        .map(|value| format!("{value}{canonical_path}"))
        .unwrap_or(canonical_path);
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok());
    let site_name = console::effective_site_name(&state.data_dir);
    let feeds = vec![
        site_feed_link(origin.as_deref(), &site_name),
        type_feed_link(
            origin.as_deref(),
            &list.type_key,
            &list.type_label,
            &site_name,
        ),
    ];
    render_content_document_response(
        &state,
        StatusCode::OK,
        &document,
        Some(canonical),
        Some("website"),
        None,
        feeds,
        if_none_match,
        true,
    )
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
    headers: HeaderMap,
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
    let mut nav_items: Vec<Value> = Vec::new();
    if let Some(author) = detail
        .author_handle
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        nav_items.push(json!({
            "label": truncate_chars(&format!("作者：{author}"), 60),
            "href": format!("/space/{}", path_segment_encode(author)),
        }));
    }
    nav_items.push(json!({
        "label": back_label,
        "href": format!("/c/{}", detail.type_key),
    }));
    blocks.push(json!({
        "type": "links",
        "items": nav_items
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
    let origin = canonical_origin(&state, &headers, Surface::PublicSite);
    let canonical_path = format!("/c/{}/{}", detail.type_key, detail.slug);
    let canonical = origin
        .as_ref()
        .map(|value| format!("{value}{canonical_path}"))
        .unwrap_or(canonical_path);
    let og_image = detail.og_image_sha.as_ref().map(|sha| match &origin {
        Some(value) => format!("{value}/media/{sha}"),
        None => format!("/media/{sha}"),
    });
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok());
    let site_name = console::effective_site_name(&state.data_dir);
    let mut feeds = vec![
        site_feed_link(origin.as_deref(), &site_name),
        type_feed_link(
            origin.as_deref(),
            &detail.type_key,
            &detail.type_label,
            &site_name,
        ),
    ];
    if let Some(author) = detail
        .author_handle
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        feeds.push(author_feed_link(
            &state, &headers, author, author, &site_name,
        ));
    }
    render_content_document_response(
        &state,
        StatusCode::OK,
        &Value::Object(document),
        Some(canonical),
        Some("article"),
        og_image,
        feeds,
        if_none_match,
        true,
    )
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

struct PublicSeo {
    canonical: Option<String>,
    robots: &'static str,
    og_type: Option<&'static str>,
    og_image: Option<String>,
    cacheable: bool,
    feeds: Vec<PublicFeedLink>,
}

fn render_public_response(
    state: &PlatformWebState,
    status: StatusCode,
    page: &PublicPageDocument,
    seo: &PublicSeo,
    if_none_match: Option<&str>,
) -> Response {
    let site_name = console::effective_site_name(&state.data_dir);
    let theme = active_theme_render(&state.data_dir);
    let stylesheet = state.web_app.public_css_url();
    let block_registry = super::plugin_blocks::registry_for_state(state);
    let html = render_public_page(&PublicRenderContext {
        site_name: &site_name,
        theme_id: &theme.id,
        theme_name: &theme.name,
        settings: &theme.settings,
        layout: theme.layout.as_ref(),
        page,
        stylesheet: &stylesheet,
        canonical: seo.canonical.as_deref(),
        robots: Some(seo.robots),
        og_type: seo.og_type,
        og_image: seo.og_image.as_deref(),
        feed_links: &seo.feeds,
        block_registry: Some(&block_registry),
    });
    if seo.cacheable {
        let etag = format!("\"{}\"", hex::encode(Sha256::digest(html.as_bytes())));
        let cache = "public, max-age=0, must-revalidate";
        let matches_etag = if_none_match
            .map(|value| value.split(',').any(|item| item.trim() == etag))
            .unwrap_or(false);
        if matches_etag {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, etag)
                .header(header::CACHE_CONTROL, cache)
                .header(header::CONTENT_SECURITY_POLICY, PUBLIC_PAGE_CSP)
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        return Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, cache)
            .header(header::ETAG, etag)
            .header(header::CONTENT_SECURITY_POLICY, PUBLIC_PAGE_CSP)
            .body(Body::from(html))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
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

fn render_page_response(
    state: &PlatformWebState,
    status: StatusCode,
    page: &PublicPageDocument,
) -> Response {
    let seo = PublicSeo {
        canonical: None,
        robots: if status == StatusCode::OK {
            "index,follow"
        } else {
            "noindex,nofollow"
        },
        og_type: None,
        og_image: None,
        cacheable: false,
        feeds: Vec::new(),
    };
    render_public_response(state, status, page, &seo, None)
}

fn error_page_response(
    state: &PlatformWebState,
    status: StatusCode,
    title: &str,
    message: &str,
) -> Response {
    let page = PublicPageDocument::simple_paragraph(title, None, message);
    render_page_response(state, status, &page)
}

/// 租户主机一次性登录交接落地（`POST /_handoff`，页面表单 `application/x-www-form-urlencoded`）：
/// 只在有效租户主机上由 `RoutingTable::resolve` 直通（其它主机 404、租户主机非 POST 405）。
/// 解析 `code` 后复用 `PlatformAuth::exchange_handoff` 原子单次消费并签发当前主机 host-only
/// 会话（`Set-Cookie` 无 `Domain`、`Cache-Control: no-store`）；成功 `303 See Other` 到 `/`；
/// 失败统一通用 `401` 错误页（不区分原因、不回显 code）；审计仍为 `auth.handoff.exchange` 元信息。
async fn tenant_handoff_landing(
    State(state): State<PlatformWebState>,
    Extension(request_ctx): Extension<RequestContext>,
    Extension(log_ctx): Extension<RequestLogContext>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(response) = content_maintenance_or_none(&state) {
        return response;
    }
    let Some(host) = request_host(&headers) else {
        return error_page_response(
            &state,
            StatusCode::NOT_FOUND,
            TITLE_NOT_FOUND,
            MESSAGE_NOT_FOUND,
        );
    };
    if state
        .routing
        .current()
        .tenant_handle_for_host(Some(&host))
        .is_none()
    {
        return error_page_response(
            &state,
            StatusCode::NOT_FOUND,
            TITLE_NOT_FOUND,
            MESSAGE_NOT_FOUND,
        );
    }
    let invalid = || {
        error_page_response(
            &state,
            StatusCode::UNAUTHORIZED,
            TITLE_HANDOFF_FAILED,
            MESSAGE_HANDOFF_FAILED,
        )
    };
    if body.len() > MAX_HANDOFF_FORM_BODY_BYTES {
        super::web::record_handoff_audit(
            &state,
            None,
            "auth.handoff.exchange",
            "failure",
            "validation",
            &host,
            &request_ctx.request_id,
            json!({}),
        )
        .await;
        return invalid();
    }
    let raw = match std::str::from_utf8(&body) {
        Ok(raw) => raw,
        Err(_) => return invalid(),
    };
    let code = match form_code_field(raw) {
        Ok(code) => code,
        Err(()) => {
            super::web::record_handoff_audit(
                &state,
                None,
                "auth.handoff.exchange",
                "failure",
                "validation",
                &host,
                &request_ctx.request_id,
                json!({}),
            )
            .await;
            return invalid();
        }
    };
    if code.len() > MAX_HANDOFF_FORM_CODE_BYTES {
        super::web::record_handoff_audit(
            &state,
            None,
            "auth.handoff.exchange",
            "failure",
            "code-too-long",
            &host,
            &request_ctx.request_id,
            json!({}),
        )
        .await;
        return invalid();
    }
    let presented = super::web::cookie_session_token(&headers);
    match state
        .auth
        .exchange_handoff(&code, &host, presented.as_deref(), &request_ctx.request_id)
        .await
    {
        Ok((issued, _stored_next)) => {
            log_ctx.set_actor(&issued.session.username);
            log_ctx.set_workspace(issued.session.workspace_id.as_deref().unwrap_or("none"));
            let mut response = Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(header::LOCATION, "/")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            if let Ok(cookie) = header::HeaderValue::from_str(&super::web::session_cookie_header(
                &issued.token,
                state.cookie_secure,
                None,
            )) {
                response.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            response
        }
        Err(_) => invalid(),
    }
}

/// 解析 `application/x-www-form-urlencoded` 表单中的 `code` 字段（首个且唯一；无 `code` 字段返回空串）。
fn form_code_field(raw: &str) -> Result<String, ()> {
    let mut code: Option<String> = None;
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key_raw, value_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = form_percent_decode(key_raw).ok_or(())?;
        let value = form_percent_decode(value_raw).ok_or(())?;
        if key == "code" {
            if code.is_some() {
                return Err(());
            }
            code = Some(value);
        }
    }
    Ok(code.unwrap_or_default())
}

fn form_percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len() {
                    return None;
                }
                let high = hex_value(bytes[index + 1])?;
                let low = hex_value(bytes[index + 2])?;
                out.push((high << 4) | low);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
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
    let (outcome, block_registry) = {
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
        let registry = super::plugin_blocks::registry_from_kernel(&kernel);
        let outcome = kernel.run_public_page(&path);
        (outcome, registry)
    };
    match outcome {
        Ok(value) => {
            match PublicPageDocument::parse_with_registry(&value, &block_registry, false) {
                Ok(page) => render_page_response(&state, StatusCode::OK, &page),
                Err(_) => error_page_response(
                    &state,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    TITLE_UNAVAILABLE,
                    MESSAGE_UNAVAILABLE,
                ),
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_item() -> super::super::content::PublicRssItem {
        super::super::content::PublicRssItem {
            type_key: "post".to_string(),
            type_label: "文章".to_string(),
            slug: "hello".to_string(),
            title: "标题 <b>&\"引号\"</b>".to_string(),
            excerpt: "摘要 <script>alert(1)</script> & 说明".to_string(),
            published_epoch: 1_767_225_600,
            author_handle: Some("demo".to_string()),
            categories: vec!["技术 & <script>".to_string()],
        }
    }

    #[test]
    fn handoff_form_code_parser_handles_urlencoded_and_rejects_malformed() {
        assert_eq!(form_code_field("code=abc123"), Ok("abc123".to_string()));
        assert_eq!(
            form_code_field("x=1&code=a%2Fb+c&y=2"),
            Ok("a/b c".to_string())
        );
        assert_eq!(form_code_field("x=1"), Ok(String::new()));
        assert_eq!(form_code_field("code=one&code=two"), Err(()));
        assert_eq!(form_code_field("code=%2"), Err(()));
        assert_eq!(form_code_field("code=%zz"), Err(()));
        assert_eq!(form_code_field("code=%E0%A4%A"), Err(()));
    }

    #[test]
    fn rfc822_formats_utc_epochs() {
        assert_eq!(rfc822_from_unix(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(rfc822_from_unix(-86_400), "Wed, 31 Dec 1969 00:00:00 +0000");
        // 2000-02-29T12:34:56Z（闰年）
        assert_eq!(
            rfc822_from_unix(951_827_696),
            "Tue, 29 Feb 2000 12:34:56 +0000"
        );
        // 2026-01-01T00:00:00Z（周四）
        assert_eq!(
            rfc822_from_unix(1_767_225_600),
            "Thu, 01 Jan 2026 00:00:00 +0000"
        );
        // 2026-12-31T23:59:59Z（周四）
        assert_eq!(
            rfc822_from_unix(1_798_761_599),
            "Thu, 31 Dec 2026 23:59:59 +0000"
        );
    }

    #[test]
    fn rss_xml_escapes_all_fields_and_links_items() {
        let items = vec![sample_item()];
        let xml = render_rss_xml(
            "https://example.com",
            "站点 <RSS> & 标题",
            "https://example.com/",
            "描述 <x> & \"引号\"",
            "https://example.com/feed.xml?x=1&y=2",
            &items,
        );
        assert!(
            xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
            "{xml}"
        );
        assert!(
            xml.contains("<rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\">"),
            "{xml}"
        );
        assert!(
            xml.contains("<title>站点 &lt;RSS&gt; &amp; 标题</title>"),
            "{xml}"
        );
        assert!(
            xml.contains("<description>描述 &lt;x&gt; &amp; &quot;引号&quot;</description>"),
            "{xml}"
        );
        assert!(
            xml.contains("<atom:link href=\"https://example.com/feed.xml?x=1&amp;y=2\" rel=\"self\" type=\"application/rss+xml\"/>"),
            "{xml}"
        );
        assert!(
            xml.contains("<lastBuildDate>Thu, 01 Jan 2026 00:00:00 +0000</lastBuildDate>"),
            "{xml}"
        );
        assert!(
            xml.contains("<title>标题 &lt;b&gt;&amp;&quot;引号&quot;&lt;/b&gt;</title>"),
            "{xml}"
        );
        assert!(
            xml.contains("<link>https://example.com/c/post/hello</link>"),
            "{xml}"
        );
        assert!(
            xml.contains("<guid isPermaLink=\"true\">https://example.com/c/post/hello</guid>"),
            "{xml}"
        );
        assert!(
            xml.contains("<pubDate>Thu, 01 Jan 2026 00:00:00 +0000</pubDate>"),
            "{xml}"
        );
        assert!(
            xml.contains(
                "<description>摘要 &lt;script&gt;alert(1)&lt;/script&gt; &amp; 说明</description>"
            ),
            "{xml}"
        );
        assert!(
            xml.contains("<category>技术 &amp; &lt;script&gt;</category>"),
            "{xml}"
        );
        assert!(!xml.contains("<script>"), "{xml}");
        assert!(!xml.contains("<b>&"), "{xml}");
        assert!(xml.contains("</channel>\n</rss>\n"), "{xml}");

        let empty = render_rss_xml(
            "https://example.com",
            "空站",
            "https://example.com/",
            "暂无内容",
            "https://example.com/feed.xml",
            &[],
        );
        assert!(!empty.contains("<lastBuildDate>"), "{empty}");
        assert!(!empty.contains("<item>"), "{empty}");
    }
}
