//! 公开只读页面契约与主题服务端渲染（HivePost 宿主通用层，零产品域）。
//!
//! 公开页面由插件清单 `publicPages[]` 声明路由，插件只读动作输出结构化「页面文档」JSON：
//! - 宿主通过统一块注册表（[`crate::blocks`]）严格解析页面文档（字段白名单、长度/数量上限、
//!   控制字符拒绝），不接受原始 HTML；
//! - 主题在 `theme.json` 的 `publicLayout` 中声明页面外壳（stack / heading / text / page），
//!   与正文块共用同一套块模型、校验/迁移与服务端渲染入口；
//! - 渲染输出全部做 HTML 转义并配套严格 CSP（`script-src 'none'`、仅外置样式表），
//!   与工作区/控制台 SPA 壳隔离。

use crate::blocks::{BlockContext, BlockNode, BlockRegistry, BlockRenderContext};
use serde_json::{Map, Value};

/// 公开页响应 CSP：禁止脚本与内联样式，仅允许同源外置样式表与同源/内联数据图片。
pub const PUBLIC_PAGE_CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

pub const PUBLIC_PAGE_TITLE_MAX_CHARS: usize = 120;
pub const PUBLIC_PAGE_DESCRIPTION_MAX_CHARS: usize = 300;
pub const PUBLIC_PAGE_MAX_BLOCKS: usize = 50;
pub const PUBLIC_PAGE_TEXT_MAX_CHARS: usize = 2_000;
pub const PUBLIC_LAYOUT_MAX_NODES: usize = 64;
pub const PUBLIC_LAYOUT_MAX_DEPTH: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicPageDocument {
    pub title: String,
    pub description: Option<String>,
    pub blocks: Vec<BlockNode>,
}

fn reject_unknown_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    label: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.iter().any(|item| item == key) {
            return Err(format!("{label} 含未知字段：{key}"));
        }
    }
    Ok(())
}

fn clean_text(
    raw: &str,
    field: &str,
    min_chars: usize,
    max_chars: usize,
    allow_newlines: bool,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed
        .chars()
        .any(|ch| ch.is_control() && !(allow_newlines && matches!(ch, '\n' | '\t')))
    {
        return Err(format!("{field} 不能包含控制字符"));
    }
    let count = trimmed.chars().count();
    if count < min_chars || count > max_chars {
        return Err(format!("{field} 长度需在 {min_chars}–{max_chars} 字符之间"));
    }
    Ok(trimmed.to_string())
}

fn string_field(
    obj: &Map<String, Value>,
    key: &str,
    label: &str,
    min_chars: usize,
    max_chars: usize,
    allow_newlines: bool,
) -> Result<String, String> {
    let value = obj.get(key).ok_or_else(|| format!("{label} 缺少 {key}"))?;
    let raw = value
        .as_str()
        .ok_or_else(|| format!("{label}.{key} 必须是字符串"))?;
    clean_text(
        raw,
        &format!("{label}.{key}"),
        min_chars,
        max_chars,
        allow_newlines,
    )
}

fn optional_string_field(
    obj: &Map<String, Value>,
    key: &str,
    label: &str,
    max_chars: usize,
    allow_newlines: bool,
) -> Result<Option<String>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(value) => {
            let raw = value
                .as_str()
                .ok_or_else(|| format!("{label}.{key} 必须是字符串"))?;
            clean_text(raw, &format!("{label}.{key}"), 1, max_chars, allow_newlines).map(Some)
        }
    }
}

impl PublicPageDocument {
    /// 严格解析插件只读动作/生成文档输出的页面文档（未知字段/越界/未知块类型/非法块一律拒绝）。
    pub fn parse(value: &Value) -> Result<Self, String> {
        Self::parse_with_registry(value, BlockRegistry::builtin(), false)
    }

    /// 宽松解析已落库内容文档：未知类型/超前版本走安全降级，其余校验保持 fail-closed。
    pub fn parse_lenient(value: &Value) -> Result<Self, String> {
        Self::parse_with_registry(value, BlockRegistry::builtin(), true)
    }

    /// 使用指定块注册表（含插件自定义块）解析页面文档。
    pub fn parse_with_registry(
        value: &Value,
        registry: &BlockRegistry,
        lenient: bool,
    ) -> Result<Self, String> {
        let Some(obj) = value.as_object() else {
            return Err("页面文档必须是 JSON 对象".into());
        };
        reject_unknown_keys(obj, &["title", "description", "blocks"], "页面文档")?;
        let title = string_field(
            obj,
            "title",
            "页面文档",
            1,
            PUBLIC_PAGE_TITLE_MAX_CHARS,
            false,
        )?;
        let description = optional_string_field(
            obj,
            "description",
            "页面文档",
            PUBLIC_PAGE_DESCRIPTION_MAX_CHARS,
            false,
        )?;
        let blocks_value = obj
            .get("blocks")
            .ok_or_else(|| "页面文档缺少 blocks".to_string())?;
        let Some(blocks_arr) = blocks_value.as_array() else {
            return Err("页面文档.blocks 必须是数组".into());
        };
        if blocks_arr.len() > PUBLIC_PAGE_MAX_BLOCKS {
            return Err(format!("页面文档.blocks 最多 {PUBLIC_PAGE_MAX_BLOCKS} 项"));
        }
        let mut blocks = Vec::with_capacity(blocks_arr.len());
        for (index, item) in blocks_arr.iter().enumerate() {
            let label = format!("blocks[{index}]");
            let node = if lenient {
                registry
                    .parse_node_lenient(BlockContext::Document, item, &label)
                    .map_err(|error| format!("{label}：{}", error.message))?
            } else {
                registry
                    .parse_node(BlockContext::Document, item, &label)
                    .map_err(|error| format!("{label}：{}", error.message))?
            };
            blocks.push(node);
        }
        Ok(Self {
            title,
            description,
            blocks,
        })
    }

    /// 固定文案的通用错误页/提示页（单段落块）。
    pub fn simple_paragraph(title: &str, description: Option<&str>, text: &str) -> Self {
        let node = BlockNode {
            r#type: "core/paragraph".into(),
            schema_version: 1,
            props: Map::from_iter([("text".to_string(), Value::String(text.to_string()))]),
            children: Vec::new(),
        };
        Self {
            title: title.to_string(),
            description: description.map(str::to_string),
            blocks: vec![node],
        }
    }
}

/// 站内链接只允许同源绝对路径（以单个 `/` 开头），拒绝协议、`//`、反斜杠、空白与控制字符。
pub fn validate_public_href(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > 300 {
        return Err("链接地址长度需在 1–300 字符之间".into());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    {
        return Err("链接地址不能包含空白、控制字符或反斜杠".into());
    }
    if !trimmed.starts_with('/') || trimmed.starts_with("//") {
        return Err("链接地址必须是以单个 / 开头的站内绝对路径".into());
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_srcset(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 1_000 {
        return Err(format!("{label}.srcset 需为 1–1000 字符"));
    }
    let candidates: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if candidates.is_empty() || candidates.len() > 8 {
        return Err(format!("{label}.srcset 候选数量需在 1–8 之间"));
    }
    let mut out = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let parts: Vec<&str> = candidate.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(format!("{label}.srcset 每项需为「地址 描述符」"));
        }
        let href = validate_public_href(parts[0])
            .map_err(|message| format!("{label}.srcset 地址非法：{message}"))?;
        let descriptor = parts[1];
        let valid_descriptor = if let Some(width) = descriptor.strip_suffix('w') {
            !width.is_empty()
                && width.len() <= 5
                && width.chars().all(|ch| ch.is_ascii_digit())
                && width
                    .parse::<u32>()
                    .is_ok_and(|width| (1..=20_000).contains(&width))
        } else if let Some(density) = descriptor.strip_suffix('x') {
            density
                .parse::<f64>()
                .is_ok_and(|value| value.is_finite() && value > 0.0 && value <= 10.0)
        } else {
            false
        };
        if !valid_descriptor {
            return Err(format!("{label}.srcset 描述符非法：{descriptor}"));
        }
        out.push(format!("{href} {descriptor}"));
    }
    Ok(out.join(", "))
}

/// 主题公开页外壳模板（`theme.json` 的 `publicLayout`）：纯数据、无脚本、无原始 HTML。
/// 节点与正文块共用统一块模型：`heading` 别名在布局上下文解析为 `core/layout/heading`，
/// 在正文上下文解析为 `core/heading`（两者是不同注册类型，按上下文区分）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicLayout {
    pub root: BlockNode,
}

impl PublicLayout {
    /// 严格解析 `publicLayout`：`schema` 必须为 1，节点类型/属性白名单/上下文/子节点规则受限。
    pub fn parse(value: &Value) -> Result<Self, String> {
        let Some(obj) = value.as_object() else {
            return Err("publicLayout 必须是对象".into());
        };
        reject_unknown_keys(obj, &["schema", "root"], "publicLayout")?;
        if obj.get("schema").and_then(Value::as_u64) != Some(1) {
            return Err("publicLayout.schema 必须为 1".into());
        }
        let Some(root_value) = obj.get("root") else {
            return Err("publicLayout 缺少 root".into());
        };
        let registry = BlockRegistry::builtin();
        let root = registry
            .parse_node(BlockContext::LayoutShell, root_value, "publicLayout 节点")
            .map_err(|error| error.message)?;
        Ok(Self { root })
    }

    pub fn to_json(&self) -> Value {
        let registry = BlockRegistry::builtin();
        let mut obj = Map::new();
        obj.insert("schema".into(), Value::from(1));
        obj.insert(
            "root".into(),
            crate::blocks::node_to_json(&self.root, registry),
        );
        Value::Object(obj)
    }
}

fn layout_node(key: &str, props: Value, children: Vec<BlockNode>) -> BlockNode {
    BlockNode {
        r#type: key.to_string(),
        schema_version: 1,
        props: props.as_object().cloned().unwrap_or_default(),
        children,
    }
}

/// 内置默认公开页外壳（主题未提供 `publicLayout` 时使用）。
pub fn default_public_layout() -> PublicLayout {
    PublicLayout {
        root: layout_node(
            "core/layout/stack",
            serde_json::json!({ "gap": "lg" }),
            vec![
                layout_node(
                    "core/layout/text",
                    serde_json::json!({ "text": "{{site.name}}", "tone": "brand" }),
                    Vec::new(),
                ),
                layout_node("core/layout/page", serde_json::json!({}), Vec::new()),
                layout_node(
                    "core/layout/text",
                    serde_json::json!({ "text": "{{theme.name}} · {{site.name}}", "tone": "muted" }),
                    Vec::new(),
                ),
            ],
        ),
    }
}

/// 订阅源自动发现链接（输出为 `<link rel="alternate" type="application/rss+xml">`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicFeedLink {
    pub title: String,
    pub href: String,
}

/// 主题公开页渲染上下文。
pub struct PublicRenderContext<'a> {
    pub site_name: &'a str,
    pub theme_id: &'a str,
    pub theme_name: &'a str,
    pub settings: &'a Map<String, Value>,
    pub layout: Option<&'a PublicLayout>,
    pub page: &'a PublicPageDocument,
    pub stylesheet: &'a str,
    pub canonical: Option<&'a str>,
    pub robots: Option<&'a str>,
    pub og_type: Option<&'a str>,
    pub og_image: Option<&'a str>,
    /// 可选的订阅源自动发现链接（按顺序输出，标题与 href 全部转义）。
    pub feed_links: &'a [PublicFeedLink],
    /// 可选的块注册表（含已启用插件自定义块）；缺省使用内置核心注册表。
    pub block_registry: Option<&'a BlockRegistry>,
}

pub fn escape_html(raw: &str) -> String {
    raw.chars()
        .map(|ch| match ch {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            other => other.to_string(),
        })
        .collect()
}

fn setting_display(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

fn interpolate_template(template: &str, vars: &[(String, String)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = after[..end].trim();
        if let Some((_, value)) = vars.iter().find(|(name, _)| name == key) {
            out.push_str(value);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

pub(crate) fn render_template_text(template: &str, vars: &[(String, String)]) -> String {
    escape_html(&interpolate_template(template, vars))
}

pub(crate) fn render_page_document(page: &PublicPageDocument, registry: &BlockRegistry) -> String {
    let mut out = String::from("<main class=\"hp-page\">");
    out.push_str(&format!(
        "<h1 class=\"hp-page-title\">{}</h1>",
        escape_html(&page.title)
    ));
    if let Some(description) = &page.description {
        out.push_str(&format!(
            "<p class=\"hp-page-lead\">{}</p>",
            escape_html(description)
        ));
    }
    let ctx = BlockRenderContext {
        registry,
        page,
        template_vars: &[],
    };
    for block in &page.blocks {
        out.push_str(&registry.render_node(BlockContext::Document, block, &ctx));
    }
    out.push_str("</main>");
    out
}

/// 控制台内容预览：只渲染页面标题与正文块片段（不套主题外壳），全部由统一渲染器转义。
pub fn render_page_preview(page: &PublicPageDocument, registry: &BlockRegistry) -> String {
    render_page_document(page, registry)
}

/// 服务端渲染公开只读页：主题外壳 + 页面文档，全部文本 HTML 转义，输出独立 HTML 文档。
pub fn render_public_page(ctx: &PublicRenderContext<'_>) -> String {
    let mut vars: Vec<(String, String)> = vec![
        ("site.name".to_string(), ctx.site_name.to_string()),
        ("theme.name".to_string(), ctx.theme_name.to_string()),
        ("page.title".to_string(), ctx.page.title.clone()),
    ];
    for (key, value) in ctx.settings {
        vars.push((format!("settings.{key}"), setting_display(value)));
    }
    let default_layout;
    let layout = match ctx.layout {
        Some(layout) => layout,
        None => {
            default_layout = default_public_layout();
            &default_layout
        }
    };
    let registry = ctx
        .block_registry
        .unwrap_or_else(|| BlockRegistry::builtin());
    let layout_ctx = BlockRenderContext {
        registry,
        page: ctx.page,
        template_vars: &vars,
    };
    let body = registry.render_node(BlockContext::LayoutShell, &layout.root, &layout_ctx);
    let description = ctx.page.description.as_deref().unwrap_or("");
    let robots = ctx.robots.unwrap_or("index,follow");
    let og_type = ctx.og_type.unwrap_or("website");
    let mut seo = String::new();
    seo.push_str(&format!(
        "<meta name=\"robots\" content=\"{}\">\n",
        escape_html(robots)
    ));
    if let Some(canonical) = ctx.canonical {
        seo.push_str(&format!(
            "<link rel=\"canonical\" href=\"{}\">\n",
            escape_html(canonical)
        ));
    }
    for feed in ctx.feed_links {
        seo.push_str(&format!(
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"{}\" href=\"{}\">\n",
            escape_html(&feed.title),
            escape_html(&feed.href)
        ));
    }
    seo.push_str(&format!(
        "<meta property=\"og:title\" content=\"{}\">\n<meta property=\"og:type\" content=\"{}\">\n<meta property=\"og:site_name\" content=\"{}\">\n",
        escape_html(&ctx.page.title),
        escape_html(og_type),
        escape_html(ctx.site_name),
    ));
    if let Some(canonical) = ctx.canonical {
        seo.push_str(&format!(
            "<meta property=\"og:url\" content=\"{}\">\n",
            escape_html(canonical)
        ));
    }
    if !description.is_empty() {
        seo.push_str(&format!(
            "<meta property=\"og:description\" content=\"{}\">\n",
            escape_html(description)
        ));
    }
    if let Some(og_image) = ctx.og_image {
        seo.push_str(&format!(
            "<meta property=\"og:image\" content=\"{}\">\n",
            escape_html(og_image)
        ));
    }
    let twitter_card = if ctx.og_image.is_some() {
        "summary_large_image"
    } else {
        "summary"
    };
    seo.push_str(&format!(
        "<meta name=\"twitter:card\" content=\"{twitter_card}\">\n<meta name=\"twitter:title\" content=\"{}\">\n",
        escape_html(&ctx.page.title)
    ));
    let page_title = if ctx.page.title == ctx.site_name {
        escape_html(&ctx.page.title)
    } else {
        format!(
            "{} · {}",
            escape_html(&ctx.page.title),
            escape_html(ctx.site_name)
        )
    };
    format!(
        "<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"description\" content=\"{}\">\n{}<title>{}</title>\n<link rel=\"stylesheet\" href=\"{}\">\n</head>\n<body class=\"hp-public\" data-theme=\"{}\">\n<div class=\"hp-shell\">\n{}\n</div>\n</body>\n</html>\n",
        escape_html(description),
        seo,
        page_title,
        escape_html(ctx.stylesheet),
        escape_html(ctx.theme_id),
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_page() -> PublicPageDocument {
        PublicPageDocument::parse(&json!({
            "title": "标题 <script>alert(1)</script>",
            "description": "摘要 & \"引号\"",
            "blocks": [
                { "type": "heading", "level": 3, "text": "小节 <b>x</b>" },
                { "type": "paragraph", "text": "第一行\n第二行 & <img src=x>" },
                { "type": "list", "items": ["条目一", "条目二 <i>"] },
                { "type": "cards", "items": [
                    { "title": "卡片标题", "text": "卡片正文", "meta": "标签" }
                ] },
                { "type": "note", "text": "提示 <strong>不是 HTML</strong>" }
            ]
        }))
        .unwrap()
    }

    #[test]
    fn page_document_accepts_all_block_types_and_rejects_invalid_shapes() {
        let page = sample_page();
        assert_eq!(page.blocks.len(), 5);
        assert_eq!(page.blocks[0].r#type, "core/heading");
        assert_eq!(page.blocks[0].prop_u64("level", 0), 3);
        assert_eq!(page.blocks[0].prop_str("text"), "小节 <b>x</b>");
        assert_eq!(page.blocks[1].r#type, "core/paragraph");
        assert_eq!(
            page.blocks[1].prop_str("text"),
            "第一行\n第二行 & <img src=x>"
        );
        assert_eq!(page.blocks[2].r#type, "core/list");
        assert!(!page.blocks[2].prop_bool("ordered", true));
        assert_eq!(
            page.blocks[2].props["items"],
            json!(["条目一", "条目二 <i>"])
        );
        assert_eq!(page.blocks[3].r#type, "core/cards");
        assert_eq!(page.blocks[3].props["items"][0]["title"], "卡片标题");
        assert_eq!(page.blocks[4].r#type, "core/note");

        // 缺少必填、未知字段、越界与非法区块一律拒绝。
        for bad in [
            json!({ "blocks": [] }),
            json!({ "title": "  ", "blocks": [] }),
            json!({ "title": "x", "blocks": [], "extra": true }),
            json!({ "title": "x", "blocks": [{ "type": "html", "text": "<b>x</b>" }] }),
            json!({ "title": "x", "blocks": [{ "type": "heading", "level": 1, "text": "x" }] }),
            json!({ "title": "x", "blocks": [{ "type": "heading", "level": 2, "text": "" }] }),
            json!({ "title": "x", "blocks": [{ "type": "paragraph", "text": "bad\u{0007}bell" }] }),
            json!({ "title": "x", "blocks": [{ "type": "paragraph", "text": "a", "extra": 1 }] }),
            json!({ "title": "x", "blocks": [{ "type": "list", "items": [] }] }),
            json!({ "title": "x", "blocks": [{ "type": "cards", "items": [{ "title": "a", "extra": 1 }] }] }),
            json!({ "title": "x", "blocks": [{ "type": "note", "text": "x", "extra": 1 }] }),
        ] {
            assert!(PublicPageDocument::parse(&bad).is_err(), "应拒绝：{bad}");
        }
        let too_many = json!({
            "title": "x",
            "blocks": (0..=PUBLIC_PAGE_MAX_BLOCKS).map(|i| json!({ "type": "paragraph", "text": format!("p{i}") })).collect::<Vec<_>>()
        });
        assert!(PublicPageDocument::parse(&too_many).is_err());
        let too_long =
            json!({ "title": "x".repeat(PUBLIC_PAGE_TITLE_MAX_CHARS + 1), "blocks": [] });
        assert!(PublicPageDocument::parse(&too_long).is_err());
        // 版本化扁平块与显式规范节点都可解析。
        let versioned = PublicPageDocument::parse(&json!({
            "title": "版本",
            "blocks": [
                { "type": "paragraph", "schemaVersion": 1, "text": "扁平版本字段" },
                { "type": "core/quote", "schemaVersion": 1, "props": { "text": "规范节点" } }
            ]
        }))
        .unwrap();
        assert_eq!(versioned.blocks[0].r#type, "core/paragraph");
        assert_eq!(versioned.blocks[1].r#type, "core/quote");
    }

    #[test]
    fn public_layout_parses_and_rejects_non_whitelisted_shapes() {
        let layout = PublicLayout::parse(&json!({
            "schema": 1,
            "root": {
                "type": "stack",
                "props": { "gap": "lg" },
                "children": [
                    { "type": "heading", "props": { "text": "{{site.name}}", "level": 2 } },
                    { "type": "text", "props": { "text": "{{settings.banner}}", "tone": "muted" } },
                    { "type": "page" }
                ]
            }
        }))
        .unwrap();
        assert_eq!(layout.to_json()["schema"], 1);
        assert_eq!(layout.root.r#type, "core/layout/stack");
        assert_eq!(layout.root.prop_str("gap"), "lg");
        assert_eq!(layout.root.children.len(), 3);
        assert_eq!(layout.root.children[0].r#type, "core/layout/heading");
        assert_eq!(layout.root.children[1].r#type, "core/layout/text");
        assert_eq!(layout.root.children[2].r#type, "core/layout/page");

        for bad in [
            json!({ "schema": 2, "root": { "type": "page" } }),
            json!({ "schema": 1 }),
            json!({ "schema": 1, "root": { "type": "raw-html", "html": "<b>x</b>" } }),
            json!({ "schema": 1, "root": { "type": "page", "children": [] } }),
            json!({ "schema": 1, "root": { "type": "stack", "props": { "gap": "huge" }, "children": [{ "type": "page" }] } }),
            json!({ "schema": 1, "root": { "type": "stack", "children": [] } }),
            json!({ "schema": 1, "root": { "type": "heading", "props": { "text": "x", "level": 4 } } }),
            json!({ "schema": 1, "root": { "type": "text", "props": { "text": "x", "tone": "danger" } } }),
            json!({ "schema": 1, "root": { "type": "text", "props": { "text": "x", "extra": 1 } } }),
            // 语义块不能放进布局 stack；布局块也不能出现在正文文档。
            json!({ "schema": 1, "root": { "type": "stack", "children": [{ "type": "paragraph", "text": "x" }] } }),
            json!({ "schema": 1, "root": { "type": "paragraph", "text": "x" } }),
        ] {
            assert!(PublicLayout::parse(&bad).is_err(), "应拒绝：{bad}");
        }

        // 节点数量上限。
        let mut node = json!({ "type": "page" });
        for _ in 0..7 {
            node = json!({ "type": "stack", "children": [node] });
        }
        assert!(PublicLayout::parse(&json!({ "schema": 1, "root": node })).is_err());
    }

    #[test]
    fn renderer_escapes_all_text_and_renders_default_and_custom_layouts() {
        let page = sample_page();
        let settings = json!({ "banner": "<b>横幅</b>", "count": 3, "enabled": true })
            .as_object()
            .unwrap()
            .clone();
        let html = render_public_page(&PublicRenderContext {
            site_name: "站点 <A>",
            theme_id: "demo-theme",
            theme_name: "主题 & B",
            settings: &settings,
            layout: None,
            page: &page,
            stylesheet: "/assets/public.abc.css",
            canonical: None,
            robots: None,
            og_type: None,
            og_image: None,
            feed_links: &[],
            block_registry: None,
        });
        assert!(html.starts_with("<!doctype html>"));
        assert!(
            html.contains(
                "<title>标题 &lt;script&gt;alert(1)&lt;/script&gt; · 站点 &lt;A&gt;</title>"
            ),
            "{html}"
        );
        assert!(
            html.contains("<meta name=\"description\" content=\"摘要 &amp; &quot;引号&quot;\">"),
            "{html}"
        );
        assert!(html.contains("href=\"/assets/public.abc.css\""), "{html}");
        assert!(html.contains("data-theme=\"demo-theme\""), "{html}");
        assert!(
            html.contains(
                "<h1 class=\"hp-page-title\">标题 &lt;script&gt;alert(1)&lt;/script&gt;</h1>"
            ),
            "{html}"
        );
        assert!(
            html.contains("<h3 class=\"hp-block-heading\">小节 &lt;b&gt;x&lt;/b&gt;</h3>"),
            "{html}"
        );
        assert!(html.contains("第二行 &amp; &lt;img src=x&gt;"), "{html}");
        assert!(html.contains("<li>条目二 &lt;i&gt;</li>"), "{html}");
        assert!(
            html.contains("<span class=\"hp-card-meta\">标签</span>"),
            "{html}"
        );
        assert!(
            html.contains(
                "<aside class=\"hp-note\">提示 &lt;strong&gt;不是 HTML&lt;/strong&gt;</aside>"
            ),
            "{html}"
        );
        assert!(!html.contains("<script"), "不得出现脚本标签：{html}");
        assert!(!html.contains("<b>"), "不得出现未转义 HTML：{html}");
        assert!(!html.contains("<img"), "不得出现未转义 HTML：{html}");
        // 默认外壳包含站点品牌与主题页脚。
        assert!(
            html.contains("hp-text-brand\">站点 &lt;A&gt;</p>"),
            "{html}"
        );
        assert!(html.contains("主题 &amp; B · 站点 &lt;A&gt;"), "{html}");

        let custom = PublicLayout::parse(&json!({
            "schema": 1,
            "root": {
                "type": "stack",
                "props": { "gap": "sm" },
                "children": [
                    { "type": "heading", "props": { "text": "{{settings.banner}} / {{site.name}}", "level": 2 } },
                    { "type": "text", "props": { "text": "{{page.title}} | {{theme.name}} | {{settings.count}} | {{settings.enabled}} | {{settings.missing}} | {{unknown}}", "tone": "muted" } },
                    { "type": "page" }
                ]
            }
        }))
        .unwrap();
        let html = render_public_page(&PublicRenderContext {
            site_name: "站点",
            theme_id: "demo-theme",
            theme_name: "主题",
            settings: &settings,
            layout: Some(&custom),
            page: &page,
            stylesheet: "/assets/public.css",
            canonical: None,
            robots: None,
            og_type: None,
            og_image: None,
            feed_links: &[],
            block_registry: None,
        });
        assert!(
            html.contains("<h2 class=\"hp-heading\">&lt;b&gt;横幅&lt;/b&gt; / 站点</h2>"),
            "{html}"
        );
        assert!(
            html.contains("标题 &lt;script&gt;alert(1)&lt;/script&gt; | 主题 | 3 | true |  | </p>"),
            "{html}"
        );
        assert!(!html.contains("<b>横幅"), "{html}");
        assert!(!html.contains("<b>x</b>"), "{html}");
    }

    #[test]
    fn feed_links_are_emitted_and_escaped() {
        let page = sample_page();
        let feeds = vec![
            PublicFeedLink {
                title: "站点 <RSS> & \"引号\"".to_string(),
                href: "https://example.com/feed.xml?a=1&b=2".to_string(),
            },
            PublicFeedLink {
                title: "作者".to_string(),
                href: "/space/demo/feed.xml".to_string(),
            },
        ];
        let html = render_public_page(&PublicRenderContext {
            site_name: "站点",
            theme_id: "demo",
            theme_name: "主题",
            settings: &Map::new(),
            layout: None,
            page: &page,
            stylesheet: "/assets/public.css",
            canonical: Some("https://example.com/"),
            robots: Some("index,follow"),
            og_type: Some("website"),
            og_image: None,
            feed_links: &feeds,
            block_registry: None,
        });
        assert!(
            html.contains(
                "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"站点 &lt;RSS&gt; &amp; &quot;引号&quot;\" href=\"https://example.com/feed.xml?a=1&amp;b=2\">"
            ),
            "{html}"
        );
        assert!(
            html.contains(
                "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"作者\" href=\"/space/demo/feed.xml\">"
            ),
            "{html}"
        );
        assert_eq!(html.matches("rel=\"alternate\"").count(), 2, "{html}");
        let canonical_pos = html.find("rel=\"canonical\"").expect("canonical");
        let first_feed_pos = html.find("rel=\"alternate\"").expect("feed");
        let og_pos = html.find("property=\"og:title\"").expect("og");
        assert!(
            canonical_pos < first_feed_pos && first_feed_pos < og_pos,
            "{html}"
        );
        assert!(!html.contains("<RSS>"), "{html}");
    }

    #[test]
    fn extended_blocks_links_and_href_validation_render_safely() {
        let page = PublicPageDocument::parse(&json!({
            "title": "扩展页面",
            "blocks": [
                { "type": "list", "ordered": true, "items": ["第一", "第二"] },
                { "type": "cards", "items": [
                    { "title": "带链接", "text": "摘要", "meta": "2026-12-31", "href": "/c/post/demo?a=1#b" }
                ] },
                { "type": "quote", "text": "引用 <b>x</b>" },
                { "type": "code", "language": "rust", "text": "fn main() { println!\"<x>\"); }" },
                { "type": "definitions", "items": [{ "term": "发布日期", "detail": "2026-12-31" }] },
                { "type": "links", "items": [{ "label": "返回列表", "href": "/c/post" }] }
            ]
        }))
        .unwrap();
        let html = render_public_page(&PublicRenderContext {
            site_name: "站点",
            theme_id: "demo",
            theme_name: "主题",
            settings: &Map::new(),
            layout: None,
            page: &page,
            stylesheet: "/assets/public.css",
            canonical: None,
            robots: None,
            og_type: None,
            og_image: None,
            feed_links: &[],
            block_registry: None,
        });
        assert!(
            html.contains("<ol class=\"hp-list\"><li>第一</li><li>第二</li></ol>"),
            "{html}"
        );
        assert!(
            html.contains("<a class=\"hp-card-link\" href=\"/c/post/demo?a=1#b\">带链接</a>"),
            "{html}"
        );
        assert!(
            html.contains(
                "<blockquote class=\"hp-quote\"><p>引用 &lt;b&gt;x&lt;/b&gt;</p></blockquote>"
            ),
            "{html}"
        );
        assert!(html.contains("<pre class=\"hp-code\"><code data-lang=\"rust\">fn main() { println!&quot;&lt;x&gt;&quot;); }</code></pre>"), "{html}");
        assert!(
            html.contains("<dt>发布日期</dt><dd>2026-12-31</dd>"),
            "{html}"
        );
        assert!(
            html.contains("<a class=\"hp-link\" href=\"/c/post\">返回列表</a>"),
            "{html}"
        );
        assert!(!html.contains("<b>x</b>"), "{html}");

        for bad_href in [
            "javascript:alert(1)",
            "//evil.example/x",
            "https://evil.example/x",
            "/ok\\bad",
            "/has space",
            "",
        ] {
            let bad = json!({
                "title": "x",
                "blocks": [{ "type": "links", "items": [{ "label": "x", "href": bad_href }] }]
            });
            assert!(
                PublicPageDocument::parse(&bad).is_err(),
                "应拒绝非法链接：{bad_href}"
            );
        }
        for bad in [
            json!({ "title": "x", "blocks": [{ "type": "list", "items": ["a"], "ordered": "yes" }] }),
            json!({ "title": "x", "blocks": [{ "type": "quote", "text": "" }] }),
            json!({ "title": "x", "blocks": [{ "type": "code", "text": "x", "language": "bad lang" }] }),
            json!({ "title": "x", "blocks": [{ "type": "definitions", "items": [] }] }),
            json!({ "title": "x", "blocks": [{ "type": "links", "items": [] }] }),
            json!({ "title": "x", "blocks": [{ "type": "links", "items": [{ "label": "x" }] }] }),
        ] {
            assert!(PublicPageDocument::parse(&bad).is_err(), "应拒绝：{bad}");
        }
    }

    #[test]
    fn csp_forbids_scripts_and_inline_styles() {
        assert!(PUBLIC_PAGE_CSP.contains("base-uri 'none'"));
        assert!(PUBLIC_PAGE_CSP.contains("style-src 'self'"));
        assert!(!PUBLIC_PAGE_CSP.contains("script-src"));
        assert!(!PUBLIC_PAGE_CSP.contains("unsafe-inline"));
        assert!(!PUBLIC_PAGE_CSP.contains("unsafe-eval"));
    }
}
