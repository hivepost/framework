//! 公开只读页面契约与主题服务端渲染（HivePost 宿主通用层，零产品域）。
//!
//! 公开页面由插件清单 `publicPages[]` 声明路由，插件只读动作输出结构化「页面文档」JSON：
//! - 宿主严格解析页面文档（字段白名单、长度/数量上限、控制字符拒绝），不接受原始 HTML；
//! - 主题在 `theme.json` 的 `publicLayout` 中声明页面外壳（`stack` / `heading` / `text` / `page`），
//!   缺省时使用内置默认模板；`page` 节点渲染页面文档的标题、摘要与区块（heading / paragraph /
//!   list / cards / note）；
//! - 渲染输出全部做 HTML 转义并配套严格 CSP（`script-src 'none'`、仅外置样式表），
//!   与工作区/控制台 SPA 壳隔离。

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
    pub blocks: Vec<PublicBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicBlock {
    Heading {
        level: u8,
        text: String,
    },
    Paragraph {
        text: String,
    },
    List {
        ordered: bool,
        items: Vec<String>,
    },
    Cards {
        items: Vec<PublicCard>,
    },
    Note {
        text: String,
    },
    Quote {
        text: String,
    },
    Code {
        text: String,
        language: Option<String>,
    },
    Definitions {
        items: Vec<PublicDefinition>,
    },
    Links {
        items: Vec<PublicLink>,
    },
    Image {
        src: String,
        alt: String,
        caption: Option<String>,
        width: Option<u32>,
        height: Option<u32>,
        srcset: Option<String>,
        sizes: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicCard {
    pub title: String,
    pub text: Option<String>,
    pub meta: Option<String>,
    pub href: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicDefinition {
    pub term: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicLink {
    pub label: String,
    pub href: String,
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
    /// 严格解析插件只读动作输出的页面文档（未知字段/越界/非法区块一律拒绝）。
    pub fn parse(value: &Value) -> Result<Self, String> {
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
            blocks.push(parse_block(item, index)?);
        }
        Ok(Self {
            title,
            description,
            blocks,
        })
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

fn href_field(
    obj: &Map<String, Value>,
    key: &str,
    label: &str,
    required: bool,
) -> Result<Option<String>, String> {
    match obj.get(key) {
        None if required => Err(format!("{label} 缺少 {key}")),
        None => Ok(None),
        Some(value) => {
            let raw = value
                .as_str()
                .ok_or_else(|| format!("{label}.{key} 必须是字符串"))?;
            validate_public_href(raw)
                .map(Some)
                .map_err(|message| format!("{label}.{key}：{message}"))
        }
    }
}

fn image_alt_field(obj: &Map<String, Value>, label: &str) -> Result<String, String> {
    let Some(value) = obj.get("alt") else {
        return Err(format!("{label} 缺少 alt（无 alt 请显式传空串）"));
    };
    let Some(raw) = value.as_str() else {
        return Err(format!("{label}.alt 必须是字符串"));
    };
    let trimmed = raw.trim();
    if trimmed.chars().count() > 200 || trimmed.chars().any(char::is_control) {
        return Err(format!("{label}.alt 最多 200 字符且不能包含控制字符"));
    }
    Ok(trimmed.to_string())
}

fn image_dimension_field(
    obj: &Map<String, Value>,
    key: &str,
    label: &str,
) -> Result<Option<u32>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(value) => {
            let number = value
                .as_u64()
                .ok_or_else(|| format!("{label}.{key} 必须是正整数"))?;
            if !(1..=20_000).contains(&number) {
                return Err(format!("{label}.{key} 需在 1–20000 之间"));
            }
            Ok(Some(number as u32))
        }
    }
}

fn validate_srcset(raw: &str, label: &str) -> Result<String, String> {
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

fn parse_block(value: &Value, index: usize) -> Result<PublicBlock, String> {
    let label = format!("blocks[{index}]");
    let Some(obj) = value.as_object() else {
        return Err(format!("{label} 必须是对象"));
    };
    let Some(kind) = obj.get("type").and_then(Value::as_str) else {
        return Err(format!("{label} 缺少 type"));
    };
    match kind {
        "heading" => {
            reject_unknown_keys(obj, &["type", "level", "text"], &label)?;
            let level = match obj.get("level") {
                None => 2,
                Some(value) => {
                    let level = value
                        .as_u64()
                        .ok_or_else(|| format!("{label}.level 必须是整数"))?;
                    if !(2..=3).contains(&level) {
                        return Err(format!("{label}.level 只能是 2 或 3"));
                    }
                    level as u8
                }
            };
            let text = string_field(obj, "text", &label, 1, 160, false)?;
            Ok(PublicBlock::Heading { level, text })
        }
        "paragraph" => {
            reject_unknown_keys(obj, &["type", "text"], &label)?;
            let text = string_field(obj, "text", &label, 1, PUBLIC_PAGE_TEXT_MAX_CHARS, true)?;
            Ok(PublicBlock::Paragraph { text })
        }
        "list" => {
            reject_unknown_keys(obj, &["type", "items", "ordered"], &label)?;
            let ordered = match obj.get("ordered") {
                None => false,
                Some(value) => value
                    .as_bool()
                    .ok_or_else(|| format!("{label}.ordered 必须是布尔值"))?,
            };
            let Some(items) = obj.get("items").and_then(Value::as_array) else {
                return Err(format!("{label}.items 必须是数组"));
            };
            if items.is_empty() || items.len() > 50 {
                return Err(format!("{label}.items 数量需在 1–50 之间"));
            }
            let mut out = Vec::with_capacity(items.len());
            for (item_index, item) in items.iter().enumerate() {
                let raw = item
                    .as_str()
                    .ok_or_else(|| format!("{label}.items[{item_index}] 必须是字符串"))?;
                out.push(clean_text(
                    raw,
                    &format!("{label}.items[{item_index}]"),
                    1,
                    300,
                    false,
                )?);
            }
            Ok(PublicBlock::List {
                ordered,
                items: out,
            })
        }
        "cards" => {
            reject_unknown_keys(obj, &["type", "items"], &label)?;
            let Some(items) = obj.get("items").and_then(Value::as_array) else {
                return Err(format!("{label}.items 必须是数组"));
            };
            if items.is_empty() || items.len() > 24 {
                return Err(format!("{label}.items 数量需在 1–24 之间"));
            }
            let mut out = Vec::with_capacity(items.len());
            for (item_index, item) in items.iter().enumerate() {
                let card_label = format!("{label}.items[{item_index}]");
                let Some(card) = item.as_object() else {
                    return Err(format!("{card_label} 必须是对象"));
                };
                reject_unknown_keys(card, &["title", "text", "meta", "href"], &card_label)?;
                let title = string_field(card, "title", &card_label, 1, 80, false)?;
                let text = optional_string_field(card, "text", &card_label, 400, true)?;
                let meta = optional_string_field(card, "meta", &card_label, 60, false)?;
                let href = href_field(card, "href", &card_label, false)?;
                out.push(PublicCard {
                    title,
                    text,
                    meta,
                    href,
                });
            }
            Ok(PublicBlock::Cards { items: out })
        }
        "note" => {
            reject_unknown_keys(obj, &["type", "text"], &label)?;
            let text = string_field(obj, "text", &label, 1, 500, true)?;
            Ok(PublicBlock::Note { text })
        }
        "quote" => {
            reject_unknown_keys(obj, &["type", "text"], &label)?;
            let text = string_field(obj, "text", &label, 1, 1_000, true)?;
            Ok(PublicBlock::Quote { text })
        }
        "code" => {
            reject_unknown_keys(obj, &["type", "text", "language"], &label)?;
            let text = string_field(obj, "text", &label, 1, 8_000, true)?;
            let language = match obj.get("language") {
                None => None,
                Some(value) => {
                    let raw = value
                        .as_str()
                        .ok_or_else(|| format!("{label}.language 必须是字符串"))?;
                    let trimmed = raw.trim();
                    let valid = !trimmed.is_empty()
                        && trimmed.chars().count() <= 20
                        && trimmed.chars().all(|ch| {
                            ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '#' | '_' | '.')
                        });
                    if !valid {
                        return Err(format!(
                            "{label}.language 只能是 1–20 位字母、数字或 + - # _ ."
                        ));
                    }
                    Some(trimmed.to_string())
                }
            };
            Ok(PublicBlock::Code { text, language })
        }
        "definitions" => {
            reject_unknown_keys(obj, &["type", "items"], &label)?;
            let Some(items) = obj.get("items").and_then(Value::as_array) else {
                return Err(format!("{label}.items 必须是数组"));
            };
            if items.is_empty() || items.len() > 24 {
                return Err(format!("{label}.items 数量需在 1–24 之间"));
            }
            let mut out = Vec::with_capacity(items.len());
            for (item_index, item) in items.iter().enumerate() {
                let item_label = format!("{label}.items[{item_index}]");
                let Some(entry) = item.as_object() else {
                    return Err(format!("{item_label} 必须是对象"));
                };
                reject_unknown_keys(entry, &["term", "detail"], &item_label)?;
                let term = string_field(entry, "term", &item_label, 1, 60, false)?;
                let detail = string_field(entry, "detail", &item_label, 1, 300, false)?;
                out.push(PublicDefinition { term, detail });
            }
            Ok(PublicBlock::Definitions { items: out })
        }
        "links" => {
            reject_unknown_keys(obj, &["type", "items"], &label)?;
            let Some(items) = obj.get("items").and_then(Value::as_array) else {
                return Err(format!("{label}.items 必须是数组"));
            };
            if items.is_empty() || items.len() > 16 {
                return Err(format!("{label}.items 数量需在 1–16 之间"));
            }
            let mut out = Vec::with_capacity(items.len());
            for (item_index, item) in items.iter().enumerate() {
                let item_label = format!("{label}.items[{item_index}]");
                let Some(entry) = item.as_object() else {
                    return Err(format!("{item_label} 必须是对象"));
                };
                reject_unknown_keys(entry, &["label", "href"], &item_label)?;
                let label_text = string_field(entry, "label", &item_label, 1, 60, false)?;
                let href = href_field(entry, "href", &item_label, true)?
                    .ok_or_else(|| format!("{item_label} 缺少 href"))?;
                out.push(PublicLink {
                    label: label_text,
                    href,
                });
            }
            Ok(PublicBlock::Links { items: out })
        }
        "image" => {
            reject_unknown_keys(
                obj,
                &[
                    "type", "src", "alt", "caption", "width", "height", "srcset", "sizes",
                ],
                &label,
            )?;
            let src =
                href_field(obj, "src", &label, true)?.ok_or_else(|| format!("{label} 缺少 src"))?;
            let alt = image_alt_field(obj, &label)?;
            let caption = optional_string_field(obj, "caption", &label, 300, false)?;
            let width = image_dimension_field(obj, "width", &label)?;
            let height = image_dimension_field(obj, "height", &label)?;
            let srcset = match obj.get("srcset") {
                None => None,
                Some(value) => {
                    let raw = value
                        .as_str()
                        .ok_or_else(|| format!("{label}.srcset 必须是字符串"))?;
                    Some(validate_srcset(raw, &label)?)
                }
            };
            let sizes = match obj.get("sizes") {
                None => None,
                Some(value) => {
                    let raw = value
                        .as_str()
                        .ok_or_else(|| format!("{label}.sizes 必须是字符串"))?;
                    Some(clean_text(raw, &format!("{label}.sizes"), 1, 120, false)?)
                }
            };
            Ok(PublicBlock::Image {
                src,
                alt,
                caption,
                width,
                height,
                srcset,
                sizes,
            })
        }
        other => Err(format!("{label}.type 不受支持：{other}")),
    }
}

/// 主题公开页外壳模板（`theme.json` 的 `publicLayout`）：纯数据、无脚本、无原始 HTML。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicLayout {
    pub root: PublicTemplateNode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicTemplateNode {
    Stack {
        gap: String,
        children: Vec<PublicTemplateNode>,
    },
    Heading {
        text: String,
        level: u8,
    },
    Text {
        text: String,
        tone: Option<String>,
    },
    Page,
}

impl PublicLayout {
    /// 严格解析 `publicLayout`：`schema` 必须为 1，节点类型/属性白名单/深度/节点数受限。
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
        let mut count = 0usize;
        let root = parse_template_node(root_value, 0, &mut count)?;
        Ok(Self { root })
    }

    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("schema".into(), Value::from(1));
        obj.insert("root".into(), template_node_json(&self.root));
        Value::Object(obj)
    }
}

fn parse_template_node(
    value: &Value,
    depth: usize,
    count: &mut usize,
) -> Result<PublicTemplateNode, String> {
    if depth > PUBLIC_LAYOUT_MAX_DEPTH {
        return Err(format!(
            "publicLayout 嵌套超过 {PUBLIC_LAYOUT_MAX_DEPTH} 层"
        ));
    }
    *count += 1;
    if *count > PUBLIC_LAYOUT_MAX_NODES {
        return Err(format!("publicLayout 节点数超过 {PUBLIC_LAYOUT_MAX_NODES}"));
    }
    let Some(obj) = value.as_object() else {
        return Err("publicLayout 节点必须是对象".into());
    };
    let Some(kind) = obj.get("type").and_then(Value::as_str) else {
        return Err("publicLayout 节点缺少 type".into());
    };
    match kind {
        "stack" => {
            reject_unknown_keys(obj, &["type", "props", "children"], "stack 节点")?;
            let gap = match obj.get("props") {
                None => "md".to_string(),
                Some(props) => {
                    let Some(prop_obj) = props.as_object() else {
                        return Err("stack.props 必须是对象".into());
                    };
                    reject_unknown_keys(prop_obj, &["gap"], "stack.props")?;
                    match prop_obj.get("gap") {
                        None => "md".to_string(),
                        Some(value) => {
                            let Some(gap) = value.as_str() else {
                                return Err("stack.props.gap 必须是字符串".into());
                            };
                            if !matches!(gap, "sm" | "md" | "lg") {
                                return Err("stack.props.gap 只能是 sm / md / lg".into());
                            }
                            gap.to_string()
                        }
                    }
                }
            };
            let Some(children) = obj.get("children").and_then(Value::as_array) else {
                return Err("stack.children 必须是数组".into());
            };
            if children.is_empty() || children.len() > 16 {
                return Err("stack.children 数量需在 1–16 之间".into());
            }
            let mut out = Vec::with_capacity(children.len());
            for child in children {
                out.push(parse_template_node(child, depth + 1, count)?);
            }
            Ok(PublicTemplateNode::Stack { gap, children: out })
        }
        "heading" => {
            reject_unknown_keys(obj, &["type", "props"], "heading 节点")?;
            let Some(props) = obj.get("props").and_then(Value::as_object) else {
                return Err("heading.props 必须是对象".into());
            };
            reject_unknown_keys(props, &["text", "level"], "heading.props")?;
            let text = heading_text_field(props, "text", 200)?;
            let level = match props.get("level") {
                None => 1,
                Some(value) => {
                    let level = value
                        .as_u64()
                        .ok_or_else(|| "heading.props.level 必须是整数".to_string())?;
                    if !(1..=3).contains(&level) {
                        return Err("heading.props.level 只能是 1–3".into());
                    }
                    level as u8
                }
            };
            Ok(PublicTemplateNode::Heading { text, level })
        }
        "text" => {
            reject_unknown_keys(obj, &["type", "props"], "text 节点")?;
            let Some(props) = obj.get("props").and_then(Value::as_object) else {
                return Err("text.props 必须是对象".into());
            };
            reject_unknown_keys(props, &["text", "tone"], "text.props")?;
            let text = heading_text_field(props, "text", 500)?;
            let tone = match props.get("tone") {
                None => None,
                Some(value) => {
                    let Some(tone) = value.as_str() else {
                        return Err("text.props.tone 必须是字符串".into());
                    };
                    if !matches!(tone, "muted" | "brand") {
                        return Err("text.props.tone 只能是 muted / brand".into());
                    }
                    Some(tone.to_string())
                }
            };
            Ok(PublicTemplateNode::Text { text, tone })
        }
        "page" => {
            reject_unknown_keys(obj, &["type"], "page 节点")?;
            Ok(PublicTemplateNode::Page)
        }
        other => Err(format!("publicLayout 节点类型不受支持：{other}")),
    }
}

fn heading_text_field(
    props: &Map<String, Value>,
    key: &str,
    max_chars: usize,
) -> Result<String, String> {
    let Some(value) = props.get(key) else {
        return Err(format!("节点缺少 props.{key}"));
    };
    let Some(raw) = value.as_str() else {
        return Err(format!("节点 props.{key} 必须是字符串"));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_chars
        || trimmed.chars().any(char::is_control)
    {
        return Err(format!(
            "节点 props.{key} 需为 1–{max_chars} 字符且不含控制字符"
        ));
    }
    Ok(raw.to_string())
}

fn template_node_json(node: &PublicTemplateNode) -> Value {
    match node {
        PublicTemplateNode::Stack { gap, children } => {
            let mut props = Map::new();
            props.insert("gap".into(), Value::String(gap.clone()));
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("stack".into()));
            obj.insert("props".into(), Value::Object(props));
            obj.insert(
                "children".into(),
                Value::Array(children.iter().map(template_node_json).collect()),
            );
            Value::Object(obj)
        }
        PublicTemplateNode::Heading { text, level } => {
            let mut props = Map::new();
            props.insert("text".into(), Value::String(text.clone()));
            props.insert("level".into(), Value::from(*level));
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("heading".into()));
            obj.insert("props".into(), Value::Object(props));
            Value::Object(obj)
        }
        PublicTemplateNode::Text { text, tone } => {
            let mut props = Map::new();
            props.insert("text".into(), Value::String(text.clone()));
            if let Some(tone) = tone {
                props.insert("tone".into(), Value::String(tone.clone()));
            }
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("text".into()));
            obj.insert("props".into(), Value::Object(props));
            Value::Object(obj)
        }
        PublicTemplateNode::Page => {
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("page".into()));
            Value::Object(obj)
        }
    }
}

/// 内置默认公开页外壳（主题未提供 `publicLayout` 时使用）。
pub fn default_public_layout() -> PublicLayout {
    PublicLayout {
        root: PublicTemplateNode::Stack {
            gap: "lg".into(),
            children: vec![
                PublicTemplateNode::Text {
                    text: "{{site.name}}".into(),
                    tone: Some("brand".into()),
                },
                PublicTemplateNode::Page,
                PublicTemplateNode::Text {
                    text: "{{theme.name}} · {{site.name}}".into(),
                    tone: Some("muted".into()),
                },
            ],
        },
    }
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

fn render_template_text(template: &str, vars: &[(String, String)]) -> String {
    escape_html(&interpolate_template(template, vars))
}

fn render_template_node(
    node: &PublicTemplateNode,
    vars: &[(String, String)],
    page: &PublicPageDocument,
) -> String {
    match node {
        PublicTemplateNode::Stack { gap, children } => {
            let inner: String = children
                .iter()
                .map(|child| render_template_node(child, vars, page))
                .collect();
            format!("<div class=\"hp-stack hp-gap-{gap}\">{inner}</div>")
        }
        PublicTemplateNode::Heading { text, level } => {
            let content = render_template_text(text, vars);
            format!("<h{level} class=\"hp-heading\">{content}</h{level}>")
        }
        PublicTemplateNode::Text { text, tone } => {
            let content = render_template_text(text, vars);
            let class = match tone.as_deref() {
                Some("muted") => "hp-text hp-text-muted",
                Some("brand") => "hp-text hp-text-brand",
                _ => "hp-text",
            };
            format!("<p class=\"{class}\">{content}</p>")
        }
        PublicTemplateNode::Page => render_page_document(page),
    }
}

fn render_page_document(page: &PublicPageDocument) -> String {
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
    for block in &page.blocks {
        match block {
            PublicBlock::Heading { level, text } => {
                out.push_str(&format!(
                    "<h{level} class=\"hp-block-heading\">{}</h{level}>",
                    escape_html(text)
                ));
            }
            PublicBlock::Paragraph { text } => {
                out.push_str(&format!(
                    "<p class=\"hp-paragraph\">{}</p>",
                    escape_html(text)
                ));
            }
            PublicBlock::List { ordered, items } => {
                let tag = if *ordered { "ol" } else { "ul" };
                out.push_str(&format!("<{tag} class=\"hp-list\">"));
                for item in items {
                    out.push_str(&format!("<li>{}</li>", escape_html(item)));
                }
                out.push_str(&format!("</{tag}>"));
            }
            PublicBlock::Cards { items } => {
                out.push_str("<div class=\"hp-cards\">");
                for card in items {
                    out.push_str("<article class=\"hp-card\">");
                    if let Some(meta) = &card.meta {
                        out.push_str(&format!(
                            "<span class=\"hp-card-meta\">{}</span>",
                            escape_html(meta)
                        ));
                    }
                    match &card.href {
                        Some(href) => out.push_str(&format!(
                            "<h3 class=\"hp-card-title\"><a class=\"hp-card-link\" href=\"{}\">{}</a></h3>",
                            escape_html(href),
                            escape_html(&card.title)
                        )),
                        None => out.push_str(&format!(
                            "<h3 class=\"hp-card-title\">{}</h3>",
                            escape_html(&card.title)
                        )),
                    }
                    if let Some(text) = &card.text {
                        out.push_str(&format!(
                            "<p class=\"hp-card-text\">{}</p>",
                            escape_html(text)
                        ));
                    }
                    out.push_str("</article>");
                }
                out.push_str("</div>");
            }
            PublicBlock::Note { text } => {
                out.push_str(&format!(
                    "<aside class=\"hp-note\">{}</aside>",
                    escape_html(text)
                ));
            }
            PublicBlock::Quote { text } => {
                out.push_str(&format!(
                    "<blockquote class=\"hp-quote\"><p>{}</p></blockquote>",
                    escape_html(text)
                ));
            }
            PublicBlock::Code { text, language } => {
                out.push_str("<pre class=\"hp-code\"><code");
                if let Some(language) = language {
                    out.push_str(&format!(" data-lang=\"{}\"", escape_html(language)));
                }
                out.push_str(&format!(">{}</code></pre>", escape_html(text)));
            }
            PublicBlock::Definitions { items } => {
                out.push_str("<dl class=\"hp-definitions\">");
                for item in items {
                    out.push_str(&format!(
                        "<div class=\"hp-definition\"><dt>{}</dt><dd>{}</dd></div>",
                        escape_html(&item.term),
                        escape_html(&item.detail)
                    ));
                }
                out.push_str("</dl>");
            }
            PublicBlock::Links { items } => {
                out.push_str("<nav class=\"hp-links\" aria-label=\"页面导航\">");
                for item in items {
                    out.push_str(&format!(
                        "<a class=\"hp-link\" href=\"{}\">{}</a>",
                        escape_html(&item.href),
                        escape_html(&item.label)
                    ));
                }
                out.push_str("</nav>");
            }
            PublicBlock::Image {
                src,
                alt,
                caption,
                width,
                height,
                srcset,
                sizes,
            } => {
                out.push_str("<figure class=\"hp-figure\"><img class=\"hp-image\" src=\"");
                out.push_str(&escape_html(src));
                out.push_str("\" alt=\"");
                out.push_str(&escape_html(alt));
                out.push('"');
                if let Some(width) = width {
                    out.push_str(&format!(" width=\"{width}\""));
                }
                if let Some(height) = height {
                    out.push_str(&format!(" height=\"{height}\""));
                }
                if let Some(srcset) = srcset {
                    out.push_str(&format!(" srcset=\"{}\"", escape_html(srcset)));
                }
                if let Some(sizes) = sizes {
                    out.push_str(&format!(" sizes=\"{}\"", escape_html(sizes)));
                }
                out.push_str(" loading=\"lazy\" decoding=\"async\">");
                if let Some(caption) = caption {
                    out.push_str(&format!(
                        "<figcaption class=\"hp-caption\">{}</figcaption>",
                        escape_html(caption)
                    ));
                }
                out.push_str("</figure>");
            }
        }
    }
    out.push_str("</main>");
    out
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
    let body = render_template_node(&layout.root, &vars, ctx.page);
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
    format!(
        "<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"description\" content=\"{}\">\n{}<title>{} · {}</title>\n<link rel=\"stylesheet\" href=\"{}\">\n</head>\n<body class=\"hp-public\" data-theme=\"{}\">\n<div class=\"hp-shell\">\n{}\n</div>\n</body>\n</html>\n",
        escape_html(description),
        seo,
        escape_html(&ctx.page.title),
        escape_html(ctx.site_name),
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
        assert_eq!(
            page.blocks[0],
            PublicBlock::Heading {
                level: 3,
                text: "小节 <b>x</b>".into()
            }
        );
        assert_eq!(
            page.blocks[1],
            PublicBlock::Paragraph {
                text: "第一行\n第二行 & <img src=x>".into()
            }
        );
        assert_eq!(
            page.blocks[2],
            PublicBlock::List {
                ordered: false,
                items: vec!["条目一".into(), "条目二 <i>".into()]
            }
        );
        assert_eq!(
            page.blocks[3],
            PublicBlock::Cards {
                items: vec![PublicCard {
                    title: "卡片标题".into(),
                    text: Some("卡片正文".into()),
                    meta: Some("标签".into()),
                    href: None
                }]
            }
        );
        assert_eq!(
            page.blocks[4],
            PublicBlock::Note {
                text: "提示 <strong>不是 HTML</strong>".into()
            }
        );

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
        assert!(matches!(layout.root, PublicTemplateNode::Stack { .. }));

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
