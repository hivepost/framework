//! 类型化内容域（对外服务面最小闭环的内容模型）：
//!
//! - 平台表（迁移 12）：`content_types` / `content_entries` / `content_terms` /
//!   `content_entry_terms`；强类型列 + JSONB 字段（按内容类型字段契约校验）与结构化正文块，
//!   不建 EAV / options 键值垃圾场；
//! - 控制台接口（仅实例管理员 + CSRF，由保护路由守卫强制）：
//!   `GET /api/console/content`、`/api/console/content/entries*`、`/types*`、`/terms*`；
//!   写操作记录实例级审计 `content.*`（只记 id/类型/slug/状态，不记正文）；
//! - 公开读取：仅 `published` 条目对外可见，列表/详情由 `public_site` 服务端渲染。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use hivepost_host::blocks::{BlockContext, BlockNode, BlockRegistry};
use hivepost_host::public_page::{render_page_preview, PublicPageDocument};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio_postgres::error::SqlState;
use tokio_postgres::Client;

pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_SLUG_CHARS: usize = 80;
pub const MAX_EXCERPT_CHARS: usize = 300;
pub const MAX_BODY_CHARS: usize = 20_000;
pub const MAX_BODY_BLOCKS: usize = 50;
pub const MAX_TYPE_FIELDS: usize = 16;
pub const MAX_TERMS_PER_ENTRY: usize = 20;
pub const MAX_CONSOLE_ENTRIES: i64 = 200;
pub const PUBLIC_PAGE_SIZE: i64 = 10;

const STATUSES: &[&str] = &["draft", "published", "archived"];
const TAXONOMIES: &[&str] = &["category", "tag"];
const FIELD_KINDS: &[&str] = &["text", "textarea", "number", "boolean", "url", "select"];
const BUILTIN_TYPES: &[&str] = &["post", "page"];

#[derive(Debug, Clone)]
struct ContentError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ContentError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "content.not-found", message)
    }

    fn into_response(self) -> Response {
        json_error(self.status, self.code, self.message)
    }
}

/// 内容类型字段契约（存于 `content_types.fields` JSONB 数组）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContentFieldDef {
    pub key: String,
    pub label: String,
    pub kind: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_chars: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

pub fn is_valid_slug(raw: &str) -> bool {
    let count = raw.chars().count();
    if count == 0 || count > MAX_SLUG_CHARS {
        return false;
    }
    let mut previous_hyphen = true;
    for ch in raw.chars() {
        if ch == '-' {
            if previous_hyphen {
                return false;
            }
            previous_hyphen = true;
        } else if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            previous_hyphen = false;
        } else {
            return false;
        }
    }
    !previous_hyphen
}

fn is_plugin_block_field_token(raw: &str) -> bool {
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() || raw.chars().count() > 32 {
        return false;
    }
    chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}

fn is_valid_sha256_for_body(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .chars()
            .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch))
}

fn is_valid_type_key(raw: &str) -> bool {
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    let total = raw.chars().count();
    if !(2..=32).contains(&total) {
        return false;
    }
    chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
}

fn clean_text(
    raw: &str,
    field: &str,
    min_chars: usize,
    max_chars: usize,
    allow_newlines: bool,
) -> Result<String, ContentError> {
    let trimmed = raw.trim();
    if trimmed
        .chars()
        .any(|ch| ch.is_control() && !(allow_newlines && matches!(ch, '\n' | '\t')))
    {
        return Err(ContentError::bad_request(
            "content.invalid",
            format!("{field} 不能包含控制字符"),
        ));
    }
    let count = trimmed.chars().count();
    if count < min_chars || count > max_chars {
        return Err(ContentError::bad_request(
            "content.invalid",
            format!("{field} 长度需在 {min_chars}–{max_chars} 字符之间"),
        ));
    }
    Ok(trimmed.to_string())
}

fn sanitize_field_key(raw: &str) -> Result<String, ContentError> {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(ContentError::bad_request(
            "content.type-fields",
            "字段 key 不能为空",
        ));
    };
    let valid = first.is_ascii_lowercase()
        && trimmed.chars().count() <= 32
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_');
    if !valid {
        return Err(ContentError::bad_request(
            "content.type-fields",
            format!("字段 key 非法：{trimmed}（需小写字母开头，仅小写字母/数字/下划线）"),
        ));
    }
    Ok(trimmed.to_string())
}

/// 校验并归一化内容类型的字段契约数组。
fn parse_type_fields(raw: &Value) -> Result<Vec<ContentFieldDef>, ContentError> {
    let Some(items) = raw.as_array() else {
        return Err(ContentError::bad_request(
            "content.type-fields",
            "fields 必须是数组",
        ));
    };
    if items.len() > MAX_TYPE_FIELDS {
        return Err(ContentError::bad_request(
            "content.type-fields",
            format!("字段数量最多 {MAX_TYPE_FIELDS} 个"),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    let mut seen = std::collections::BTreeSet::new();
    for item in items {
        let def: ContentFieldDef = serde_json::from_value(item.clone()).map_err(|_| {
            ContentError::bad_request(
                "content.type-fields",
                "字段定义需包含 key/label/kind，且不允许未知字段",
            )
        })?;
        let key = sanitize_field_key(&def.key)?;
        if !seen.insert(key.clone()) {
            return Err(ContentError::bad_request(
                "content.type-fields",
                format!("字段 key 重复：{key}"),
            ));
        }
        if !FIELD_KINDS.contains(&def.kind.as_str()) {
            return Err(ContentError::bad_request(
                "content.type-fields",
                format!("字段 {key} 的 kind 不受支持：{}", def.kind),
            ));
        }
        let label = clean_text(&def.label, &format!("字段 {key} 的 label"), 1, 60, false)?;
        let max_chars = match def.kind.as_str() {
            "text" => {
                let value = def.max_chars.unwrap_or(500);
                if !(1..=2_000).contains(&value) {
                    return Err(ContentError::bad_request(
                        "content.type-fields",
                        format!("字段 {key} 的 maxChars 需在 1–2000 之间"),
                    ));
                }
                Some(value)
            }
            "textarea" => {
                let value = def.max_chars.unwrap_or(2_000);
                if !(1..=8_000).contains(&value) {
                    return Err(ContentError::bad_request(
                        "content.type-fields",
                        format!("字段 {key} 的 maxChars 需在 1–8000 之间"),
                    ));
                }
                Some(value)
            }
            "url" => {
                let value = def.max_chars.unwrap_or(500);
                if !(1..=2_000).contains(&value) {
                    return Err(ContentError::bad_request(
                        "content.type-fields",
                        format!("字段 {key} 的 maxChars 需在 1–2000 之间"),
                    ));
                }
                Some(value)
            }
            _ => {
                if def.max_chars.is_some() {
                    return Err(ContentError::bad_request(
                        "content.type-fields",
                        format!("字段 {key} 的 {} 类型不支持 maxChars", def.kind),
                    ));
                }
                None
            }
        };
        let options = if def.kind == "select" {
            if def.options.is_empty() || def.options.len() > 20 {
                return Err(ContentError::bad_request(
                    "content.type-fields",
                    format!("字段 {key} 的选项数量需在 1–20 之间"),
                ));
            }
            let mut cleaned = Vec::with_capacity(def.options.len());
            for option in &def.options {
                cleaned.push(clean_text(
                    option,
                    &format!("字段 {key} 的选项"),
                    1,
                    60,
                    false,
                )?);
            }
            cleaned
        } else {
            if !def.options.is_empty() {
                return Err(ContentError::bad_request(
                    "content.type-fields",
                    format!("字段 {key} 仅 select 类型可声明 options"),
                ));
            }
            Vec::new()
        };
        out.push(ContentFieldDef {
            key,
            label,
            kind: def.kind,
            required: def.required,
            max_chars,
            options,
        });
    }
    Ok(out)
}

fn validate_entry_fields(
    defs: &[ContentFieldDef],
    raw: &Map<String, Value>,
) -> Result<Map<String, Value>, ContentError> {
    let mut out = Map::new();
    for key in raw.keys() {
        if !defs.iter().any(|def| &def.key == key) {
            return Err(ContentError::bad_request(
                "content.fields",
                format!("字段 {key} 未在内容类型中声明"),
            ));
        }
    }
    for def in defs {
        let value = raw.get(&def.key).filter(|value| !value.is_null());
        let Some(value) = value else {
            if def.required {
                return Err(ContentError::bad_request(
                    "content.fields",
                    format!("必填字段 {} 不能为空", def.key),
                ));
            }
            continue;
        };
        let label = format!("字段 {}", def.key);
        let normalized = match def.kind.as_str() {
            "text" | "textarea" => {
                let Some(text) = value.as_str() else {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 必须是字符串"),
                    ));
                };
                let max = def.max_chars.unwrap_or(500);
                let allow_newlines = def.kind == "textarea";
                Value::String(clean_text(text, &label, 1, max, allow_newlines)?)
            }
            "number" => {
                let Some(number) = value.as_f64() else {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 必须是数字"),
                    ));
                };
                if !number.is_finite() {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 必须是有限数字"),
                    ));
                }
                value.clone()
            }
            "boolean" => {
                let Some(flag) = value.as_bool() else {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 必须是布尔值"),
                    ));
                };
                Value::Bool(flag)
            }
            "url" => {
                let Some(text) = value.as_str() else {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 必须是字符串"),
                    ));
                };
                let trimmed = text.trim();
                let max = def.max_chars.unwrap_or(500);
                if trimmed.chars().count() > max
                    || trimmed
                        .chars()
                        .any(|ch| ch.is_control() || ch.is_whitespace())
                {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 需为 1–{max} 字符且不含空白/控制字符的地址"),
                    ));
                }
                if !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                    || trimmed.len() <= "https://".len()
                {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 必须是 http:// 或 https:// 地址"),
                    ));
                }
                Value::String(trimmed.to_string())
            }
            "select" => {
                let Some(text) = value.as_str() else {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 必须是字符串"),
                    ));
                };
                let trimmed = text.trim();
                if !def.options.iter().any(|option| option == trimmed) {
                    return Err(ContentError::bad_request(
                        "content.fields",
                        format!("{label} 不在可选值内"),
                    ));
                }
                Value::String(trimmed.to_string())
            }
            _ => {
                return Err(ContentError::bad_request(
                    "content.fields",
                    format!("{label} 的类型不受支持"),
                ))
            }
        };
        out.insert(def.key.clone(), normalized);
    }
    Ok(out)
}

fn is_language_token(raw: &str) -> bool {
    let count = raw.chars().count();
    (1..=20).contains(&count)
        && raw
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '#' | '_' | '.'))
}

fn clean_image_alt(raw: &str) -> Result<String, ContentError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > 120 || trimmed.chars().any(char::is_control) {
        return Err(ContentError::bad_request(
            "content.body",
            "图片 alt 文本最多 120 字符且不能包含控制字符",
        ));
    }
    Ok(trimmed.to_string())
}

fn ordered_list_item(line: &str) -> Option<&str> {
    let index = line.find(". ")?;
    let digits = &line[..index];
    if digits.is_empty() || digits.len() > 3 || !digits.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    Some(&line[index + 2..])
}

fn push_block(blocks: &mut Vec<Value>, mut block: Value) -> Result<(), ContentError> {
    if blocks.len() >= MAX_BODY_BLOCKS {
        return Err(ContentError::bad_request(
            "content.body",
            format!("正文区块最多 {MAX_BODY_BLOCKS} 个"),
        ));
    }
    if let Some(obj) = block.as_object_mut() {
        obj.insert("schemaVersion".into(), Value::from(1));
    }
    blocks.push(block);
    Ok(())
}

fn flush_paragraph(
    blocks: &mut Vec<Value>,
    paragraph: &mut Vec<String>,
) -> Result<(), ContentError> {
    if paragraph.is_empty() {
        return Ok(());
    }
    let text = paragraph.join("\n");
    paragraph.clear();
    let text = clean_text(&text, "正文段落", 1, 2_000, true).map_err(|_| {
        ContentError::bad_request("content.body", "正文段落长度需在 1–2000 字符之间")
    })?;
    push_block(blocks, json!({ "type": "paragraph", "text": text }))
}

/// 校验并规范化控制台结构化块编辑器的 `blocks` 数组（扁平 wire 形状，持久化 schemaVersion）。
fn normalize_structured_blocks(
    items: &[Value],
    block_registry: &BlockRegistry,
) -> Result<Vec<Value>, ContentError> {
    if items.len() > MAX_BODY_BLOCKS {
        return Err(ContentError::bad_request(
            "content.body",
            format!("正文区块最多 {MAX_BODY_BLOCKS} 个"),
        ));
    }
    let mut blocks = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let node = block_registry
            .parse_node(BlockContext::Document, item, &format!("正文区块[{index}]"))
            .map_err(|error| {
                ContentError::bad_request(
                    "content.body",
                    format!("正文区块[{}]不合法：{}", index, error.message),
                )
            })?;
        blocks.push(block_registry.node_to_wire_json(&node));
    }
    Ok(blocks)
}

/// 把控制台编辑的轻量标记正文解析为受控结构化区块：
/// `## ` / `### ` 标题、`> ` 引用、`- ` / `1. ` 列表、``` 代码块、空行分段、其余为段落。
fn parse_body_blocks(raw: &str) -> Result<Vec<Value>, ContentError> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    if normalized.chars().count() > MAX_BODY_CHARS {
        return Err(ContentError::bad_request(
            "content.body",
            format!("正文最多 {MAX_BODY_CHARS} 字符"),
        ));
    }
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut blocks: Vec<Value> = Vec::new();
    let mut paragraph: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < lines.len() {
        let line = lines[index];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush_paragraph(&mut blocks, &mut paragraph)?;
            index += 1;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(":::plugin/") {
            flush_paragraph(&mut blocks, &mut paragraph)?;
            let block_type = format!("plugin/{}", rest.trim());
            if block_type.len() > 128 || block_type.contains(char::is_control) {
                return Err(ContentError::bad_request(
                    "content.body",
                    "插件块类型声明非法",
                ));
            }
            let mut block = Map::new();
            block.insert("type".into(), Value::String(block_type));
            block.insert("schemaVersion".into(), Value::from(1));
            let mut cursor = index + 1;
            let mut closed = false;
            while cursor < lines.len() {
                let raw_line = lines[cursor];
                let line_trim = raw_line.trim();
                if line_trim == ":::" {
                    closed = true;
                    break;
                }
                if line_trim.is_empty() {
                    cursor += 1;
                    continue;
                }
                let Some((name, value)) = raw_line.split_once(':') else {
                    return Err(ContentError::bad_request(
                        "content.body",
                        "插件块字段行需为 name: value",
                    ));
                };
                let name = name.trim();
                if !is_plugin_block_field_token(name) {
                    return Err(ContentError::bad_request(
                        "content.body",
                        "插件块字段名只能是小写字母、数字、下划线，且以字母开头（最长 32 字符）",
                    ));
                }
                if block.contains_key(name) {
                    return Err(ContentError::bad_request(
                        "content.body",
                        format!("插件块字段重复：{name}"),
                    ));
                }
                let value = value.trim();
                if value.chars().count() > 2000 {
                    return Err(ContentError::bad_request(
                        "content.body",
                        "插件块字段值不能超过 2000 字符",
                    ));
                }
                if !value.is_empty() {
                    block.insert(name.to_string(), Value::String(value.to_string()));
                }
                cursor += 1;
            }
            if !closed {
                return Err(ContentError::bad_request(
                    "content.body",
                    "插件块缺少结束标记 :::",
                ));
            }
            push_block(&mut blocks, Value::Object(block))?;
            index = cursor + 1;
            continue;
        }
        if let Some(stripped) = line.strip_prefix("```") {
            flush_paragraph(&mut blocks, &mut paragraph)?;
            let info = stripped.trim();
            if !info.is_empty() && !is_language_token(info) {
                return Err(ContentError::bad_request(
                    "content.body",
                    "代码块语言标记非法（最多 20 位字母/数字或 + - # _ .）",
                ));
            }
            let mut body_lines: Vec<&str> = Vec::new();
            let mut cursor = index + 1;
            let mut closed = false;
            while cursor < lines.len() {
                if lines[cursor].trim() == "```" {
                    closed = true;
                    break;
                }
                body_lines.push(lines[cursor]);
                cursor += 1;
            }
            if !closed {
                return Err(ContentError::bad_request(
                    "content.body",
                    "代码块缺少结束标记 ```",
                ));
            }
            let text = body_lines.join("\n");
            let text = text.trim_end_matches('\n');
            if text.trim().is_empty() || text.chars().count() > 8_000 {
                return Err(ContentError::bad_request(
                    "content.body",
                    "代码块内容需在 1–8000 字符之间",
                ));
            }
            let mut block = Map::new();
            block.insert("type".into(), Value::String("code".into()));
            block.insert("text".into(), Value::String(text.to_string()));
            if !info.is_empty() {
                block.insert("language".into(), Value::String(info.to_string()));
            }
            push_block(&mut blocks, Value::Object(block))?;
            index = cursor + 1;
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("### ")
            .or_else(|| line.strip_prefix("## "))
            .or_else(|| line.strip_prefix("# "))
        {
            flush_paragraph(&mut blocks, &mut paragraph)?;
            let level = if line.starts_with("### ") { 3 } else { 2 };
            let text = clean_text(rest, "正文标题", 1, 160, false).map_err(|_| {
                ContentError::bad_request("content.body", "正文标题需在 1–160 字符之间")
            })?;
            push_block(
                &mut blocks,
                json!({ "type": "heading", "level": level, "text": text }),
            )?;
            index += 1;
            continue;
        }
        if line.trim_start().starts_with("> ") || line.trim() == ">" {
            flush_paragraph(&mut blocks, &mut paragraph)?;
            let mut quote_lines: Vec<String> = Vec::new();
            while index < lines.len() {
                let current = lines[index];
                let Some(content) = current.trim_start().strip_prefix('>') else {
                    break;
                };
                let content = content.strip_prefix(' ').unwrap_or(content);
                quote_lines.push(content.to_string());
                index += 1;
            }
            let text =
                clean_text(&quote_lines.join("\n"), "引用", 1, 1_000, true).map_err(|_| {
                    ContentError::bad_request("content.body", "引用内容需在 1–1000 字符之间")
                })?;
            push_block(&mut blocks, json!({ "type": "quote", "text": text }))?;
            continue;
        }
        if line.starts_with("- ") || line.starts_with("* ") {
            flush_paragraph(&mut blocks, &mut paragraph)?;
            let mut items: Vec<String> = Vec::new();
            while index < lines.len() {
                let current = lines[index];
                let Some(item) = current
                    .strip_prefix("- ")
                    .or_else(|| current.strip_prefix("* "))
                else {
                    break;
                };
                if items.len() >= 50 {
                    return Err(ContentError::bad_request("content.body", "列表最多 50 项"));
                }
                let cleaned = clean_text(item, "列表项", 1, 300, false).map_err(|_| {
                    ContentError::bad_request("content.body", "列表项需在 1–300 字符之间")
                })?;
                items.push(cleaned);
                index += 1;
            }
            push_block(
                &mut blocks,
                json!({ "type": "list", "ordered": false, "items": items }),
            )?;
            continue;
        }
        if ordered_list_item(line).is_some() {
            flush_paragraph(&mut blocks, &mut paragraph)?;
            let mut items: Vec<String> = Vec::new();
            while index < lines.len() {
                let Some(item) = ordered_list_item(lines[index]) else {
                    break;
                };
                if items.len() >= 50 {
                    return Err(ContentError::bad_request(
                        "content.body",
                        "有序列表最多 50 项",
                    ));
                }
                let cleaned = clean_text(item, "列表项", 1, 300, false).map_err(|_| {
                    ContentError::bad_request("content.body", "列表项需在 1–300 字符之间")
                })?;
                items.push(cleaned);
                index += 1;
            }
            push_block(
                &mut blocks,
                json!({ "type": "list", "ordered": true, "items": items }),
            )?;
            continue;
        }
        if line.trim_start().starts_with("![") {
            flush_paragraph(&mut blocks, &mut paragraph)?;
            let trimmed_line = line.trim();
            let parsed = trimmed_line
                .strip_prefix("![")
                .and_then(|rest| rest.split_once("]("))
                .and_then(|(alt, target)| {
                    target.strip_suffix(')').map(|target| (alt, target.trim()))
                });
            let Some((alt_raw, target)) = parsed else {
                return Err(ContentError::bad_request(
                    "content.body",
                    "图片语法应为 ![alt](/media/<sha256>)，且独占一行",
                ));
            };
            let Some(sha) = target.strip_prefix("/media/") else {
                return Err(ContentError::bad_request(
                    "content.body",
                    "正文图片只引用本站媒体库（/media/<sha256>）",
                ));
            };
            if !is_valid_sha256_for_body(sha) {
                return Err(ContentError::bad_request(
                    "content.body",
                    "正文图片地址必须是小写十六进制 64 位 SHA-256",
                ));
            }
            let alt = clean_image_alt(alt_raw)?;
            push_block(
                &mut blocks,
                json!({ "type": "image", "sha256": sha, "alt": alt }),
            )?;
            index += 1;
            continue;
        }
        paragraph.push(line.trim_end().to_string());
        index += 1;
    }
    flush_paragraph(&mut blocks, &mut paragraph)?;
    Ok(blocks)
}

/// 结构化区块回写为控制台可编辑文本。
pub fn blocks_to_text(blocks: &[Value]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for block in blocks {
        let Some(kind) = block.get("type").and_then(Value::as_str) else {
            continue;
        };
        let text = block.get("text").and_then(Value::as_str).unwrap_or("");
        match kind {
            "heading" => {
                let level = block.get("level").and_then(Value::as_u64).unwrap_or(2);
                let marker = if level >= 3 { "###" } else { "##" };
                parts.push(format!("{marker} {text}"));
            }
            "paragraph" | "note" => parts.push(text.to_string()),
            "quote" => parts.push(
                text.split('\n')
                    .map(|line| format!("> {line}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            "list" => {
                let ordered = block
                    .get("ordered")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let items = block
                    .get("items")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let lines: Vec<String> = items
                    .iter()
                    .enumerate()
                    .map(|(index, item)| {
                        let item = item.as_str().unwrap_or("");
                        if ordered {
                            format!("{}. {item}", index + 1)
                        } else {
                            format!("- {item}")
                        }
                    })
                    .collect();
                parts.push(lines.join("\n"));
            }
            "code" => {
                let language = block.get("language").and_then(Value::as_str).unwrap_or("");
                parts.push(format!("```{language}\n{text}\n```"));
            }
            "image" => {
                let sha = block.get("sha256").and_then(Value::as_str).unwrap_or("");
                let alt = block.get("alt").and_then(Value::as_str).unwrap_or("");
                if !sha.is_empty() {
                    parts.push(format!("![{alt}](/media/{sha})"));
                }
            }
            _ => {}
        }
    }
    parts.join("\n\n")
}

// -------------------- 控制台 DTO --------------------

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ContentQuery {
    #[serde(default, rename = "type")]
    type_key: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EntryWriteRequest {
    type_key: String,
    title: String,
    slug: String,
    #[serde(default)]
    excerpt: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    blocks: Option<Vec<Value>>,
    #[serde(default)]
    fields: Map<String, Value>,
    #[serde(default)]
    term_ids: Vec<String>,
    #[serde(default)]
    featured_media_id: Option<String>,
    #[serde(default = "default_status")]
    status: String,
}

fn default_status() -> String {
    "draft".to_string()
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EntryStatusRequest {
    status: String,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PreviewRequest {
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    blocks: Vec<Value>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TypeSaveRequest {
    key: String,
    label: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_fields")]
    fields: Value,
}

fn default_fields() -> Value {
    Value::Array(Vec::new())
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TermSaveRequest {
    taxonomy: String,
    slug: String,
    name: String,
    #[serde(default)]
    description: String,
}

fn parse_request<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, ContentError> {
    serde_json::from_slice::<T>(body).map_err(|_| {
        ContentError::bad_request(
            "content.request",
            "请求体不是合法 JSON、缺少必填字段或含未知字段",
        )
    })
}

fn validate_status(raw: &str) -> Result<String, ContentError> {
    let status = raw.trim();
    if STATUSES.contains(&status) {
        Ok(status.to_string())
    } else {
        Err(ContentError::bad_request(
            "content.status",
            "状态只能是 draft / published / archived",
        ))
    }
}

fn term_view_from_row(row: &tokio_postgres::Row) -> Value {
    json!({
        "id": row.get::<_, String>("id"),
        "taxonomy": row.get::<_, String>("taxonomy"),
        "slug": row.get::<_, String>("slug"),
        "name": row.get::<_, String>("name"),
        "description": row.get::<_, String>("description"),
        "entryCount": row.get::<_, i32>("entry_count"),
        "createdAtMs": row.get::<_, i64>("created_at_ms"),
        "updatedAtMs": row.get::<_, i64>("updated_at_ms"),
    })
}

fn type_view_from_row(row: &tokio_postgres::Row) -> Result<Value, ContentError> {
    let key: String = row.get("key");
    let fields_text: String = row.get("fields_text");
    let fields_value: Value =
        serde_json::from_str(&fields_text).unwrap_or(Value::Array(Vec::new()));
    let fields = parse_type_fields(&fields_value)?;
    Ok(json!({
        "key": key,
        "label": row.get::<_, String>("label"),
        "description": row.get::<_, String>("description"),
        "fields": fields,
        "builtin": BUILTIN_TYPES.contains(&key.as_str()),
        "createdAtMs": row.get::<_, i64>("created_at_ms"),
        "updatedAtMs": row.get::<_, i64>("updated_at_ms"),
    }))
}

fn summary_from_row(row: &tokio_postgres::Row) -> Value {
    let id: String = row.get("id");
    let type_key: String = row.get("type_key");
    let slug: String = row.get("slug");
    let status: String = row.get("status");
    let terms_text: String = row
        .try_get("terms_text")
        .unwrap_or_else(|_| "[]".to_string());
    let terms: Value = serde_json::from_str(&terms_text).unwrap_or(Value::Array(Vec::new()));
    let published_at: Option<String> = row.try_get("published_at").ok().flatten();
    let public_path = if status == "published" {
        Some(format!("/c/{type_key}/{slug}"))
    } else {
        None
    };
    json!({
        "id": id,
        "typeKey": type_key,
        "typeLabel": row.try_get::<_, String>("type_label").unwrap_or_default(),
        "slug": slug,
        "title": row.get::<_, String>("title"),
        "excerpt": row.try_get::<_, String>("excerpt").unwrap_or_default(),
        "status": status,
        "publishedAt": published_at,
        "createdAtMs": row.try_get::<_, i64>("created_at_ms").unwrap_or(0),
        "updatedAtMs": row.try_get::<_, i64>("updated_at_ms").unwrap_or(0),
        "terms": terms,
        "publicPath": public_path,
        "featuredMediaId": row.try_get::<_, Option<String>>("featured_media_id").ok().flatten(),
    })
}

async fn load_entry_detail(client: &Client, entry_id: &str) -> Result<Option<Value>, ContentError> {
    let row = client
        .query_opt(
            "SELECT e.id, e.type_key, t.label AS type_label, e.slug, e.title, e.excerpt,
                    e.body::text AS body_text, e.fields::text AS fields_text, e.status,
                    to_char(e.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS published_at,
                    (extract(epoch from e.created_at) * 1000)::bigint AS created_at_ms,
                    (extract(epoch from e.updated_at) * 1000)::bigint AS updated_at_ms,
                    e.author_id, e.featured_media_id,
                    COALESCE((SELECT jsonb_agg(jsonb_build_object('id', tm.id, 'taxonomy', tm.taxonomy, 'slug', tm.slug, 'name', tm.name) ORDER BY tm.taxonomy, tm.name, tm.id)
                              FROM hivepost_platform.content_entry_terms et
                              JOIN hivepost_platform.content_terms tm ON tm.id = et.term_id
                              WHERE et.entry_id = e.id), '[]'::jsonb)::text AS terms_text
             FROM hivepost_platform.content_entries e
             JOIN hivepost_platform.content_types t ON t.key = e.type_key
             WHERE e.id = $1",
            &[&entry_id],
        )
        .await
        .map_err(|_| ContentError::new(StatusCode::INTERNAL_SERVER_ERROR, "content.db", "读取内容失败"))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let body_text: String = row.get("body_text");
    let fields_text: String = row.get("fields_text");
    let blocks: Value = serde_json::from_str(&body_text).unwrap_or(Value::Array(Vec::new()));
    let fields: Value = serde_json::from_str(&fields_text).unwrap_or_else(|_| json!({}));
    let body = blocks_to_text(blocks.as_array().map(Vec::as_slice).unwrap_or(&[]));
    let mut value = summary_from_row(&row);
    let term_ids: Vec<String> = value
        .get("terms")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if let Some(obj) = value.as_object_mut() {
        obj.insert("body".into(), Value::String(body));
        obj.insert("blocks".into(), blocks);
        obj.insert("fields".into(), fields);
        obj.insert(
            "authorId".into(),
            row.try_get::<_, Option<String>>("author_id")
                .ok()
                .flatten()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        obj.insert(
            "termIds".into(),
            Value::Array(term_ids.into_iter().map(Value::String).collect()),
        );
    }
    let featured_media_id = value
        .get("featuredMediaId")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(media_id) = featured_media_id {
        if let Ok(Some(media_row)) = client
            .query_opt(
                "SELECT m.id, m.sha256, m.filename, m.mime, m.width, m.height, m.alt, m.variants::text AS variants_text
                 FROM hivepost_platform.media_assets m WHERE m.id = $1",
                &[&media_id],
            )
            .await
        {
            let sha: String = media_row.get("sha256");
            let variants_text: String = media_row
                .try_get("variants_text")
                .unwrap_or_else(|_| "[]".into());
            let variants: Value =
                serde_json::from_str(&variants_text).unwrap_or(Value::Array(Vec::new()));
            if let Some(obj) = value.as_object_mut() {
                obj.insert(
                    "featuredMedia".into(),
                    json!({
                        "id": media_row.get::<_, String>("id"),
                        "sha256": sha,
                        "filename": media_row.get::<_, String>("filename"),
                        "mime": media_row.get::<_, String>("mime"),
                        "width": media_row.try_get::<_, Option<i32>>("width").ok().flatten(),
                        "height": media_row.try_get::<_, Option<i32>>("height").ok().flatten(),
                        "alt": media_row.try_get::<_, String>("alt").unwrap_or_default(),
                        "variants": variants,
                        "url": format!("/media/{sha}"),
                    }),
                );
            }
        }
    }
    Ok(Some(value))
}

// -------------------- 控制台 HTTP 处理器 --------------------

pub fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/content", get(content_overview))
        .route("/api/console/content/entries", post(entry_create))
        .route("/api/console/content/preview", post(content_preview))
        .route(
            "/api/console/content/entries/{entry_id}",
            get(entry_get).post(entry_update).delete(entry_delete),
        )
        .route(
            "/api/console/content/entries/{entry_id}/status",
            post(entry_status),
        )
        .route("/api/console/content/types", post(type_save))
        .route("/api/console/content/types/{type_key}", delete(type_delete))
        .route("/api/console/content/terms", post(term_save))
        .route("/api/console/content/terms/{term_id}", delete(term_delete))
}

/// 普通成员创作台（`/studio`）：登录后任意账号可用，仅限本人创建的内容；
/// 类型/分类法的创建删除仍只属于控制台（不在此路由暴露）。
pub fn studio_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/studio/content", get(studio_overview))
        .route("/api/studio/content/entries", post(entry_create))
        .route("/api/studio/content/preview", post(content_preview))
        .route(
            "/api/studio/content/entries/{entry_id}",
            get(studio_entry_get)
                .post(studio_entry_update)
                .delete(studio_entry_delete),
        )
        .route(
            "/api/studio/content/entries/{entry_id}/status",
            post(studio_entry_status),
        )
}

async fn audit_content(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    target_type: &str,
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
            Some(request_ctx.request_id.as_str()),
            Some(target_type),
            Some(target_id),
            detail,
        )
        .await;
}

async fn content_overview(
    State(state): State<PlatformWebState>,
    Query(query): Query<ContentQuery>,
) -> Response {
    content_overview_for(state, None, query).await
}

async fn studio_overview(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Query(query): Query<ContentQuery>,
) -> Response {
    content_overview_for(state, Some(session.account_id), query).await
}

async fn content_overview_for(
    state: PlatformWebState,
    author_filter: Option<String>,
    query: ContentQuery,
) -> Response {
    let type_filter = query.type_key.unwrap_or_default().trim().to_string();
    let status_filter = query.status.unwrap_or_default().trim().to_string();
    let search = query.q.unwrap_or_default().trim().to_string();
    if !status_filter.is_empty() && !STATUSES.contains(&status_filter.as_str()) {
        return ContentError::bad_request("content.status", "状态筛选值非法").into_response();
    }
    if !type_filter.is_empty() && !is_valid_type_key(&type_filter) {
        return ContentError::bad_request("content.type", "内容类型筛选值非法").into_response();
    }
    let author_filter = author_filter.unwrap_or_default();
    let block_registry = super::plugin_blocks::registry_for_state(&state);
    let plugin_blocks: Vec<Value> = block_registry
        .plugin_blocks()
        .iter()
        .map(|def| {
            json!({
                "key": def.key,
                "pluginId": def.plugin_id,
                "id": def.id,
                "title": def.title,
                "purpose": def.purpose,
                "fields": def.fields.iter().map(|field| json!({
                    "name": field.name,
                    "label": field.label,
                    "required": field.required,
                    "maxChars": field.max_chars,
                    "multiline": field.multiline,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let outcome = state
        .db
        .run(move |client| {
            let plugin_blocks = plugin_blocks.clone();
            let type_filter = type_filter.clone();
            let status_filter = status_filter.clone();
            let search = search.clone();
            let author_filter = author_filter.clone();
            Box::pin(async move {
                let type_rows = client
                    .query(
                        "SELECT key, label, description, fields::text AS fields_text,
                                (extract(epoch from created_at) * 1000)::bigint AS created_at_ms,
                                (extract(epoch from updated_at) * 1000)::bigint AS updated_at_ms
                         FROM hivepost_platform.content_types
                         ORDER BY CASE key WHEN 'post' THEN 0 WHEN 'page' THEN 1 ELSE 2 END, key",
                        &[],
                    )
                    .await?;
                let media_rows = client
                    .query(
                        "SELECT m.id, m.sha256, m.filename, m.mime, m.width, m.height, m.alt,
                                m.variants::text AS variants_text,
                                (extract(epoch from m.created_at) * 1000)::bigint AS created_at_ms
                         FROM hivepost_platform.media_assets m
                         WHERE m.mime LIKE 'image/%'
                           AND ($1 = '' OR m.created_by = $1)
                         ORDER BY m.created_at DESC, m.id DESC
                         LIMIT 100",
                        &[&author_filter],
                    )
                    .await?;
                let term_rows = client
                    .query(
                        "SELECT t.id, t.taxonomy, t.slug, t.name, t.description,
                                (extract(epoch from t.created_at) * 1000)::bigint AS created_at_ms,
                                (extract(epoch from t.updated_at) * 1000)::bigint AS updated_at_ms,
                                (SELECT count(*)::int FROM hivepost_platform.content_entry_terms et WHERE et.term_id = t.id) AS entry_count
                         FROM hivepost_platform.content_terms t
                         ORDER BY t.taxonomy, t.name, t.id",
                        &[],
                    )
                    .await?;
                let entry_rows = client
                    .query(
                        "SELECT e.id, e.type_key, t.label AS type_label, e.slug, e.title, e.excerpt, e.status,
                                to_char(e.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS published_at,
                                (extract(epoch from e.created_at) * 1000)::bigint AS created_at_ms,
                                (extract(epoch from e.updated_at) * 1000)::bigint AS updated_at_ms,
                                COALESCE(jsonb_agg(DISTINCT jsonb_build_object('id', tm.id, 'taxonomy', tm.taxonomy, 'slug', tm.slug, 'name', tm.name)) FILTER (WHERE tm.id IS NOT NULL), '[]'::jsonb)::text AS terms_text
                         FROM hivepost_platform.content_entries e
                         JOIN hivepost_platform.content_types t ON t.key = e.type_key
                         LEFT JOIN hivepost_platform.content_entry_terms et ON et.entry_id = e.id
                         LEFT JOIN hivepost_platform.content_terms tm ON tm.id = et.term_id
                         WHERE ($1 = '' OR e.type_key = $1)
                           AND ($2 = '' OR e.status = $2)
                           AND ($3 = '' OR e.title ILIKE '%' || $3 || '%' OR e.slug ILIKE '%' || $3 || '%')
                           AND ($5 = '' OR e.author_id = $5)
                         GROUP BY e.id, t.label
                         ORDER BY e.updated_at DESC, e.id DESC
                         LIMIT $4",
                        &[
                            &type_filter,
                            &status_filter,
                            &search,
                            &MAX_CONSOLE_ENTRIES,
                            &author_filter,
                        ],
                    )
                    .await?;
                let mut types = Vec::with_capacity(type_rows.len());
                for row in &type_rows {
                    match type_view_from_row(row) {
                        Ok(view) => types.push(view),
                        Err(error) => return Ok(Err(error)),
                    }
                }
                let terms: Vec<Value> = term_rows.iter().map(term_view_from_row).collect();
                let entries: Vec<Value> = entry_rows.iter().map(summary_from_row).collect();
                let media_images: Vec<Value> = media_rows
                    .iter()
                    .map(|row| {
                        let sha: String = row.get("sha256");
                        let variants_text: String = row
                            .try_get("variants_text")
                            .unwrap_or_else(|_| "[]".into());
                        let variants: Value = serde_json::from_str(&variants_text)
                            .unwrap_or(Value::Array(Vec::new()));
                        json!({
                            "id": row.get::<_, String>("id"),
                            "sha256": sha,
                            "filename": row.get::<_, String>("filename"),
                            "mime": row.get::<_, String>("mime"),
                            "width": row.try_get::<_, Option<i32>>("width").ok().flatten(),
                            "height": row.try_get::<_, Option<i32>>("height").ok().flatten(),
                            "alt": row.try_get::<_, String>("alt").unwrap_or_default(),
                            "variants": variants,
                            "url": format!("/media/{sha}"),
                        })
                    })
                    .collect();
                Ok(Ok(json!({
                    "types": types,
                    "terms": terms,
                    "entries": { "items": entries, "total": entries.len(), "limit": MAX_CONSOLE_ENTRIES },
                    "mediaImages": media_images,
                    "pluginBlocks": plugin_blocks,
                })))
            })
        })
        .await;
    match outcome {
        Ok(Ok(view)) => Json(view).into_response(),
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "读取内容失败",
        )
        .into_response(),
    }
}

async fn content_preview(State(state): State<PlatformWebState>, body: Bytes) -> Response {
    let request: PreviewRequest = match parse_request(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let title = if request.title.trim().is_empty() {
        "内容预览".to_string()
    } else {
        match clean_text(&request.title, "标题", 1, MAX_TITLE_CHARS, false) {
            Ok(value) => value,
            Err(error) => return error.into_response(),
        }
    };
    let description = if request.description.trim().is_empty() {
        None
    } else {
        match clean_text(&request.description, "摘要", 1, MAX_EXCERPT_CHARS, true) {
            Ok(value) => Some(value),
            Err(error) => return error.into_response(),
        }
    };
    let block_registry = super::plugin_blocks::registry_for_state(&state);
    let mut issues: Vec<Value> = Vec::new();
    if request.blocks.len() > MAX_BODY_BLOCKS {
        issues.push(json!({
            "index": MAX_BODY_BLOCKS,
            "code": "content.body",
            "message": format!("正文区块最多 {MAX_BODY_BLOCKS} 个"),
        }));
    }
    let mut normalized_blocks: Vec<Value> = Vec::new();
    let mut nodes: Vec<BlockNode> = Vec::new();
    let mut image_checks: Vec<(usize, String)> = Vec::new();
    for (index, item) in request.blocks.iter().take(MAX_BODY_BLOCKS).enumerate() {
        match block_registry.parse_node(BlockContext::Document, item, &format!("正文区块[{index}]"))
        {
            Ok(node) => {
                let wire = block_registry.node_to_wire_json(&node);
                if wire.get("type").and_then(Value::as_str) == Some("image") {
                    if let Some(sha) = wire.get("sha256").and_then(Value::as_str) {
                        image_checks.push((index, sha.to_string()));
                    }
                }
                normalized_blocks.push(wire);
                nodes.push(node);
            }
            Err(error) => issues.push(json!({
                "index": index,
                "code": error.code,
                "message": error.message,
            })),
        }
    }
    if !image_checks.is_empty() {
        let shas: Vec<String> = image_checks.iter().map(|(_, sha)| sha.clone()).collect();
        let found = state
            .db
            .run(move |client| {
                let shas = shas.clone();
                Box::pin(async move {
                    client
                        .query(
                            "SELECT sha256 FROM hivepost_platform.media_assets
                             WHERE sha256 = ANY($1) AND mime LIKE 'image/%'",
                            &[&shas],
                        )
                        .await
                        .map(|rows| {
                            rows.iter()
                                .map(|row| row.get::<_, String>("sha256"))
                                .collect::<Vec<_>>()
                        })
                })
            })
            .await;
        match found {
            Ok(existing) => {
                for (index, sha) in image_checks {
                    if !existing.iter().any(|item| item == &sha) {
                        issues.push(json!({
                            "index": index,
                            "code": "content.media",
                            "message": "正文引用的图片不存在或不是图片类型",
                        }));
                    }
                }
            }
            Err(_) => {
                return ContentError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "content.db",
                    "校验正文图片失败",
                )
                .into_response();
            }
        }
    }
    issues.sort_by_key(|issue| issue.get("index").and_then(Value::as_u64).unwrap_or(0));
    let valid = issues.is_empty();
    let html = if valid {
        let page = PublicPageDocument {
            title,
            description,
            blocks: nodes,
        };
        Some(render_page_preview(&page, &block_registry))
    } else {
        None
    };
    Json(json!({
        "valid": valid,
        "issues": issues,
        "blocks": normalized_blocks,
        "html": html,
    }))
    .into_response()
}

async fn entry_get(
    State(state): State<PlatformWebState>,
    AxumPath(entry_id): AxumPath<String>,
) -> Response {
    let outcome = state
        .db
        .run(move |client| {
            let entry_id = entry_id.clone();
            Box::pin(async move { Ok(load_entry_detail(client, &entry_id).await) })
        })
        .await;
    match outcome {
        Ok(Ok(Some(entry))) => Json(json!({ "entry": entry })).into_response(),
        Ok(Ok(None)) => ContentError::not_found("内容不存在").into_response(),
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "读取内容失败",
        )
        .into_response(),
    }
}

struct ValidatedEntry {
    type_key: String,
    title: String,
    slug: String,
    excerpt: String,
    body: Value,
    fields: Value,
    status: String,
    term_ids: Vec<String>,
    featured_media_id: Option<String>,
}

async fn validate_entry_request(
    client: &Client,
    request: EntryWriteRequest,
    block_registry: &BlockRegistry,
) -> Result<ValidatedEntry, ContentError> {
    let type_key = request.type_key.trim().to_string();
    if !is_valid_type_key(&type_key) {
        return Err(ContentError::bad_request(
            "content.type",
            "内容类型 key 非法",
        ));
    }
    let title = clean_text(&request.title, "标题", 1, MAX_TITLE_CHARS, false)?;
    let slug = request.slug.trim().to_string();
    if !is_valid_slug(&slug) {
        return Err(ContentError::bad_request(
            "content.slug",
            "slug 只能包含小写字母、数字与单连字符（1–80 字符）",
        ));
    }
    let excerpt = if request.excerpt.trim().is_empty() {
        String::new()
    } else {
        clean_text(&request.excerpt, "摘要", 1, MAX_EXCERPT_CHARS, true)?
    };
    let status = validate_status(&request.status)?;
    let blocks = match request.blocks.as_deref() {
        Some(items) => normalize_structured_blocks(items, block_registry)?,
        None => {
            let parsed = parse_body_blocks(&request.body)?;
            for (index, block) in parsed.iter().enumerate() {
                block_registry
                    .validate_node(BlockContext::Document, block)
                    .map_err(|error| {
                        ContentError::bad_request(
                            "content.body",
                            format!("正文区块[{}]不合法：{}", index, error.message),
                        )
                    })?;
            }
            parsed
        }
    };
    let type_row = client
        .query_opt(
            "SELECT fields::text AS fields_text FROM hivepost_platform.content_types WHERE key = $1",
            &[&type_key],
        )
        .await
        .map_err(|_| {
            ContentError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "content.db",
                "读取内容类型失败",
            )
        })?;
    let Some(type_row) = type_row else {
        return Err(ContentError::bad_request(
            "content.type",
            format!("内容类型不存在：{type_key}"),
        ));
    };
    let fields_text: String = type_row.get("fields_text");
    let fields_value: Value =
        serde_json::from_str(&fields_text).unwrap_or(Value::Array(Vec::new()));
    let defs = parse_type_fields(&fields_value)?;
    let fields = validate_entry_fields(&defs, &request.fields)?;
    if request.term_ids.len() > MAX_TERMS_PER_ENTRY {
        return Err(ContentError::bad_request(
            "content.term",
            format!("分类/标签最多选择 {MAX_TERMS_PER_ENTRY} 个"),
        ));
    }
    let mut term_ids: Vec<String> = Vec::new();
    for term_id in request.term_ids {
        let term_id = term_id.trim().to_string();
        if term_id.is_empty() || term_ids.contains(&term_id) {
            continue;
        }
        term_ids.push(term_id);
    }
    if !term_ids.is_empty() {
        let found: i64 = client
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.content_terms WHERE id = ANY($1)",
                &[&term_ids],
            )
            .await
            .map_err(|_| {
                ContentError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "content.db",
                    "校验分类/标签失败",
                )
            })?
            .get(0);
        if found != term_ids.len() as i64 {
            return Err(ContentError::bad_request(
                "content.term",
                "所选分类/标签不存在",
            ));
        }
    }
    let mut image_shas: Vec<String> = Vec::new();
    for block in &blocks {
        if block.get("type").and_then(Value::as_str) == Some("image") {
            if let Some(sha) = block.get("sha256").and_then(Value::as_str) {
                if !image_shas.iter().any(|existing| existing == sha) {
                    image_shas.push(sha.to_string());
                }
            }
        }
    }
    if !image_shas.is_empty() {
        let found: i64 = client
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.media_assets
                 WHERE sha256 = ANY($1) AND mime LIKE 'image/%'",
                &[&image_shas],
            )
            .await
            .map_err(|_| {
                ContentError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "content.db",
                    "校验正文图片失败",
                )
            })?
            .get(0);
        if found != image_shas.len() as i64 {
            return Err(ContentError::bad_request(
                "content.media",
                "正文引用的图片不存在或不是图片类型",
            ));
        }
    }
    let featured_media_id = match request.featured_media_id.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(id) => {
            let count: i64 = client
                .query_one(
                    "SELECT count(*)::bigint FROM hivepost_platform.media_assets
                     WHERE id = $1 AND mime LIKE 'image/%'",
                    &[&id],
                )
                .await
                .map_err(|_| {
                    ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "校验封面媒体失败",
                    )
                })?
                .get(0);
            if count == 0 {
                return Err(ContentError::bad_request(
                    "content.media",
                    "封面媒体不存在或不是图片类型",
                ));
            }
            Some(id.to_string())
        }
    };
    Ok(ValidatedEntry {
        type_key,
        title,
        slug,
        excerpt,
        body: Value::Array(blocks),
        fields: Value::Object(fields),
        status,
        term_ids,
        featured_media_id,
    })
}

async fn replace_entry_terms(
    tx: &tokio_postgres::Transaction<'_>,
    entry_id: &str,
    term_ids: &[String],
) -> Result<(), ContentError> {
    tx.execute(
        "DELETE FROM hivepost_platform.content_entry_terms WHERE entry_id = $1",
        &[&entry_id],
    )
    .await
    .map_err(|_| {
        ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "更新分类/标签失败",
        )
    })?;
    for term_id in term_ids {
        tx.execute(
            "INSERT INTO hivepost_platform.content_entry_terms (entry_id, term_id) VALUES ($1, $2)",
            &[&entry_id, term_id],
        )
        .await
        .map_err(|_| {
            ContentError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "content.db",
                "更新分类/标签失败",
            )
        })?;
    }
    Ok(())
}

fn db_or_internal(error: tokio_postgres::Error) -> ContentError {
    if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
        ContentError::new(
            StatusCode::CONFLICT,
            "content.slug-exists",
            "同类型下已存在相同 slug 的内容",
        )
    } else {
        ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "内容数据库操作失败",
        )
    }
}

async fn entry_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let request: EntryWriteRequest = match parse_request(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let author_id = session.account_id.clone();
    let block_registry = super::plugin_blocks::registry_for_state(&state);
    let outcome = state
        .db
        .run(move |client| {
            let request = request.clone();
            let author_id = author_id.clone();
            let block_registry = block_registry.clone();
            Box::pin(async move {
                let validated = match validate_entry_request(client, request, &block_registry).await {
                    Ok(value) => value,
                    Err(error) => return Ok(Err(error)),
                };
                let entry_id = format!("cnt_{}", random_hex(12));
                let tx = match client.transaction().await {
                    Ok(tx) => tx,
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                let insert = tx
                    .execute(
                        "INSERT INTO hivepost_platform.content_entries
                            (id, type_key, slug, title, excerpt, body, fields, status, author_id, published_at, featured_media_id)
                         VALUES ($1, $2, $3, $4, $5, $6::text::jsonb, $7::text::jsonb, $8, $9,
                                 CASE WHEN $8 = 'published' THEN now() ELSE NULL END, $10)",
                        &[
                            &entry_id,
                            &validated.type_key,
                            &validated.slug,
                            &validated.title,
                            &validated.excerpt,
                            &validated.body.to_string(),
                            &validated.fields.to_string(),
                            &validated.status,
                            &author_id,
                            &validated.featured_media_id,
                        ],
                    )
                    .await;
                if let Err(error) = insert {
                    return Ok(Err(db_or_internal(error)));
                }
                if let Err(error) = replace_entry_terms(&tx, &entry_id, &validated.term_ids).await {
                    return Ok(Err(error));
                }
                if tx.commit().await.is_err() {
                    return Ok(Err(ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存内容失败",
                    )));
                }
                let detail = match load_entry_detail(client, &entry_id).await {
                    Ok(Some(detail)) => detail,
                    Ok(None) => {
                        return Ok(Err(ContentError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "content.db",
                            "保存后读取内容失败",
                        )))
                    }
                    Err(error) => return Ok(Err(error)),
                };
                Ok(Ok((
                    detail,
                    validated.type_key,
                    validated.slug,
                    validated.status,
                )))
            })
        })
        .await;
    match outcome {
        Ok(Ok((detail, type_key, slug, status))) => {
            let entry_id = detail
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.entry.create",
                "content_entry",
                &entry_id,
                json!({ "typeKey": type_key, "slug": slug, "status": status }),
            )
            .await;
            Json(json!({ "entry": detail })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "保存内容失败",
        )
        .into_response(),
    }
}

async fn entry_update(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(entry_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request: EntryWriteRequest = match parse_request(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let entry_id_db = entry_id.clone();
    let block_registry = super::plugin_blocks::registry_for_state(&state);
    let outcome = state
        .db
        .run(move |client| {
            let request = request.clone();
            let entry_id = entry_id_db.clone();
            let block_registry = block_registry.clone();
            Box::pin(async move {
                let validated = match validate_entry_request(client, request, &block_registry).await {
                    Ok(value) => value,
                    Err(error) => return Ok(Err(error)),
                };
                let tx = match client.transaction().await {
                    Ok(tx) => tx,
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                let updated = tx
                    .execute(
                        "UPDATE hivepost_platform.content_entries
                         SET type_key = $2, slug = $3, title = $4, excerpt = $5,
                             body = $6::text::jsonb, fields = $7::text::jsonb, status = $8,
                             published_at = CASE WHEN $8 = 'published' THEN COALESCE(published_at, now()) ELSE NULL END,
                             featured_media_id = $9,
                             updated_at = now()
                         WHERE id = $1",
                        &[
                            &entry_id,
                            &validated.type_key,
                            &validated.slug,
                            &validated.title,
                            &validated.excerpt,
                            &validated.body.to_string(),
                            &validated.fields.to_string(),
                            &validated.status,
                            &validated.featured_media_id,
                        ],
                    )
                    .await;
                let updated = match updated {
                    Ok(count) => count,
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                if updated == 0 {
                    return Ok(Err(ContentError::not_found("内容不存在")));
                }
                if let Err(error) = replace_entry_terms(&tx, &entry_id, &validated.term_ids).await {
                    return Ok(Err(error));
                }
                if tx.commit().await.is_err() {
                    return Ok(Err(ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存内容失败",
                    )));
                }
                let detail = match load_entry_detail(client, &entry_id).await {
                    Ok(Some(detail)) => detail,
                    Ok(None) => return Ok(Err(ContentError::not_found("内容不存在"))),
                    Err(error) => return Ok(Err(error)),
                };
                Ok(Ok((
                    detail,
                    validated.type_key,
                    validated.slug,
                    validated.status,
                )))
            })
        })
        .await;
    match outcome {
        Ok(Ok((detail, type_key, slug, status))) => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.entry.update",
                "content_entry",
                &entry_id,
                json!({ "typeKey": type_key, "slug": slug, "status": status }),
            )
            .await;
            Json(json!({ "entry": detail })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "保存内容失败",
        )
        .into_response(),
    }
}

async fn entry_status(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(entry_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request: EntryStatusRequest = match parse_request(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let status = match validate_status(&request.status) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let entry_id_db = entry_id.clone();
    let status_db = status.clone();
    let outcome = state
        .db
        .run(move |client| {
            let entry_id = entry_id_db.clone();
            let status = status_db.clone();
            Box::pin(async move {
                let updated = client
                    .execute(
                        "UPDATE hivepost_platform.content_entries
                         SET status = $2,
                             published_at = CASE WHEN $2 = 'published' THEN COALESCE(published_at, now()) ELSE NULL END,
                             updated_at = now()
                         WHERE id = $1",
                        &[&entry_id, &status],
                    )
                    .await;
                let updated = match updated {
                    Ok(count) => count,
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                if updated == 0 {
                    return Ok(Err(ContentError::not_found("内容不存在")));
                }
                let detail = match load_entry_detail(client, &entry_id).await {
                    Ok(Some(detail)) => detail,
                    Ok(None) => return Ok(Err(ContentError::not_found("内容不存在"))),
                    Err(error) => return Ok(Err(error)),
                };
                let type_key = detail
                    .get("typeKey")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let slug = detail
                    .get("slug")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                Ok(Ok((detail, type_key, slug)))
            })
        })
        .await;
    match outcome {
        Ok(Ok((detail, type_key, slug))) => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.entry.status",
                "content_entry",
                &entry_id,
                json!({ "typeKey": type_key, "slug": slug, "status": status }),
            )
            .await;
            Json(json!({ "entry": detail })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "更新内容状态失败",
        )
        .into_response(),
    }
}

async fn entry_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(entry_id): AxumPath<String>,
) -> Response {
    let id = entry_id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let id = id.clone();
            Box::pin(async move {
                let deleted = client
                    .execute(
                        "DELETE FROM hivepost_platform.content_entries WHERE id = $1",
                        &[&id],
                    )
                    .await;
                Ok(deleted)
            })
        })
        .await;
    match outcome {
        Ok(Ok(count)) if count > 0 => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.entry.delete",
                "content_entry",
                &entry_id,
                json!({}),
            )
            .await;
            Json(json!({ "deleted": true, "id": entry_id })).into_response()
        }
        Ok(Ok(_)) => ContentError::not_found("内容不存在").into_response(),
        Ok(Err(error)) => db_or_internal(error).into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "删除内容失败",
        )
        .into_response(),
    }
}

async fn studio_entry_get(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    AxumPath(entry_id): AxumPath<String>,
) -> Response {
    let author_id = session.account_id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let entry_id = entry_id.clone();
            let author_id = author_id.clone();
            Box::pin(async move {
                let owned = client
                    .query_opt(
                        "SELECT 1 FROM hivepost_platform.content_entries
                         WHERE id = $1 AND author_id = $2",
                        &[&entry_id, &author_id],
                    )
                    .await;
                match owned {
                    Ok(Some(_)) => {}
                    Ok(None) => return Ok(Ok(None)),
                    Err(_) => {
                        return Ok(Err(ContentError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "content.db",
                            "读取内容失败",
                        )))
                    }
                }
                Ok(load_entry_detail(client, &entry_id).await)
            })
        })
        .await;
    match outcome {
        Ok(Ok(Some(entry))) => Json(json!({ "entry": entry })).into_response(),
        Ok(Ok(None)) => ContentError::not_found("内容不存在").into_response(),
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "读取内容失败",
        )
        .into_response(),
    }
}

async fn studio_entry_update(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(entry_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request: EntryWriteRequest = match parse_request(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let author_id = session.account_id.clone();
    let entry_id_db = entry_id.clone();
    let block_registry = super::plugin_blocks::registry_for_state(&state);
    let outcome = state
        .db
        .run(move |client| {
            let request = request.clone();
            let entry_id = entry_id_db.clone();
            let author_id = author_id.clone();
            let block_registry = block_registry.clone();
            Box::pin(async move {
                let owned = client
                    .query_opt(
                        "SELECT 1 FROM hivepost_platform.content_entries
                         WHERE id = $1 AND author_id = $2",
                        &[&entry_id, &author_id],
                    )
                    .await;
                match owned {
                    Ok(Some(_)) => {}
                    Ok(None) => return Ok(Err(ContentError::not_found("内容不存在"))),
                    Err(error) => return Ok(Err(db_or_internal(error))),
                }
                let validated = match validate_entry_request(client, request, &block_registry).await {
                    Ok(value) => value,
                    Err(error) => return Ok(Err(error)),
                };
                let tx = match client.transaction().await {
                    Ok(tx) => tx,
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                let updated = tx
                    .execute(
                        "UPDATE hivepost_platform.content_entries
                         SET type_key = $2, slug = $3, title = $4, excerpt = $5,
                             body = $6::text::jsonb, fields = $7::text::jsonb, status = $8,
                             published_at = CASE WHEN $8 = 'published' THEN COALESCE(published_at, now()) ELSE NULL END,
                             featured_media_id = $9,
                             updated_at = now()
                         WHERE id = $1 AND author_id = $10",
                        &[
                            &entry_id,
                            &validated.type_key,
                            &validated.slug,
                            &validated.title,
                            &validated.excerpt,
                            &validated.body.to_string(),
                            &validated.fields.to_string(),
                            &validated.status,
                            &validated.featured_media_id,
                            &author_id,
                        ],
                    )
                    .await;
                let updated = match updated {
                    Ok(count) => count,
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                if updated == 0 {
                    return Ok(Err(ContentError::not_found("内容不存在")));
                }
                if let Err(error) = replace_entry_terms(&tx, &entry_id, &validated.term_ids).await {
                    return Ok(Err(error));
                }
                if tx.commit().await.is_err() {
                    return Ok(Err(ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存内容失败",
                    )));
                }
                let detail = match load_entry_detail(client, &entry_id).await {
                    Ok(Some(detail)) => detail,
                    Ok(None) => return Ok(Err(ContentError::not_found("内容不存在"))),
                    Err(error) => return Ok(Err(error)),
                };
                Ok(Ok((
                    detail,
                    validated.type_key,
                    validated.slug,
                    validated.status,
                )))
            })
        })
        .await;
    match outcome {
        Ok(Ok((detail, type_key, slug, status))) => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.entry.update",
                "content_entry",
                &entry_id,
                json!({ "typeKey": type_key, "slug": slug, "status": status }),
            )
            .await;
            Json(json!({ "entry": detail })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "保存内容失败",
        )
        .into_response(),
    }
}

async fn studio_entry_status(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(entry_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request: EntryStatusRequest = match parse_request(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let status = match validate_status(&request.status) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let author_id = session.account_id.clone();
    let entry_id_db = entry_id.clone();
    let status_db = status.clone();
    let outcome = state
        .db
        .run(move |client| {
            let entry_id = entry_id_db.clone();
            let status = status_db.clone();
            let author_id = author_id.clone();
            Box::pin(async move {
                let updated = client
                    .execute(
                        "UPDATE hivepost_platform.content_entries
                         SET status = $2,
                             published_at = CASE WHEN $2 = 'published' THEN COALESCE(published_at, now()) ELSE NULL END,
                             updated_at = now()
                         WHERE id = $1 AND author_id = $3",
                        &[&entry_id, &status, &author_id],
                    )
                    .await;
                let updated = match updated {
                    Ok(count) => count,
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                if updated == 0 {
                    return Ok(Err(ContentError::not_found("内容不存在")));
                }
                let detail = match load_entry_detail(client, &entry_id).await {
                    Ok(Some(detail)) => detail,
                    Ok(None) => return Ok(Err(ContentError::not_found("内容不存在"))),
                    Err(error) => return Ok(Err(error)),
                };
                let type_key = detail
                    .get("typeKey")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let slug = detail
                    .get("slug")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                Ok(Ok((detail, type_key, slug)))
            })
        })
        .await;
    match outcome {
        Ok(Ok((detail, type_key, slug))) => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.entry.status",
                "content_entry",
                &entry_id,
                json!({ "typeKey": type_key, "slug": slug, "status": status }),
            )
            .await;
            Json(json!({ "entry": detail })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "更新内容状态失败",
        )
        .into_response(),
    }
}

async fn studio_entry_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(entry_id): AxumPath<String>,
) -> Response {
    let author_id = session.account_id.clone();
    let id = entry_id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let id = id.clone();
            let author_id = author_id.clone();
            Box::pin(async move {
                let deleted = client
                    .execute(
                        "DELETE FROM hivepost_platform.content_entries
                         WHERE id = $1 AND author_id = $2",
                        &[&id, &author_id],
                    )
                    .await;
                Ok(deleted)
            })
        })
        .await;
    match outcome {
        Ok(Ok(count)) if count > 0 => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.entry.delete",
                "content_entry",
                &entry_id,
                json!({}),
            )
            .await;
            Json(json!({ "deleted": true, "id": entry_id })).into_response()
        }
        Ok(Ok(_)) => ContentError::not_found("内容不存在").into_response(),
        Ok(Err(error)) => db_or_internal(error).into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "删除内容失败",
        )
        .into_response(),
    }
}

async fn type_save(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let request: TypeSaveRequest = match parse_request(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let key = request.key.trim().to_string();
    if !is_valid_type_key(&key) {
        return ContentError::bad_request(
            "content.type",
            "类型 key 需为 2–32 位小写字母开头，仅小写字母/数字/连字符",
        )
        .into_response();
    }
    let label = match clean_text(&request.label, "类型名称", 1, 60, false) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let description = if request.description.trim().is_empty() {
        String::new()
    } else {
        match clean_text(&request.description, "类型说明", 1, 300, true) {
            Ok(value) => value,
            Err(error) => return error.into_response(),
        }
    };
    let fields = match parse_type_fields(&request.fields) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let fields_json = serde_json::to_string(&fields).unwrap_or_else(|_| "[]".to_string());
    let field_count = fields.len();
    let key_for_db = key.clone();
    let outcome = state
        .db
        .run(move |client| {
            let key_for_db = key_for_db.clone();
            let label = label.clone();
            let description = description.clone();
            let fields_json = fields_json.clone();
            Box::pin(async move {
                let row = client
                    .query_opt(
                        "INSERT INTO hivepost_platform.content_types (key, label, description, fields)
                         VALUES ($1, $2, $3, $4::text::jsonb)
                         ON CONFLICT (key) DO UPDATE
                         SET label = EXCLUDED.label,
                             description = EXCLUDED.description,
                             fields = EXCLUDED.fields,
                             updated_at = now()
                         RETURNING key, label, description, fields::text AS fields_text,
                                   (extract(epoch from created_at) * 1000)::bigint AS created_at_ms,
                                   (extract(epoch from updated_at) * 1000)::bigint AS updated_at_ms",
                        &[&key_for_db, &label, &description, &fields_json],
                    )
                    .await;
                match row {
                    Ok(Some(row)) => match type_view_from_row(&row) {
                        Ok(view) => Ok(Ok(view)),
                        Err(error) => Ok(Err(error)),
                    },
                    Ok(None) => Ok(Err(ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存内容类型失败",
                    ))),
                    Err(_) => Ok(Err(ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存内容类型失败",
                    ))),
                }
            })
        })
        .await;
    match outcome {
        Ok(Ok(view)) => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.type.save",
                "content_type",
                &key,
                json!({ "builtin": BUILTIN_TYPES.contains(&key.as_str()), "fieldCount": field_count }),
            )
            .await;
            Json(json!({ "type": view })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "保存内容类型失败",
        )
        .into_response(),
    }
}

async fn type_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(type_key): AxumPath<String>,
) -> Response {
    if BUILTIN_TYPES.contains(&type_key.as_str()) {
        return ContentError::new(
            StatusCode::CONFLICT,
            "content.type-builtin",
            "内置内容类型不可删除",
        )
        .into_response();
    }
    let key = type_key.clone();
    let outcome = state
        .db
        .run(move |client| {
            let key = key.clone();
            Box::pin(async move {
                let count: i64 = match client
                    .query_one(
                        "SELECT count(*)::bigint FROM hivepost_platform.content_entries WHERE type_key = $1",
                        &[&key],
                    )
                    .await
                {
                    Ok(row) => row.get(0),
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                if count > 0 {
                    return Ok(Err(ContentError::new(
                        StatusCode::CONFLICT,
                        "content.type-in-use",
                        "该内容类型下仍有内容，无法删除",
                    )));
                }
                let deleted = match client
                    .execute(
                        "DELETE FROM hivepost_platform.content_types WHERE key = $1",
                        &[&key],
                    )
                    .await
                {
                    Ok(value) => value,
                    Err(error) => return Ok(Err(db_or_internal(error))),
                };
                if deleted == 0 {
                    return Ok(Err(ContentError::not_found("内容类型不存在")));
                }
                Ok(Ok(()))
            })
        })
        .await;
    match outcome {
        Ok(Ok(())) => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.type.delete",
                "content_type",
                &type_key,
                json!({}),
            )
            .await;
            Json(json!({ "deleted": true, "key": type_key })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "删除内容类型失败",
        )
        .into_response(),
    }
}

async fn term_save(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let request: TermSaveRequest = match parse_request(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let taxonomy = request.taxonomy.trim().to_string();
    if !TAXONOMIES.contains(&taxonomy.as_str()) {
        return ContentError::bad_request("content.term", "分类法只能是 category 或 tag")
            .into_response();
    }
    let slug = request.slug.trim().to_string();
    if !is_valid_slug(&slug) {
        return ContentError::bad_request(
            "content.term",
            "分类/标签 slug 只能包含小写字母、数字与单连字符（1–80 字符）",
        )
        .into_response();
    }
    let name = match clean_text(&request.name, "分类/标签名称", 1, 60, false) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let description = if request.description.trim().is_empty() {
        String::new()
    } else {
        match clean_text(&request.description, "分类/标签说明", 1, 300, true) {
            Ok(value) => value,
            Err(error) => return error.into_response(),
        }
    };
    let term_id = format!("term_{}", random_hex(10));
    let db_taxonomy = taxonomy.clone();
    let db_slug = slug.clone();
    let outcome = state
        .db
        .run(move |client| {
            let term_id = term_id.clone();
            let taxonomy = db_taxonomy.clone();
            let slug = db_slug.clone();
            let name = name.clone();
            let description = description.clone();
            Box::pin(async move {
                let upsert = client
                    .execute(
                        "INSERT INTO hivepost_platform.content_terms (id, taxonomy, slug, name, description)
                         VALUES ($1, $2, $3, $4, $5)
                         ON CONFLICT (taxonomy, lower(slug)) DO UPDATE
                         SET name = EXCLUDED.name,
                             description = EXCLUDED.description,
                             updated_at = now()",
                        &[&term_id, &taxonomy, &slug, &name, &description],
                    )
                    .await;
                if upsert.is_err() {
                    return Ok(Err(ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存分类/标签失败",
                    )));
                }
                let row = client
                    .query_opt(
                        "SELECT t.id, t.taxonomy, t.slug, t.name, t.description,
                                (extract(epoch from t.created_at) * 1000)::bigint AS created_at_ms,
                                (extract(epoch from t.updated_at) * 1000)::bigint AS updated_at_ms,
                                (SELECT count(*)::int FROM hivepost_platform.content_entry_terms et WHERE et.term_id = t.id) AS entry_count
                         FROM hivepost_platform.content_terms t
                         WHERE t.taxonomy = $1 AND lower(t.slug) = lower($2)",
                        &[&taxonomy, &slug],
                    )
                    .await;
                match row {
                    Ok(Some(row)) => Ok(Ok(term_view_from_row(&row))),
                    Ok(None) => Ok(Err(ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存分类/标签失败",
                    ))),
                    Err(_) => Ok(Err(ContentError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存分类/标签失败",
                    ))),
                }
            })
        })
        .await;
    match outcome {
        Ok(Ok(view)) => {
            let saved_id = view
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.term.save",
                "content_term",
                &saved_id,
                json!({ "taxonomy": taxonomy, "slug": slug }),
            )
            .await;
            Json(json!({ "term": view })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "保存分类/标签失败",
        )
        .into_response(),
    }
}

async fn term_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(term_id): AxumPath<String>,
) -> Response {
    let id = term_id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let id = id.clone();
            Box::pin(async move {
                client
                    .execute(
                        "DELETE FROM hivepost_platform.content_terms WHERE id = $1",
                        &[&id],
                    )
                    .await
            })
        })
        .await;
    match outcome {
        Ok(count) if count > 0 => {
            audit_content(
                &state,
                &session,
                &request_ctx,
                "content.term.delete",
                "content_term",
                &term_id,
                json!({}),
            )
            .await;
            Json(json!({ "deleted": true, "id": term_id })).into_response()
        }
        Ok(_) => ContentError::not_found("分类/标签不存在").into_response(),
        Err(_) => ContentError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "删除分类/标签失败",
        )
        .into_response(),
    }
}

// -------------------- 公开读取（供 public_site 服务端渲染） --------------------

#[derive(Debug, Clone)]
pub struct PublicEntrySummary {
    pub slug: String,
    pub title: String,
    pub excerpt: String,
    pub published_date: String,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PublicContentList {
    pub type_key: String,
    pub type_label: String,
    pub type_description: String,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
    pub entries: Vec<PublicEntrySummary>,
}

#[derive(Debug, Clone)]
pub struct PublicContentDetail {
    pub type_key: String,
    pub type_label: String,
    pub slug: String,
    pub title: String,
    pub excerpt: String,
    pub body_blocks: Vec<Value>,
    pub fields: Map<String, Value>,
    pub field_defs: Vec<ContentFieldDef>,
    pub published_date: String,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    pub author_handle: Option<String>,
    pub og_image_sha: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PublicFeedEntry {
    pub type_key: String,
    pub type_label: String,
    pub slug: String,
    pub title: String,
    pub excerpt: String,
    pub published_date: String,
    pub categories: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PublicSpace {
    pub account_id: String,
    pub handle: String,
    pub display_name: String,
    pub bio: String,
    pub avatar_sha256: Option<String>,
    pub avatar_width: Option<u32>,
    pub avatar_height: Option<u32>,
    pub entries: Vec<PublicFeedEntry>,
}

/// 公开个人空间解析结果：当前 handle 命中 / 旧 handle 302 到新地址 / 未知或停用 404。
#[derive(Debug, Clone)]
pub enum PublicSpaceLookup {
    Found(PublicSpace),
    Redirect(String),
    NotFound,
}

#[derive(Debug, Clone)]
struct PublicMediaMeta {
    sha256: String,
    alt: String,
    width: Option<u32>,
    height: Option<u32>,
    srcset: Option<String>,
}

fn media_meta_from_row(row: &tokio_postgres::Row) -> PublicMediaMeta {
    let sha256: String = row.get("sha256");
    let alt: String = row.try_get("alt").unwrap_or_default();
    let width = row
        .try_get::<_, Option<i32>>("width")
        .ok()
        .flatten()
        .and_then(|value| u32::try_from(value).ok());
    let height = row
        .try_get::<_, Option<i32>>("height")
        .ok()
        .flatten()
        .and_then(|value| u32::try_from(value).ok());
    let variants_text: String = row.try_get("variants_text").unwrap_or_else(|_| "[]".into());
    let mut candidates: Vec<(u32, String)> = Vec::new();
    if let Ok(Value::Array(variants)) = serde_json::from_str::<Value>(&variants_text) {
        for variant in variants {
            let v_sha = variant
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let v_width = variant.get("width").and_then(Value::as_u64).unwrap_or(0) as u32;
            if is_valid_sha256_for_body(&v_sha)
                && v_width > 0
                && width.is_none_or(|original| v_width < original)
            {
                candidates.push((v_width, v_sha));
            }
        }
    }
    candidates.sort_by_key(|(width, _)| *width);
    let mut srcset_parts: Vec<String> = candidates
        .iter()
        .map(|(v_width, v_sha)| format!("/media/{v_sha} {v_width}w"))
        .collect();
    if let Some(original_width) = width {
        if !srcset_parts.is_empty() && original_width > 0 {
            srcset_parts.push(format!("/media/{sha256} {original_width}w"));
        }
    }
    let srcset = if srcset_parts.is_empty() {
        None
    } else {
        Some(srcset_parts.join(", "))
    };
    PublicMediaMeta {
        sha256,
        alt,
        width,
        height,
        srcset,
    }
}

fn media_meta_to_image_block(meta: &PublicMediaMeta, alt_override: Option<&str>) -> Value {
    let mut block = Map::new();
    block.insert("type".into(), Value::String("image".into()));
    block.insert("schemaVersion".into(), Value::from(1));
    block.insert(
        "src".into(),
        Value::String(format!("/media/{}", meta.sha256)),
    );
    let alt = alt_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(meta.alt.as_str());
    block.insert("alt".into(), Value::String(alt.to_string()));
    if let Some(width) = meta.width {
        block.insert("width".into(), Value::from(width));
    }
    if let Some(height) = meta.height {
        block.insert("height".into(), Value::from(height));
    }
    if let Some(srcset) = &meta.srcset {
        block.insert("srcset".into(), Value::String(srcset.clone()));
        block.insert(
            "sizes".into(),
            Value::String("(max-width: 720px) 100vw, 720px".into()),
        );
    }
    Value::Object(block)
}

fn split_terms(terms_text: &str) -> (Vec<String>, Vec<String>) {
    let mut categories = Vec::new();
    let mut tags = Vec::new();
    if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(terms_text) {
        for item in items {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            match item.get("taxonomy").and_then(Value::as_str) {
                Some("category") => categories.push(name.to_string()),
                Some("tag") => tags.push(name.to_string()),
                _ => {}
            }
        }
    }
    (categories, tags)
}

pub async fn public_list(
    state: &PlatformWebState,
    type_key: &str,
    page: i64,
) -> Result<Option<PublicContentList>, String> {
    if !is_valid_type_key(type_key) {
        return Ok(None);
    }
    let type_key = type_key.to_string();
    let page = page.max(1);
    let page_size = PUBLIC_PAGE_SIZE;
    let offset = (page - 1).saturating_mul(page_size);
    let result = state
        .db
        .run(move |client| {
            let type_key = type_key.clone();
            Box::pin(async move {
                let type_row = client
                    .query_opt(
                        "SELECT key, label, description FROM hivepost_platform.content_types WHERE key = $1",
                        &[&type_key],
                    )
                    .await?;
                let Some(type_row) = type_row else {
                    return Ok(None);
                };
                let total: i64 = client
                    .query_one(
                        "SELECT count(*)::bigint FROM hivepost_platform.content_entries WHERE type_key = $1 AND status = 'published'",
                        &[&type_key],
                    )
                    .await?
                    .get(0);
                let rows = client
                    .query(
                        "SELECT e.slug, e.title, e.excerpt,
                                to_char(e.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS published_date,
                                COALESCE(jsonb_agg(DISTINCT jsonb_build_object('taxonomy', tm.taxonomy, 'name', tm.name)) FILTER (WHERE tm.id IS NOT NULL), '[]'::jsonb)::text AS terms_text
                         FROM hivepost_platform.content_entries e
                         LEFT JOIN hivepost_platform.content_entry_terms et ON et.entry_id = e.id
                         LEFT JOIN hivepost_platform.content_terms tm ON tm.id = et.term_id
                         WHERE e.type_key = $1 AND e.status = 'published'
                         GROUP BY e.id
                         ORDER BY e.published_at DESC, e.id DESC
                         LIMIT $2 OFFSET $3",
                        &[&type_key, &page_size, &offset],
                    )
                    .await?;
                let mut entries = Vec::with_capacity(rows.len());
                for row in rows {
                    let terms_text: String = row.get("terms_text");
                    let (categories, tags) = split_terms(&terms_text);
                    entries.push(PublicEntrySummary {
                        slug: row.get("slug"),
                        title: row.get("title"),
                        excerpt: row.get("excerpt"),
                        published_date: row.get("published_date"),
                        categories,
                        tags,
                    });
                }
                Ok(Some(PublicContentList {
                    type_key: type_row.get("key"),
                    type_label: type_row.get("label"),
                    type_description: type_row.get("description"),
                    total,
                    page,
                    page_size,
                    entries,
                }))
            })
        })
        .await;
    result.map_err(|_| "读取公开内容失败".to_string())
}

fn feed_entries_from_rows(rows: &[tokio_postgres::Row]) -> Vec<PublicFeedEntry> {
    rows.iter()
        .map(|row| {
            let terms_text: String = row
                .try_get("terms_text")
                .unwrap_or_else(|_| "[]".to_string());
            let (categories, _) = split_terms(&terms_text);
            PublicFeedEntry {
                type_key: row.get("type_key"),
                type_label: row.get("type_label"),
                slug: row.get("slug"),
                title: row.get("title"),
                excerpt: row.get("excerpt"),
                published_date: row.get("published_date"),
                categories,
            }
        })
        .collect()
}

/// 公开首页最新已发布内容（跨类型）。
pub async fn public_home_entries(
    state: &PlatformWebState,
    limit: i64,
) -> Result<Vec<PublicFeedEntry>, String> {
    let limit = limit.clamp(1, 24);
    let result = state
        .db
        .run(move |client| {
            Box::pin(async move {
                client
                    .query(
                        "SELECT e.type_key, t.label AS type_label, e.slug, e.title, e.excerpt,
                                to_char(e.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS published_date,
                                COALESCE(jsonb_agg(DISTINCT jsonb_build_object('taxonomy', tm.taxonomy, 'name', tm.name)) FILTER (WHERE tm.id IS NOT NULL), '[]'::jsonb)::text AS terms_text
                         FROM hivepost_platform.content_entries e
                         JOIN hivepost_platform.content_types t ON t.key = e.type_key
                         LEFT JOIN hivepost_platform.content_entry_terms et ON et.entry_id = e.id
                         LEFT JOIN hivepost_platform.content_terms tm ON tm.id = et.term_id
                         WHERE e.status = 'published'
                         GROUP BY e.id, t.label
                         ORDER BY e.published_at DESC, e.id DESC
                         LIMIT $1",
                        &[&limit],
                    )
                    .await
            })
        })
        .await;
    result
        .map(|rows| feed_entries_from_rows(&rows))
        .map_err(|_| "读取公开内容失败".to_string())
}

/// 某 handle 是否为某启用账号的**当前**公开 handle（`lower(COALESCE(public_handle, username))`）：
/// 只用于只读存在性校验（如租户主机登录交接目标）；旧 handle（`previous_handles`）与停用账号一律 `false`。
pub async fn active_public_handle_exists(
    state: &PlatformWebState,
    handle: &str,
) -> Result<bool, String> {
    let normalized = handle.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.chars().count() > 128 {
        return Ok(false);
    }
    state
        .db
        .run(move |client| {
            let normalized = normalized.clone();
            Box::pin(async move {
                let row = client
                    .query_opt(
                        "SELECT 1 FROM hivepost_platform.accounts
                         WHERE lower(COALESCE(public_handle, username)) = $1
                           AND status = 'active'
                         LIMIT 1",
                        &[&normalized],
                    )
                    .await?;
                Ok(row.is_some())
            })
        })
        .await
        .map_err(|_| "读取账号状态失败".to_string())
}

/// 某旧 handle 对应的**启用**账号当前公开 handle 列表（`previous_handles` 匹配，
/// `lower(COALESCE(public_handle, username))` 去重排序）：供控制台把陈旧自定义域绑定的
/// `handle` 同步到账号改名后的当前 handle（0 个=账号停用/不存在，>1 个=歧义，均不自动同步）。
pub async fn current_handles_for_previous(
    state: &PlatformWebState,
    previous: &str,
) -> Result<Vec<String>, String> {
    let normalized = previous.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.chars().count() > 128 {
        return Ok(Vec::new());
    }
    state
        .db
        .run(move |client| {
            let normalized = normalized.clone();
            Box::pin(async move {
                let rows = client
                    .query(
                        "SELECT DISTINCT lower(COALESCE(public_handle, username)) AS handle
                         FROM hivepost_platform.accounts
                         WHERE status = 'active' AND $1 = ANY(previous_handles)
                         ORDER BY handle",
                        &[&normalized],
                    )
                    .await?;
                Ok(rows
                    .into_iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect())
            })
        })
        .await
        .map_err(|_| "读取账号状态失败".to_string())
}

/// 停用（非 `active`）账号的公开 handle 列表（`lower(COALESCE(public_handle, username))`），
/// 排除已被任一启用账号当前占用的 handle：用于通配租户子域健康检查（`{handle}.<base>` 将 404）。
pub async fn inactive_public_handles(state: &PlatformWebState) -> Result<Vec<String>, String> {
    state
        .db
        .run(|client| {
            Box::pin(async move {
                let rows = client
                    .query(
                        "SELECT DISTINCT lower(COALESCE(a.public_handle, a.username)) AS handle
                         FROM hivepost_platform.accounts a
                         WHERE a.status <> 'active'
                           AND NOT EXISTS (
                             SELECT 1 FROM hivepost_platform.accounts b
                             WHERE b.status = 'active'
                               AND lower(COALESCE(b.public_handle, b.username))
                                   = lower(COALESCE(a.public_handle, a.username))
                           )
                         ORDER BY handle",
                        &[],
                    )
                    .await?;
                Ok(rows
                    .into_iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect())
            })
        })
        .await
        .map_err(|_| "读取账号状态失败".to_string())
}

/// 公开个人空间：按公开 handle（大小写不敏感）查启用账号及其已发布内容；
/// 未命中时查历史 handle（`previous_handles`），命中且账号启用则返回 302 目标；
/// 账号停用或不存在一律 NotFound（不区分，避免泄露停用账号）。
pub async fn public_space(
    state: &PlatformWebState,
    raw_handle: &str,
) -> Result<PublicSpaceLookup, String> {
    let normalized = raw_handle.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.chars().count() > 128
        || normalized
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '\\' | '?' | '#'))
    {
        return Ok(PublicSpaceLookup::NotFound);
    }
    let result = state
        .db
        .run(move |client| {
            let normalized = normalized.clone();
            Box::pin(async move {
                let account = client
                    .query_opt(
                        "SELECT a.id, COALESCE(a.public_handle, a.username) AS public_handle,
                                a.display_name, a.public_bio,
                                m.sha256 AS avatar_sha256,
                                m.width AS avatar_width,
                                m.height AS avatar_height
                         FROM hivepost_platform.accounts a
                         LEFT JOIN hivepost_platform.media_assets m
                           ON m.id = a.avatar_media_id AND m.mime LIKE 'image/%'
                         WHERE lower(COALESCE(a.public_handle, a.username)) = $1
                           AND a.status = 'active'",
                        &[&normalized],
                    )
                    .await?;
                let Some(account) = account else {
                    let alias = client
                        .query_opt(
                            "SELECT COALESCE(public_handle, username) AS public_handle
                             FROM hivepost_platform.accounts
                             WHERE status = 'active' AND $1 = ANY(previous_handles)
                             ORDER BY updated_at DESC LIMIT 1",
                            &[&normalized],
                        )
                        .await?;
                    return Ok(match alias {
                        Some(row) => {
                            let current: String = row.get("public_handle");
                            if current == normalized {
                                PublicSpaceLookup::NotFound
                            } else {
                                PublicSpaceLookup::Redirect(current)
                            }
                        }
                        None => PublicSpaceLookup::NotFound,
                    });
                };
                let account_id: String = account.get("id");
                let rows = client
                    .query(
                        "SELECT e.type_key, t.label AS type_label, e.slug, e.title, e.excerpt,
                                to_char(e.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS published_date,
                                COALESCE(jsonb_agg(DISTINCT jsonb_build_object('taxonomy', tm.taxonomy, 'name', tm.name)) FILTER (WHERE tm.id IS NOT NULL), '[]'::jsonb)::text AS terms_text
                         FROM hivepost_platform.content_entries e
                         JOIN hivepost_platform.content_types t ON t.key = e.type_key
                         LEFT JOIN hivepost_platform.content_entry_terms et ON et.entry_id = e.id
                         LEFT JOIN hivepost_platform.content_terms tm ON tm.id = et.term_id
                         WHERE e.status = 'published' AND e.author_id = $1
                         GROUP BY e.id, t.label
                         ORDER BY e.published_at DESC, e.id DESC
                         LIMIT 24",
                        &[&account_id],
                    )
                    .await?;
                Ok(PublicSpaceLookup::Found(PublicSpace {
                    account_id,
                    handle: account.get("public_handle"),
                    display_name: account
                        .try_get::<_, String>("display_name")
                        .unwrap_or_default(),
                    bio: account.try_get::<_, String>("public_bio").unwrap_or_default(),
                    avatar_sha256: account
                        .try_get::<_, Option<String>>("avatar_sha256")
                        .ok()
                        .flatten(),
                    avatar_width: account
                        .try_get::<_, Option<i32>>("avatar_width")
                        .ok()
                        .flatten()
                        .and_then(|value| u32::try_from(value).ok()),
                    avatar_height: account
                        .try_get::<_, Option<i32>>("avatar_height")
                        .ok()
                        .flatten()
                        .and_then(|value| u32::try_from(value).ok()),
                    entries: feed_entries_from_rows(&rows),
                }))
            })
        })
        .await;
    result.map_err(|_| "读取公开内容失败".to_string())
}

/// 公开订阅源（RSS 2.0）默认条目上限。
pub const PUBLIC_RSS_LIMIT: i64 = 30;

/// 公开订阅源条目（RSS 2.0）。
#[derive(Debug, Clone)]
pub struct PublicRssItem {
    pub type_key: String,
    pub type_label: String,
    pub slug: String,
    pub title: String,
    pub excerpt: String,
    /// 发布时间（Unix 秒，UTC）。
    pub published_epoch: i64,
    pub author_handle: Option<String>,
    pub categories: Vec<String>,
}

/// 按内容类型或作者公开的订阅源频道信息。
#[derive(Debug, Clone)]
pub struct PublicRssChannel {
    pub title: String,
    pub description: String,
    pub items: Vec<PublicRssItem>,
}

/// 作者订阅源解析结果：命中 / 旧 handle 302 目标 / 未知或停用 404。
#[derive(Debug, Clone)]
pub enum PublicRssAuthorLookup {
    Found {
        handle: String,
        channel: PublicRssChannel,
    },
    Redirect(String),
    NotFound,
}

fn rss_items_from_rows(rows: &[tokio_postgres::Row]) -> Vec<PublicRssItem> {
    rows.iter()
        .map(|row| {
            let terms_text: String = row
                .try_get("terms_text")
                .unwrap_or_else(|_| "[]".to_string());
            let (categories, _) = split_terms(&terms_text);
            PublicRssItem {
                type_key: row.get("type_key"),
                type_label: row.get("type_label"),
                slug: row.get("slug"),
                title: row.get("title"),
                excerpt: row.get("excerpt"),
                published_epoch: row.get("published_epoch"),
                author_handle: row
                    .try_get::<_, Option<String>>("author_handle")
                    .ok()
                    .flatten(),
                categories,
            }
        })
        .collect()
}

const RSS_SELECT: &str = "SELECT e.type_key, t.label AS type_label, e.slug, e.title, e.excerpt,
        extract(epoch FROM e.published_at)::bigint AS published_epoch,
        COALESCE(a.public_handle, a.username) AS author_handle,
        COALESCE(jsonb_agg(DISTINCT jsonb_build_object('taxonomy', tm.taxonomy, 'name', tm.name)) FILTER (WHERE tm.id IS NOT NULL), '[]'::jsonb)::text AS terms_text
 FROM hivepost_platform.content_entries e
 JOIN hivepost_platform.content_types t ON t.key = e.type_key
 LEFT JOIN hivepost_platform.accounts a ON a.id = e.author_id
 LEFT JOIN hivepost_platform.content_entry_terms et ON et.entry_id = e.id
 LEFT JOIN hivepost_platform.content_terms tm ON tm.id = et.term_id";

/// 全站订阅源：跨类型最新已发布内容（上限 [`PUBLIC_RSS_LIMIT`]）。
pub async fn public_rss_site(state: &PlatformWebState) -> Result<Vec<PublicRssItem>, String> {
    let result = state
        .db
        .run(|client| {
            Box::pin(async move {
                client
                    .query(
                        &format!(
                            "{RSS_SELECT}
                             WHERE e.status = 'published'
                             GROUP BY e.id, t.label, a.username, a.public_handle
                             ORDER BY e.published_at DESC, e.id DESC
                             LIMIT $1"
                        ),
                        &[&PUBLIC_RSS_LIMIT],
                    )
                    .await
            })
        })
        .await;
    result
        .map(|rows| rss_items_from_rows(&rows))
        .map_err(|_| "读取公开订阅源失败".to_string())
}

/// 内容类型订阅源：仅该类型已发布内容；类型不存在返回 `None`。
pub async fn public_rss_type(
    state: &PlatformWebState,
    type_key: &str,
) -> Result<Option<PublicRssChannel>, String> {
    if !is_valid_type_key(type_key) {
        return Ok(None);
    }
    let type_key = type_key.to_string();
    let result = state
        .db
        .run(move |client| {
            let type_key = type_key.clone();
            Box::pin(async move {
                let type_row = client
                    .query_opt(
                        "SELECT key, label, description FROM hivepost_platform.content_types WHERE key = $1",
                        &[&type_key],
                    )
                    .await?;
                let Some(type_row) = type_row else {
                    return Ok(None);
                };
                let rows = client
                    .query(
                        &format!(
                            "{RSS_SELECT}
                             WHERE e.type_key = $1 AND e.status = 'published'
                             GROUP BY e.id, t.label, a.username, a.public_handle
                             ORDER BY e.published_at DESC, e.id DESC
                             LIMIT $2"
                        ),
                        &[&type_key, &PUBLIC_RSS_LIMIT],
                    )
                    .await?;
                Ok(Some(PublicRssChannel {
                    title: type_row.get("label"),
                    description: type_row.try_get::<_, String>("description").unwrap_or_default(),
                    items: rss_items_from_rows(&rows),
                }))
            })
        })
        .await;
    result.map_err(|_| "读取公开订阅源失败".to_string())
}

/// 作者订阅源：按公开 handle（大小写不敏感）解析启用账号；旧 handle 返回 302 目标；
/// 未知或停用账号一律 `NotFound`；仅包含该作者已发布内容。
pub async fn public_rss_author(
    state: &PlatformWebState,
    raw_handle: &str,
) -> Result<PublicRssAuthorLookup, String> {
    let normalized = raw_handle.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.chars().count() > 128
        || normalized
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '\\' | '?' | '#'))
    {
        return Ok(PublicRssAuthorLookup::NotFound);
    }
    let result = state
        .db
        .run(move |client| {
            let normalized = normalized.clone();
            Box::pin(async move {
                let account = client
                    .query_opt(
                        "SELECT a.id, COALESCE(a.public_handle, a.username) AS public_handle,
                                a.display_name, a.public_bio
                         FROM hivepost_platform.accounts a
                         WHERE lower(COALESCE(a.public_handle, a.username)) = $1
                           AND a.status = 'active'",
                        &[&normalized],
                    )
                    .await?;
                let Some(account) = account else {
                    let alias = client
                        .query_opt(
                            "SELECT COALESCE(public_handle, username) AS public_handle
                             FROM hivepost_platform.accounts
                             WHERE status = 'active' AND $1 = ANY(previous_handles)
                             ORDER BY updated_at DESC LIMIT 1",
                            &[&normalized],
                        )
                        .await?;
                    return Ok(match alias {
                        Some(row) => {
                            let current: String = row.get("public_handle");
                            if current == normalized {
                                PublicRssAuthorLookup::NotFound
                            } else {
                                PublicRssAuthorLookup::Redirect(current)
                            }
                        }
                        None => PublicRssAuthorLookup::NotFound,
                    });
                };
                let account_id: String = account.get("id");
                let rows = client
                    .query(
                        &format!(
                            "{RSS_SELECT}
                             WHERE e.status = 'published' AND e.author_id = $1
                             GROUP BY e.id, t.label, a.username, a.public_handle
                             ORDER BY e.published_at DESC, e.id DESC
                             LIMIT $2"
                        ),
                        &[&account_id, &PUBLIC_RSS_LIMIT],
                    )
                    .await?;
                Ok(PublicRssAuthorLookup::Found {
                    handle: account.get("public_handle"),
                    channel: PublicRssChannel {
                        title: account
                            .try_get::<_, String>("display_name")
                            .unwrap_or_default(),
                        description: account
                            .try_get::<_, String>("public_bio")
                            .unwrap_or_default(),
                        items: rss_items_from_rows(&rows),
                    },
                })
            })
        })
        .await;
    result.map_err(|_| "读取公开订阅源失败".to_string())
}

pub async fn public_detail(
    state: &PlatformWebState,
    type_key: &str,
    slug: &str,
) -> Result<Option<PublicContentDetail>, String> {
    if !is_valid_type_key(type_key) || !is_valid_slug(slug) {
        return Ok(None);
    }
    let type_key = type_key.to_string();
    let slug = slug.to_string();
    let result = state
        .db
        .run(move |client| {
            let type_key = type_key.clone();
            let slug = slug.clone();
            Box::pin(async move {
                let row = client
                    .query_opt(
                        "SELECT e.id, e.type_key, t.label AS type_label, t.fields::text AS type_fields,
                                e.slug, e.title, e.excerpt, e.body::text AS body_text, e.fields::text AS fields_text,
                                e.featured_media_id, COALESCE(a.public_handle, a.username) AS author_handle,
                                to_char(e.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS published_date,
                                COALESCE(jsonb_agg(DISTINCT jsonb_build_object('taxonomy', tm.taxonomy, 'name', tm.name)) FILTER (WHERE tm.id IS NOT NULL), '[]'::jsonb)::text AS terms_text
                         FROM hivepost_platform.content_entries e
                         JOIN hivepost_platform.content_types t ON t.key = e.type_key
                         LEFT JOIN hivepost_platform.accounts a ON a.id = e.author_id
                         LEFT JOIN hivepost_platform.content_entry_terms et ON et.entry_id = e.id
                         LEFT JOIN hivepost_platform.content_terms tm ON tm.id = et.term_id
                         WHERE e.type_key = $1 AND lower(e.slug) = lower($2) AND e.status = 'published'
                         GROUP BY e.id, t.key, t.label, t.fields, a.username, a.public_handle",
                        &[&type_key, &slug],
                    )
                    .await?;
                let Some(row) = row else {
                    return Ok(None);
                };
                let type_fields_text: String = row.get("type_fields");
                let field_defs = match parse_type_fields(
                    &serde_json::from_str::<Value>(&type_fields_text)
                        .unwrap_or(Value::Array(Vec::new())),
                ) {
                    Ok(defs) => defs,
                    Err(_) => return Ok(Some(Err(()))),
                };
                let body_text: String = row.get("body_text");
                let raw_blocks: Vec<Value> = serde_json::from_str::<Value>(&body_text)
                    .ok()
                    .and_then(|value| value.as_array().cloned())
                    .unwrap_or_default();
                let mut image_shas: Vec<String> = Vec::new();
                for block in &raw_blocks {
                    if block.get("type").and_then(Value::as_str) == Some("image") {
                        if let Some(sha) = block.get("sha256").and_then(Value::as_str) {
                            if !image_shas.iter().any(|existing| existing == sha) {
                                image_shas.push(sha.to_string());
                            }
                        }
                    }
                }
                let mut media_map: std::collections::BTreeMap<String, PublicMediaMeta> =
                    std::collections::BTreeMap::new();
                if !image_shas.is_empty() {
                    if let Ok(rows) = client
                        .query(
                            "SELECT sha256, mime, alt, width, height, variants::text AS variants_text
                             FROM hivepost_platform.media_assets
                             WHERE sha256 = ANY($1) AND mime LIKE 'image/%'",
                            &[&image_shas],
                        )
                        .await
                    {
                        for media_row in rows {
                            let meta = media_meta_from_row(&media_row);
                            media_map.insert(meta.sha256.clone(), meta);
                        }
                    }
                }
                let mut body_blocks: Vec<Value> = Vec::new();
                let featured_media_id = row
                    .try_get::<_, Option<String>>("featured_media_id")
                    .ok()
                    .flatten();
                let mut og_image_sha: Option<String> = None;
                if let Some(media_id) = featured_media_id {
                    if let Ok(Some(media_row)) = client
                        .query_opt(
                            "SELECT sha256, mime, alt, width, height, variants::text AS variants_text
                             FROM hivepost_platform.media_assets
                             WHERE id = $1 AND mime LIKE 'image/%'",
                            &[&media_id],
                        )
                        .await
                    {
                        let meta = media_meta_from_row(&media_row);
                        og_image_sha = Some(meta.sha256.clone());
                        body_blocks.push(media_meta_to_image_block(&meta, None));
                    }
                }
                for block in &raw_blocks {
                    if block.get("type").and_then(Value::as_str) == Some("image") {
                        let sha = block
                            .get("sha256")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if let Some(meta) = media_map.get(sha) {
                            let alt = block.get("alt").and_then(Value::as_str).unwrap_or("");
                            body_blocks.push(media_meta_to_image_block(meta, Some(alt)));
                        }
                        continue;
                    }
                    body_blocks.push(block.clone());
                }
                let fields: Map<String, Value> =
                    serde_json::from_str::<Value>(row.get::<_, String>("fields_text").as_str())
                        .ok()
                        .and_then(|value| value.as_object().cloned())
                        .unwrap_or_default();
                let terms_text: String = row.get("terms_text");
                let (categories, tags) = split_terms(&terms_text);
                Ok(Some(Ok(PublicContentDetail {
                    type_key: row.get("type_key"),
                    type_label: row.get("type_label"),
                    slug: row.get("slug"),
                    title: row.get("title"),
                    excerpt: row.get("excerpt"),
                    body_blocks,
                    fields,
                    field_defs,
                    published_date: row.get("published_date"),
                    categories,
                    tags,
                    author_handle: row.try_get::<_, Option<String>>("author_handle").ok().flatten(),
                    og_image_sha,
                })))
            })
        })
        .await
        .map_err(|_| "读取公开内容失败".to_string())?;
    match result {
        None => Ok(None),
        Some(Ok(detail)) => Ok(Some(detail)),
        Some(Err(())) => Err("内容类型字段契约损坏".to_string()),
    }
}

/// 公开站点地图条目（`(path, lastmod)`）：首页 `/`、启用账号的 `/space/{handle}` 与已发布内容。
pub async fn public_sitemap(state: &PlatformWebState) -> Result<Vec<(String, String)>, String> {
    let (entry_rows, space_rows, today) = state
        .db
        .run(|client| {
            Box::pin(async move {
                let entry_rows = client
                    .query(
                        "SELECT e.type_key, e.slug,
                                to_char(COALESCE(e.updated_at, e.published_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS lastmod
                         FROM hivepost_platform.content_entries e
                         WHERE e.status = 'published'
                         ORDER BY e.published_at DESC, e.id DESC
                         LIMIT 5000",
                        &[],
                    )
                    .await?;
                let space_rows = client
                    .query(
                        "SELECT COALESCE(public_handle, username) AS public_handle,
                                to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS lastmod
                         FROM hivepost_platform.accounts
                         WHERE status = 'active'
                         ORDER BY updated_at DESC, public_handle ASC
                         LIMIT 5000",
                        &[],
                    )
                    .await?;
                let today: String = client
                    .query_one(
                        "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD')",
                        &[],
                    )
                    .await?
                    .get(0);
                Ok((entry_rows, space_rows, today))
            })
        })
        .await
        .map_err(|_| "读取站点地图失败".to_string())?;
    let mut entries: Vec<(String, String)> =
        Vec::with_capacity(entry_rows.len() + space_rows.len() + 1);
    entries.push(("/".to_string(), today));
    for row in space_rows {
        entries.push((
            format!("/space/{}", row.get::<_, String>("public_handle")),
            row.get::<_, String>("lastmod"),
        ));
    }
    for row in entry_rows {
        entries.push((
            format!(
                "/c/{}/{}",
                row.get::<_, String>("type_key"),
                row.get::<_, String>("slug")
            ),
            row.get::<_, String>("lastmod"),
        ));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_and_type_key_validation() {
        for ok in ["a", "hello-world", "post-2026", "x1-y2"] {
            assert!(is_valid_slug(ok), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "a-",
            "a--b",
            "Upper",
            "a_b",
            "中文",
            "a b",
            &"a".repeat(81),
        ] {
            assert!(!is_valid_slug(bad), "{bad}");
        }
        for ok in ["post", "page", "note-1", "a1"] {
            assert!(is_valid_type_key(ok), "{ok}");
        }
        for bad in ["", "a", "A1", "1a", "a_b", "a b", &"a".repeat(33)] {
            assert!(!is_valid_type_key(bad), "{bad}");
        }
    }

    #[test]
    fn body_parser_handles_all_blocks_and_roundtrips_text() {
        let source = "第一段第一行\n第一段第二行\n\n## 二级标题\n\n### 三级标题\n\n> 引用一\n> 引用二\n\n- 无序一\n- 无序二\n\n1. 有序一\n2. 有序二\n\n```rust\nfn main() {}\n```\n\n最后一段";
        let blocks = parse_body_blocks(source).unwrap();
        assert_eq!(blocks.len(), 8, "{blocks:?}");
        assert_eq!(blocks[0]["type"], "paragraph");
        assert_eq!(blocks[0]["text"], "第一段第一行\n第一段第二行");
        assert_eq!(blocks[1]["text"], "二级标题");
        assert_eq!(blocks[1]["level"], 2);
        assert_eq!(blocks[2]["level"], 3);
        assert_eq!(blocks[3]["type"], "quote");
        assert_eq!(blocks[3]["text"], "引用一\n引用二");
        assert_eq!(blocks[4]["ordered"], false);
        assert_eq!(blocks[4]["items"][1], "无序二");
        assert_eq!(blocks[5]["ordered"], true);
        assert_eq!(blocks[5]["items"][0], "有序一");
        assert_eq!(blocks[6]["language"], "rust");
        assert_eq!(blocks[6]["text"], "fn main() {}");
        assert_eq!(blocks[7]["type"], "paragraph");
        let text = blocks_to_text(&blocks);
        let again = parse_body_blocks(&text).unwrap();
        assert_eq!(blocks, again);
        assert_eq!(parse_body_blocks("  \n\n ").unwrap().len(), 0);
    }

    #[test]
    fn body_parser_rejects_unclosed_code_and_overlong_blocks() {
        assert_eq!(
            parse_body_blocks("```rust\nlet x = 1;").unwrap_err().code,
            "content.body"
        );
        assert_eq!(
            parse_body_blocks("```bad lang\nx\n```").unwrap_err().code,
            "content.body"
        );
        let too_many_paragraphs = (0..=MAX_BODY_BLOCKS)
            .map(|index| format!("段落 {index}"))
            .collect::<Vec<_>>()
            .join("\n\n");
        assert_eq!(
            parse_body_blocks(&too_many_paragraphs).unwrap_err().code,
            "content.body"
        );
        assert_eq!(
            parse_body_blocks(&"x".repeat(MAX_BODY_CHARS + 1))
                .unwrap_err()
                .code,
            "content.body"
        );
    }

    #[test]
    fn type_fields_and_entry_fields_validate_strictly() {
        let defs = parse_type_fields(&json!([
            { "key": "subtitle", "label": "副标题", "kind": "text", "maxChars": 40 },
            { "key": "rating", "label": "评分", "kind": "number", "required": true },
            { "key": "featured", "label": "推荐", "kind": "boolean" },
            { "key": "source", "label": "来源", "kind": "url" },
            { "key": "level", "label": "级别", "kind": "select", "options": ["入门", "进阶"] }
        ]))
        .unwrap();
        assert_eq!(defs.len(), 5);
        assert_eq!(
            parse_type_fields(&json!([{ "key": "Bad", "label": "x", "kind": "text" }]))
                .unwrap_err()
                .code,
            "content.type-fields"
        );
        assert_eq!(
            parse_type_fields(&json!([
                { "key": "a", "label": "x", "kind": "text" },
                { "key": "a", "label": "y", "kind": "text" }
            ]))
            .unwrap_err()
            .code,
            "content.type-fields"
        );
        assert_eq!(
            parse_type_fields(&json!([{ "key": "a", "label": "x", "kind": "html" }]))
                .unwrap_err()
                .code,
            "content.type-fields"
        );
        let ok = validate_entry_fields(
            &defs,
            &json!({
                "subtitle": " 副标题 ",
                "rating": 4.5,
                "featured": true,
                "source": "https://example.com/a",
                "level": "入门"
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap();
        assert_eq!(ok["subtitle"], "副标题");
        assert_eq!(ok["rating"], 4.5);
        for bad in [
            json!({ "rating": 1, "extra": "x" }),
            json!({ "rating": 1, "subtitle": "" }),
            json!({ "rating": "1" }),
            json!({ "rating": 1, "source": "javascript:alert(1)" }),
            json!({ "rating": 1, "level": "高级" }),
            json!({ "rating": 1, "featured": "yes" }),
        ] {
            assert!(
                validate_entry_fields(&defs, bad.as_object().unwrap()).is_err(),
                "应拒绝：{bad}"
            );
        }
        assert!(validate_entry_fields(&defs, &Map::new()).is_err());
    }
}
