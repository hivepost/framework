//! Agent 上下文检索（站点上下文最小闭环）：
//! - 上下文来源由实例管理员在 Agent 页显式选择（`content` 已发布内容 / `media` 媒体元数据 /
//!   `notices` 系统提醒），默认不启用；配置与长度上限保存在 `data/ops/agent.json`；
//! - 只为 Agent 运行装配只读、脱敏的上下文片段：来源查询只读已发布内容与脱敏元数据，
//!   结果带 `来源引用`（`content:<type>/<slug>`、`media:<sha256>`、`notice:<id>`）；
//! - 装配受字符上限与引用条数上限约束，超出按来源顺序截断并标记 `truncated`；
//! - 片段只随本次模型请求以 `system` 消息临时发送，不写入对话/运行记录与审计：
//!   运行记录只保存来源、引用、字符数、截断标记、摘要（digest）与片段摘要/长度，没有正文；
//! - 模型可调用的检索工具 `host__context-search` 复用宿主只读工具注册表（统一能力面）与既有
//!   待确认/批准/审计链路，只检索管理员已启用的来源，不另建并行工具注册表。

use super::content;
use super::notices;
use super::web::PlatformWebState;
use hivepost_core::digest::content_sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SOURCE_CONTENT: &str = "content";
pub const SOURCE_MEDIA: &str = "media";
pub const SOURCE_NOTICES: &str = "notices";

pub const DEFAULT_MAX_CONTEXT_CHARS: usize = 4000;
pub const MIN_CONTEXT_MAX_CHARS: usize = 500;
pub const MAX_CONTEXT_MAX_CHARS: usize = 8000;
pub const MAX_CONTEXT_ITEMS: usize = 8;
pub const MAX_CONTEXT_SNIPPET_CHARS: usize = 240;
pub const MAX_CONTEXT_QUERY_CHARS: usize = 200;
const MAX_CONTEXT_KEYWORDS: usize = 8;
const MIN_SNIPPET_BUDGET: usize = 40;
const MAX_SOURCE_SCAN_ROWS: i64 = 60;
const MAX_NOTICE_SCAN_ROWS: usize = 20;
const CONTEXT_HEADER: &str =
    "站点上下文（只读检索结果；每条形如 [编号] 来源引用 · 标题，与用户问题无关时请忽略）：\n";

pub struct ContextSourceDef {
    pub id: &'static str,
    pub title: &'static str,
    pub purpose: &'static str,
    pub citation_prefix: &'static str,
}

pub const CONTEXT_SOURCES: &[ContextSourceDef] = &[
    ContextSourceDef {
        id: SOURCE_CONTENT,
        title: "已发布内容",
        purpose: "只读检索站点已发布条目（标题、摘要与正文片段）；草稿与归档不可见。",
        citation_prefix: "content:",
    },
    ContextSourceDef {
        id: SOURCE_MEDIA,
        title: "媒体元数据",
        purpose: "只读检索媒体库条目的标题、alt、文件名、MIME 与大小；不含二进制与路径。",
        citation_prefix: "media:",
    },
    ContextSourceDef {
        id: SOURCE_NOTICES,
        title: "系统提醒",
        purpose: "只读检索最近站内系统提醒的脱敏摘要（更新/扩展事件等）。",
        citation_prefix: "notice:",
    },
];

pub fn source_def(id: &str) -> Option<&'static ContextSourceDef> {
    CONTEXT_SOURCES.iter().find(|def| def.id == id)
}

pub fn catalog_view() -> Vec<Value> {
    CONTEXT_SOURCES
        .iter()
        .map(|def| {
            json!({
                "id": def.id,
                "title": def.title,
                "purpose": def.purpose,
                "citationPrefix": def.citation_prefix,
            })
        })
        .collect()
}

/// 上下文来源配置（来源白名单 + 装配字符上限）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextConfig {
    pub sources: Vec<String>,
    pub max_chars: usize,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            max_chars: DEFAULT_MAX_CONTEXT_CHARS,
        }
    }
}

impl ContextConfig {
    /// 校验控制台提交的配置：来源必须已知且不重复，长度上限在允许范围内。
    pub fn from_request(sources: Vec<String>, max_chars: Option<usize>) -> Result<Self, String> {
        let mut picked: Vec<String> = Vec::new();
        for raw in &sources {
            let id = raw.trim();
            if source_def(id).is_none() {
                return Err(format!("未知的上下文来源：{id}"));
            }
            if picked.iter().any(|item| item == id) {
                return Err(format!("上下文来源重复：{id}"));
            }
            picked.push(id.to_string());
        }
        let max_chars = match max_chars {
            Some(value) => {
                if !(MIN_CONTEXT_MAX_CHARS..=MAX_CONTEXT_MAX_CHARS).contains(&value) {
                    return Err(format!(
                        "上下文长度上限需在 {MIN_CONTEXT_MAX_CHARS}–{MAX_CONTEXT_MAX_CHARS} 字符之间"
                    ));
                }
                value
            }
            None => DEFAULT_MAX_CONTEXT_CHARS,
        };
        Ok(Self {
            sources: canonical_order(picked),
            max_chars,
        })
    }

    pub fn view(&self) -> Value {
        json!({
            "sources": self.sources,
            "configured": !self.sources.is_empty(),
            "maxChars": self.max_chars,
            "limits": {
                "defaultMaxChars": DEFAULT_MAX_CONTEXT_CHARS,
                "minMaxChars": MIN_CONTEXT_MAX_CHARS,
                "maxMaxChars": MAX_CONTEXT_MAX_CHARS,
                "maxItems": MAX_CONTEXT_ITEMS,
                "snippetChars": MAX_CONTEXT_SNIPPET_CHARS,
                "queryChars": MAX_CONTEXT_QUERY_CHARS,
            },
            "catalog": catalog_view(),
        })
    }
}

/// 落盘值归一化：丢弃未知来源、去重并按目录顺序排列。
pub fn normalize_stored_sources(raw: Vec<String>) -> Vec<String> {
    let picked: Vec<String> = raw
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| source_def(item).is_some())
        .collect();
    canonical_order(picked)
}

/// 落盘值归一化：0 或越界值回退为默认上限。
pub fn normalize_stored_max_chars(raw: u32) -> usize {
    let value = raw as usize;
    if value == 0 {
        DEFAULT_MAX_CONTEXT_CHARS
    } else {
        value.clamp(MIN_CONTEXT_MAX_CHARS, MAX_CONTEXT_MAX_CHARS)
    }
}

fn canonical_order(picked: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for def in CONTEXT_SOURCES {
        if picked.iter().any(|item| item == def.id) {
            out.push(def.id.to_string());
        }
    }
    out
}

/// 引用元信息（写入运行记录与控制台展示；不含片段正文）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContextCitation {
    pub source: String,
    #[serde(rename = "ref")]
    pub citation_ref: String,
    pub title: String,
    pub snippet_chars: usize,
    pub snippet_sha256: String,
}

/// 一次运行的上下文装配元信息（只存来源、引用与摘要，不存片段正文）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RunContextMeta {
    pub sources: Vec<String>,
    #[serde(default)]
    pub items: Vec<ContextCitation>,
    pub chars: usize,
    pub truncated: bool,
    pub digest: String,
    pub assembled_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct AssembledContext {
    /// 临时注入本次模型请求的 `system` 上下文块（无命中时为 `None`，不写任何持久化状态）。
    pub block: Option<String>,
    pub meta: RunContextMeta,
}

pub struct ContextToolError {
    pub code: &'static str,
    pub message: String,
}

impl ContextToolError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone)]
struct Candidate {
    source: String,
    citation_ref: String,
    title: String,
    snippet: String,
}

fn now_ms() -> u64 {
    super::site_backup::now_unix_ms()
}

fn truncate_chars(raw: &str, max: usize) -> String {
    if raw.chars().count() <= max {
        return raw.to_string();
    }
    let mut out: String = raw.chars().take(max.saturating_sub(1)).collect();
    if max > 0 {
        out.push('…');
    }
    out
}

fn clean_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut last_space = false;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    truncate_chars(out.trim(), max_chars)
}

fn keywords(query: &str) -> Vec<String> {
    let query = truncate_chars(query.trim(), MAX_CONTEXT_QUERY_CHARS);
    let mut tokens: Vec<String> = Vec::new();
    let mut buf = String::new();
    for ch in query.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                buf.push(lower);
            }
        } else if !buf.is_empty() {
            tokens.push(std::mem::take(&mut buf));
        }
    }
    if !buf.is_empty() {
        tokens.push(buf);
    }
    let mut result: Vec<String> = Vec::new();
    for token in tokens {
        if token.chars().count() >= 2 && !result.contains(&token) {
            result.push(token);
            if result.len() >= MAX_CONTEXT_KEYWORDS {
                break;
            }
        }
    }
    if result.is_empty() {
        let trimmed = query.to_lowercase();
        if !trimmed.is_empty() {
            result.push(trimmed);
        }
    }
    result
}

fn keyword_score(keywords: &[String], title: &str, body: &str) -> i64 {
    if keywords.is_empty() {
        return 0;
    }
    let title_lower = title.to_lowercase();
    let body_lower = body.to_lowercase();
    let mut score = 0i64;
    for keyword in keywords {
        if title_lower.contains(keyword.as_str()) {
            score += 3;
        }
        if body_lower.contains(keyword.as_str()) {
            score += 1;
        }
    }
    score
}

fn rank_candidates(
    keywords: &[String],
    mut rows: Vec<(i64, usize, Candidate)>,
    limit: usize,
) -> Vec<Candidate> {
    rows.retain(|(score, _, _)| keywords.is_empty() || *score > 0);
    rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    rows.into_iter()
        .take(limit)
        .map(|(_, _, item)| item)
        .collect()
}

fn interleave(per_source: Vec<Vec<Candidate>>) -> Vec<Candidate> {
    let mut ordered = Vec::new();
    let mut index = 0usize;
    loop {
        let mut pushed = false;
        for list in &per_source {
            if let Some(item) = list.get(index) {
                ordered.push(item.clone());
                pushed = true;
                if ordered.len() >= MAX_CONTEXT_ITEMS {
                    return ordered;
                }
            }
        }
        if !pushed {
            break;
        }
        index += 1;
    }
    ordered
}

fn build_meta(
    config: &ContextConfig,
    block: &Option<String>,
    included: Vec<ContextCitation>,
    truncated: bool,
) -> RunContextMeta {
    let digest = content_sha256_hex(block.as_deref().unwrap_or("").as_bytes());
    RunContextMeta {
        sources: config.sources.clone(),
        items: included,
        chars: block.as_ref().map(|text| text.chars().count()).unwrap_or(0),
        truncated,
        digest,
        assembled_at_ms: now_ms(),
    }
}

fn render_context(
    config: &ContextConfig,
    ordered: &[Candidate],
) -> (Option<String>, RunContextMeta) {
    let max_chars = config.max_chars;
    let mut block = String::from(CONTEXT_HEADER);
    let mut included: Vec<ContextCitation> = Vec::new();
    let mut truncated = false;
    for candidate in ordered {
        let number = included.len() + 1;
        let prefix = format!(
            "[{number}] {} · {}\n",
            candidate.citation_ref, candidate.title
        );
        let header_chars = block.chars().count() + prefix.chars().count();
        let full_chars = header_chars + candidate.snippet.chars().count() + 1;
        let mut snippet = candidate.snippet.clone();
        let mut cut = false;
        if full_chars > max_chars {
            let remaining = max_chars.saturating_sub(header_chars + 1);
            if remaining < MIN_SNIPPET_BUDGET {
                truncated = true;
                break;
            }
            snippet = truncate_chars(&candidate.snippet, remaining);
            cut = true;
        }
        block.push_str(&prefix);
        block.push_str(&snippet);
        block.push('\n');
        included.push(ContextCitation {
            source: candidate.source.clone(),
            citation_ref: candidate.citation_ref.clone(),
            title: candidate.title.clone(),
            snippet_chars: snippet.chars().count(),
            snippet_sha256: content_sha256_hex(snippet.as_bytes()),
        });
        if cut {
            truncated = true;
            break;
        }
    }
    if included.len() < ordered.len() {
        truncated = true;
    }
    if included.is_empty() {
        let meta = build_meta(config, &None, Vec::new(), truncated);
        return (None, meta);
    }
    let meta = build_meta(config, &Some(block.clone()), included, truncated);
    (Some(block), meta)
}

async fn fetch_content(
    state: &PlatformWebState,
    keywords: &[String],
    limit: usize,
) -> Result<Vec<Candidate>, String> {
    let scan_limit = MAX_SOURCE_SCAN_ROWS;
    let rows = state
        .db
        .run(move |client| {
            Box::pin(async move {
                client
                    .query(
                        "SELECT type_key, slug, title, excerpt, body::text AS body_text
                         FROM hivepost_platform.content_entries
                         WHERE status = 'published'
                         ORDER BY published_at DESC NULLS LAST, id DESC
                         LIMIT $1",
                        &[&scan_limit],
                    )
                    .await
            })
        })
        .await
        .map_err(|_| "读取已发布内容上下文失败".to_string())?;
    let mut ranked: Vec<(i64, usize, Candidate)> = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let type_key: String = row.get("type_key");
        let slug: String = row.get("slug");
        let title: String = row.get("title");
        let excerpt: String = row.get("excerpt");
        let body_text_raw: String = row.get("body_text");
        let blocks: Value =
            serde_json::from_str(&body_text_raw).unwrap_or_else(|_| Value::Array(Vec::new()));
        let body_text =
            content::blocks_to_text(blocks.as_array().map(Vec::as_slice).unwrap_or(&[]));
        let searchable = format!("{excerpt}\n{body_text}");
        let score = keyword_score(keywords, &title, &searchable);
        let snippet_source = if !excerpt.trim().is_empty() {
            excerpt
        } else if !body_text.trim().is_empty() {
            body_text
        } else {
            title.clone()
        };
        ranked.push((
            score,
            index,
            Candidate {
                source: SOURCE_CONTENT.to_string(),
                citation_ref: format!("content:{type_key}/{slug}"),
                title: clean_text(&title, 120),
                snippet: clean_text(&snippet_source, MAX_CONTEXT_SNIPPET_CHARS),
            },
        ));
    }
    Ok(rank_candidates(keywords, ranked, limit))
}

async fn fetch_media(
    state: &PlatformWebState,
    keywords: &[String],
    limit: usize,
) -> Result<Vec<Candidate>, String> {
    let scan_limit = MAX_SOURCE_SCAN_ROWS;
    let rows = state
        .db
        .run(move |client| {
            Box::pin(async move {
                client
                    .query(
                        "SELECT sha256, filename, mime, size_bytes, alt, title
                         FROM hivepost_platform.media_assets
                         ORDER BY created_at DESC, id DESC
                         LIMIT $1",
                        &[&scan_limit],
                    )
                    .await
            })
        })
        .await
        .map_err(|_| "读取媒体上下文失败".to_string())?;
    let mut ranked: Vec<(i64, usize, Candidate)> = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let sha256: String = row.get("sha256");
        let filename: String = row.get("filename");
        let mime: String = row.get("mime");
        let size_bytes: i64 = row.get("size_bytes");
        let alt: String = row.get("alt");
        let title: String = row.get("title");
        let score = keyword_score(
            keywords,
            &format!("{title} {alt}"),
            &format!("{filename} {mime}"),
        );
        let display_title = if !title.trim().is_empty() {
            title.clone()
        } else if !alt.trim().is_empty() {
            alt.clone()
        } else {
            filename.clone()
        };
        let mut parts: Vec<String> = Vec::new();
        if !alt.trim().is_empty() {
            parts.push(alt.trim().to_string());
        }
        parts.push(format!("{mime} · {size_bytes} 字节"));
        ranked.push((
            score,
            index,
            Candidate {
                source: SOURCE_MEDIA.to_string(),
                citation_ref: format!("media:{sha256}"),
                title: clean_text(&display_title, 120),
                snippet: clean_text(&parts.join(" · "), MAX_CONTEXT_SNIPPET_CHARS),
            },
        ));
    }
    Ok(rank_candidates(keywords, ranked, limit))
}

fn fetch_notices(keywords: &[String], data_dir: &std::path::Path, limit: usize) -> Vec<Candidate> {
    let items = notices::recent_notices(data_dir, MAX_NOTICE_SCAN_ROWS);
    let mut ranked: Vec<(i64, usize, Candidate)> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("");
        if id.is_empty() {
            continue;
        }
        let title = item.get("title").and_then(Value::as_str).unwrap_or("");
        let detail = item.get("detail").and_then(Value::as_str).unwrap_or("");
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
        let score = keyword_score(keywords, title, &format!("{detail} {kind}"));
        let snippet_source = if !detail.trim().is_empty() {
            detail
        } else if !title.trim().is_empty() {
            title
        } else {
            kind
        };
        ranked.push((
            score,
            index,
            Candidate {
                source: SOURCE_NOTICES.to_string(),
                citation_ref: format!("notice:{id}"),
                title: clean_text(title, 120),
                snippet: clean_text(snippet_source, MAX_CONTEXT_SNIPPET_CHARS),
            },
        ));
    }
    rank_candidates(keywords, ranked, limit)
}

async fn fetch_source(
    state: &PlatformWebState,
    source: &str,
    keywords: &[String],
    limit: usize,
) -> Result<Vec<Candidate>, String> {
    match source {
        SOURCE_CONTENT => fetch_content(state, keywords, limit).await,
        SOURCE_MEDIA => fetch_media(state, keywords, limit).await,
        SOURCE_NOTICES => Ok(fetch_notices(keywords, &state.data_dir, limit)),
        other => Err(format!("未知的上下文来源：{other}")),
    }
}

/// 按配置的来源与长度上限装配一次运行的站点上下文（只读检索，不修改任何数据）。
pub async fn assemble(
    state: &PlatformWebState,
    config: &ContextConfig,
    query: &str,
) -> Result<AssembledContext, String> {
    let keywords = keywords(query);
    let mut per_source: Vec<Vec<Candidate>> = Vec::new();
    for source in &config.sources {
        per_source.push(fetch_source(state, source, &keywords, MAX_CONTEXT_ITEMS).await?);
    }
    let ordered = interleave(per_source);
    let (block, meta) = render_context(config, &ordered);
    Ok(AssembledContext { block, meta })
}

/// 供 Agent 运行时读取当前上下文配置（不做来源为空时的自动装配）。
pub fn current_config(state: &PlatformWebState) -> Result<ContextConfig, String> {
    super::agent::context_config_for(state)
}

/// 宿主只读工具 `host__context-search` 的实现：仅检索管理员已启用的来源，
/// 复用统一能力面（待确认/批准/执行/审计）并返回带来源引用的脱敏片段。
pub async fn tool_search(
    state: &PlatformWebState,
    input: &Value,
) -> Result<Value, ContextToolError> {
    let query = input
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if query.is_empty() || query.chars().count() > MAX_CONTEXT_QUERY_CHARS {
        return Err(ContextToolError::new(
            "capability.input-invalid",
            format!("query 需为 1–{MAX_CONTEXT_QUERY_CHARS} 个字符"),
        ));
    }
    let limit = input
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(4)
        .clamp(1, MAX_CONTEXT_ITEMS as u64) as usize;
    let requested = input
        .get("source")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let config = current_config(state)
        .map_err(|message| ContextToolError::new("kernel.unavailable", message))?;
    if config.sources.is_empty() {
        return Err(ContextToolError::new(
            "context.disabled",
            "未启用任何站点上下文来源，请先在 Agent 页配置上下文来源",
        ));
    }
    let active: Vec<String> = match requested {
        Some(source) => {
            if source_def(source).is_none() {
                return Err(ContextToolError::new(
                    "capability.input-invalid",
                    format!("未知的上下文来源：{source}"),
                ));
            }
            if !config.sources.iter().any(|item| item == source) {
                return Err(ContextToolError::new(
                    "context.source-disabled",
                    format!("上下文来源未启用：{source}"),
                ));
            }
            vec![source.to_string()]
        }
        None => config.sources.clone(),
    };
    let keywords = keywords(query);
    let mut per_source: Vec<Vec<Candidate>> = Vec::new();
    for source in &active {
        let candidates = fetch_source(state, source, &keywords, MAX_CONTEXT_ITEMS)
            .await
            .map_err(|message| ContextToolError::new("context.unavailable", message))?;
        per_source.push(candidates);
    }
    let ordered = interleave(per_source);
    let truncated = ordered.len() > limit;
    let items: Vec<Value> = ordered
        .into_iter()
        .take(limit)
        .map(|candidate| {
            json!({
                "source": candidate.source,
                "ref": candidate.citation_ref,
                "title": candidate.title,
                "snippet": candidate.snippet,
            })
        })
        .collect();
    Ok(json!({
        "query": query,
        "sources": active,
        "items": items,
        "truncated": truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(source: &str, citation_ref: &str, title: &str, snippet: &str) -> Candidate {
        Candidate {
            source: source.to_string(),
            citation_ref: citation_ref.to_string(),
            title: title.to_string(),
            snippet: snippet.to_string(),
        }
    }

    #[test]
    fn config_validation_and_normalization() {
        let config =
            ContextConfig::from_request(vec!["notices".into(), "content".into()], Some(1200))
                .unwrap();
        assert_eq!(config.sources, vec!["content", "notices"]);
        assert_eq!(config.max_chars, 1200);
        let disabled = ContextConfig::from_request(Vec::new(), None).unwrap();
        assert!(disabled.sources.is_empty());
        assert_eq!(disabled.max_chars, DEFAULT_MAX_CONTEXT_CHARS);
        assert!(ContextConfig::from_request(vec!["secret".into()], None).is_err());
        assert!(
            ContextConfig::from_request(vec!["content".into(), "content".into()], None).is_err()
        );
        assert!(ContextConfig::from_request(vec!["content".into()], Some(10)).is_err());
        assert!(ContextConfig::from_request(
            vec!["content".into()],
            Some(MAX_CONTEXT_MAX_CHARS + 1)
        )
        .is_err());
        // 落盘值归一化：未知来源丢弃、去重并按目录顺序；越界长度回退/夹紧。
        assert_eq!(
            normalize_stored_sources(vec![
                "unknown".into(),
                "media".into(),
                "content".into(),
                "media".into(),
            ]),
            vec!["content", "media"]
        );
        assert_eq!(normalize_stored_max_chars(0), DEFAULT_MAX_CONTEXT_CHARS);
        assert_eq!(normalize_stored_max_chars(10), MIN_CONTEXT_MAX_CHARS);
        assert_eq!(normalize_stored_max_chars(99_999), MAX_CONTEXT_MAX_CHARS);
        let view = config.view();
        assert_eq!(view["configured"], true);
        assert_eq!(view["catalog"].as_array().unwrap().len(), 3);
        assert_eq!(view["limits"]["maxItems"], MAX_CONTEXT_ITEMS);
    }

    #[test]
    fn keywords_scores_and_cleaning() {
        assert_eq!(
            keywords("请检查 站点健康 Check!"),
            vec!["请检查", "站点健康", "check"]
        );
        assert_eq!(keywords("x"), vec!["x"]);
        assert!(keywords("   ").is_empty());
        let kws = keywords("站点健康");
        assert!(keyword_score(&kws, "站点健康播报", "") > 0);
        assert_eq!(keyword_score(&kws, "无关标题", "正文没有命中"), 0);
        let cleaned = clean_text("  第一行\n\n第二行\t带控制\u{0007}字符  ", 12);
        assert!(!cleaned.contains('\n'));
        assert!(!cleaned.contains('\u{0007}'));
        assert!(cleaned.chars().count() <= 12);
        assert!(cleaned.ends_with('…'));
        let ranked = rank_candidates(
            &keywords("rust"),
            vec![
                (0, 0, candidate("content", "content:post/a", "a", "x")),
                (
                    4,
                    1,
                    candidate("content", "content:post/b", "Rust 指南", "x"),
                ),
            ],
            4,
        );
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].citation_ref, "content:post/b");
        // 空关键词时保留全部（按原顺序取最新）。
        let latest = rank_candidates(
            &[],
            vec![
                (0, 0, candidate("content", "content:post/a", "a", "x")),
                (0, 1, candidate("content", "content:post/b", "b", "x")),
            ],
            1,
        );
        assert_eq!(latest[0].citation_ref, "content:post/a");
    }

    #[test]
    fn render_respects_budget_and_metadata_has_no_body() {
        let config = ContextConfig {
            sources: vec!["content".into(), "notices".into()],
            max_chars: 420,
        };
        let ordered = vec![
            candidate(
                "content",
                "content:post/hello",
                "你好世界",
                "这是一段正文内容，用来验证上下文长度上限截断行为。",
            ),
            candidate(
                "notices",
                "notice:notice-000001",
                "系统升级成功 v0.4.0",
                "from v0.3.2 to v0.4.0 channel stable",
            ),
        ];
        let (block, meta) = render_context(&config, &ordered);
        let block = block.expect("应生成上下文块");
        assert!(block.chars().count() <= config.max_chars);
        assert!(block.contains("[1] content:post/hello · 你好世界"));
        assert!(block.contains("这是一段正文内容"));
        assert_eq!(meta.sources, vec!["content", "notices"]);
        assert_eq!(meta.items.len(), 2);
        assert_eq!(meta.items[0].citation_ref, "content:post/hello");
        assert_eq!(meta.chars, block.chars().count());
        assert!(!meta.truncated);
        assert_eq!(meta.digest, content_sha256_hex(block.as_bytes()));
        // 运行记录只保存引用元信息与片段摘要，不含片段正文。
        let serialized = serde_json::to_string(&meta).unwrap();
        assert!(!serialized.contains("这是一段正文内容"));
        assert!(!serialized.contains("channel stable"));
        assert!(serialized.contains("\"ref\":\"content:post/hello\""));
        assert_eq!(meta.items[0].snippet_sha256.len(), 64);
        assert!(meta.items[0].snippet_chars > 0);

        // 预算不足：截断片段并标记 truncated，且总长仍不超过上限。
        let tight = ContextConfig {
            sources: vec!["content".into(), "notices".into()],
            max_chars: 150,
        };
        let (block, meta) = render_context(&tight, &ordered);
        let block = block.expect("至少应容纳第一条");
        assert!(block.chars().count() <= tight.max_chars);
        assert!(meta.truncated);
        assert!(meta.items.len() < ordered.len());
        assert_eq!(meta.chars, block.chars().count());

        // 无命中候选：不生成上下文块，元信息为空且不标截断。
        let (none, meta) = render_context(&tight, &[]);
        assert!(none.is_none());
        assert!(meta.items.is_empty());
        assert_eq!(meta.chars, 0);
        assert!(!meta.truncated);
    }

    #[test]
    fn interleave_caps_items_and_rotates_sources() {
        let content: Vec<Candidate> = (0..5)
            .map(|i| candidate("content", &format!("content:post/{i}"), "t", "s"))
            .collect();
        let notices: Vec<Candidate> = (0..5)
            .map(|i| candidate("notices", &format!("notice:{i}"), "t", "s"))
            .collect();
        let ordered = interleave(vec![content, notices]);
        assert_eq!(ordered.len(), MAX_CONTEXT_ITEMS);
        assert_eq!(ordered[0].source, "content");
        assert_eq!(ordered[1].source, "notices");
        assert_eq!(ordered[2].citation_ref, "content:post/1");
        assert_eq!(ordered[6].source, "content");
        assert_eq!(ordered[7].source, "notices");
    }
}
