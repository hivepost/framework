//! 统一「块（组件）」契约：类型注册表、节点模型、校验/迁移、服务端渲染与安全降级。
//!
//! - 一套节点模型：`BlockNode { type, schemaVersion, props, children }`；
//! - 核心内置 semantic（正文/页面文档）与 layout（主题 `publicLayout` 外壳）类型；
//! - 旧版扁平语义块（`{"type":"quote","text":"..."}`）按 `schemaVersion = 0` 迁移到当前版本；
//! - 所有渲染函数只输出转义文本，不开放原始 HTML/脚本；
//! - 类型来源字段当前只保留核心来源，插件动态注册留待后续切片。

use crate::public_page::{
    escape_html, render_template_text, validate_public_href, validate_srcset,
    PUBLIC_LAYOUT_MAX_DEPTH, PUBLIC_LAYOUT_MAX_NODES,
};
use serde_json::{Map, Value};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockKind {
    Semantic,
    Layout,
}

/// 类型来源：核心内置或插件清单声明（`blocks[]`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockSource {
    Core,
    Plugin,
}

/// 节点允许出现的上下文：正文/页面文档，或主题 `publicLayout` 外壳树。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockContext {
    Document,
    LayoutShell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildrenRule {
    pub allowed: bool,
    pub min: usize,
    pub max: usize,
    pub allowed_kinds: &'static [BlockKind],
    pub max_depth: usize,
}

pub const NO_CHILDREN: ChildrenRule = ChildrenRule {
    allowed: false,
    min: 0,
    max: 0,
    allowed_kinds: &[],
    max_depth: 0,
};

/// stack 子节点规则：只允许 layout kind，1–16 个子节点，嵌套深度上限 6；
/// 语义块（semantic）不能放进 stack，正文只能通过 `core/layout/page` 槽位进入外壳。
pub const STACK_CHILDREN: ChildrenRule = ChildrenRule {
    allowed: true,
    min: 1,
    max: 16,
    allowed_kinds: &[BlockKind::Layout],
    max_depth: PUBLIC_LAYOUT_MAX_DEPTH,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringFormat {
    Any,
    TemplateText,
    Href,
    Language,
    Srcset,
    ImageAlt,
    Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropSchema {
    String {
        min_chars: usize,
        max_chars: usize,
        allow_newlines: bool,
        format: StringFormat,
    },
    Bool,
    Integer {
        min: i64,
        max: i64,
    },
    Enum {
        values: &'static [&'static str],
    },
    Array {
        min_items: usize,
        max_items: usize,
        item: PropItem,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropItem {
    String {
        min_chars: usize,
        max_chars: usize,
        allow_newlines: bool,
        format: StringFormat,
    },
    Object {
        fields: &'static [PropSpec],
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropDefault {
    Bool(bool),
    Int(i64),
    Str(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropSpec {
    pub name: &'static str,
    pub required: bool,
    pub default: Option<PropDefault>,
    pub schema: PropSchema,
}

#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub from: u32,
    pub to: u32,
    pub apply: fn(&mut Map<String, Value>) -> Result<(), String>,
}

pub type RenderFn = fn(&BlockNode, &BlockRenderContext<'_>) -> String;
pub type FallbackFn = fn(&BlockNode) -> String;
pub type PostValidateFn = fn(&Map<String, Value>, &str) -> Result<(), String>;

#[derive(Debug, Clone)]
pub struct BlockTypeDef {
    pub key: &'static str,
    pub aliases: &'static [&'static str],
    pub kind: BlockKind,
    pub source: BlockSource,
    pub allowed_contexts: &'static [BlockContext],
    pub schema_version: u32,
    pub props: &'static [PropSpec],
    pub children: ChildrenRule,
    pub migrations: &'static [Migration],
    pub render: RenderFn,
    pub fallback: FallbackFn,
    /// 跨字段/结构约束（在 props schema 校验之后执行）。
    pub post_validate: Option<PostValidateFn>,
}

/// 统一节点模型（纯数据）：`type` 为规范命名空间 key（未知类型保留原始 type 供降级）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockNode {
    pub r#type: String,
    pub schema_version: u32,
    pub props: Map<String, Value>,
    pub children: Vec<BlockNode>,
}

impl BlockNode {
    pub fn prop_str(&self, key: &str) -> &str {
        self.props.get(key).and_then(Value::as_str).unwrap_or("")
    }

    pub fn prop_bool(&self, key: &str, default: bool) -> bool {
        self.props
            .get(key)
            .and_then(Value::as_bool)
            .unwrap_or(default)
    }

    pub fn prop_u64(&self, key: &str, default: u64) -> u64 {
        self.props
            .get(key)
            .and_then(Value::as_u64)
            .unwrap_or(default)
    }
}

/// 插件自定义块字段声明（纯文本字段，有界长度）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginBlockField {
    pub name: String,
    pub label: String,
    pub required: bool,
    pub max_chars: usize,
    pub multiline: bool,
}

/// 插件自定义块定义（由已启用插件清单构建；宿主以固定安全模板渲染并转义全部文本）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginBlockDef {
    /// 完整类型 key：`plugin/<pluginId>/<blockId>`。
    pub key: String,
    pub plugin_id: String,
    pub id: String,
    pub title: String,
    pub purpose: String,
    pub fields: Vec<PluginBlockField>,
}

impl PluginBlockDef {
    pub fn source(&self) -> BlockSource {
        BlockSource::Plugin
    }
}

impl BlockRegistry {
    /// 构建含插件自定义块的只读注册表（校验 key 唯一与形状后返回；非法声明 fail-closed）。
    pub fn with_plugin_blocks(plugin_blocks: Vec<PluginBlockDef>) -> Result<Self, String> {
        validate_plugin_block_defs(&plugin_blocks)?;
        Ok(Self {
            types: BLOCK_TYPE_DEFS,
            plugin_blocks,
        })
    }

    pub fn plugin_blocks(&self) -> &[PluginBlockDef] {
        &self.plugin_blocks
    }

    pub fn plugin_block_by_key(&self, key: &str) -> Option<&PluginBlockDef> {
        self.plugin_blocks.iter().find(|def| def.key == key)
    }
}

fn validate_plugin_block_defs(defs: &[PluginBlockDef]) -> Result<(), String> {
    let mut keys = HashSet::new();
    for def in defs {
        let prefix = format!("plugin/{}/", def.plugin_id);
        if !def.key.starts_with(&prefix)
            || def.key.len() <= prefix.len()
            || def.key.len() > 128
            || def.key.chars().any(char::is_control)
        {
            return Err(format!("插件块类型 key 非法：{}", def.key));
        }
        if !keys.insert(def.key.as_str()) {
            return Err(format!("插件块类型 key 重复：{}", def.key));
        }
        if def.title.trim().is_empty() || def.purpose.trim().is_empty() {
            return Err(format!("插件块 {} 缺少标题或用途", def.key));
        }
        if def.fields.is_empty() || def.fields.len() > 8 {
            return Err(format!("插件块 {} 字段数量非法", def.key));
        }
        let mut fields = HashSet::new();
        for field in &def.fields {
            if field.name.is_empty()
                || field.name.len() > 32
                || !field
                    .name
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
                || !field
                    .name
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_lowercase())
            {
                return Err(format!("插件块 {} 字段名非法：{}", def.key, field.name));
            }
            if !fields.insert(field.name.as_str()) {
                return Err(format!("插件块 {} 字段名重复：{}", def.key, field.name));
            }
            if field.label.trim().is_empty() || field.max_chars == 0 || field.max_chars > 2000 {
                return Err(format!("插件块 {} 字段 {} 声明非法", def.key, field.name));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockError {
    pub code: &'static str,
    pub message: String,
}

impl BlockError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for BlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}（{}）", self.message, self.code)
    }
}

pub struct BlockRenderContext<'a> {
    pub registry: &'a BlockRegistry,
    pub page: &'a crate::public_page::PublicPageDocument,
    pub template_vars: &'a [(String, String)],
}

#[derive(Clone)]
pub struct BlockRegistry {
    types: &'static [BlockTypeDef],
    plugin_blocks: Vec<PluginBlockDef>,
}

static MIGRATIONS_V0_V1: &[Migration] = &[Migration {
    from: 0,
    to: 1,
    apply: migrate_v0_to_v1,
}];

fn migrate_v0_to_v1(_props: &mut Map<String, Value>) -> Result<(), String> {
    Ok(())
}

static CARD_FIELDS: &[PropSpec] = &[
    PropSpec {
        name: "title",
        required: true,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 80,
            allow_newlines: false,
            format: StringFormat::Any,
        },
    },
    PropSpec {
        name: "text",
        required: false,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 400,
            allow_newlines: true,
            format: StringFormat::Any,
        },
    },
    PropSpec {
        name: "meta",
        required: false,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 60,
            allow_newlines: false,
            format: StringFormat::Any,
        },
    },
    PropSpec {
        name: "href",
        required: false,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 300,
            allow_newlines: false,
            format: StringFormat::Href,
        },
    },
];

static DEFINITION_FIELDS: &[PropSpec] = &[
    PropSpec {
        name: "term",
        required: true,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 60,
            allow_newlines: false,
            format: StringFormat::Any,
        },
    },
    PropSpec {
        name: "detail",
        required: true,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 300,
            allow_newlines: false,
            format: StringFormat::Any,
        },
    },
];

static LINK_FIELDS: &[PropSpec] = &[
    PropSpec {
        name: "label",
        required: true,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 60,
            allow_newlines: false,
            format: StringFormat::Any,
        },
    },
    PropSpec {
        name: "href",
        required: true,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 300,
            allow_newlines: false,
            format: StringFormat::Href,
        },
    },
];

static IMAGE_PROPS: &[PropSpec] = &[
    PropSpec {
        name: "src",
        required: false,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 300,
            allow_newlines: false,
            format: StringFormat::Href,
        },
    },
    PropSpec {
        name: "sha256",
        required: false,
        default: None,
        schema: PropSchema::String {
            min_chars: 64,
            max_chars: 64,
            allow_newlines: false,
            format: StringFormat::Sha256,
        },
    },
    PropSpec {
        name: "alt",
        required: true,
        default: None,
        schema: PropSchema::String {
            min_chars: 0,
            max_chars: 200,
            allow_newlines: false,
            format: StringFormat::ImageAlt,
        },
    },
    PropSpec {
        name: "caption",
        required: false,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 300,
            allow_newlines: false,
            format: StringFormat::Any,
        },
    },
    PropSpec {
        name: "width",
        required: false,
        default: None,
        schema: PropSchema::Integer {
            min: 1,
            max: 20_000,
        },
    },
    PropSpec {
        name: "height",
        required: false,
        default: None,
        schema: PropSchema::Integer {
            min: 1,
            max: 20_000,
        },
    },
    PropSpec {
        name: "srcset",
        required: false,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 1_000,
            allow_newlines: false,
            format: StringFormat::Srcset,
        },
    },
    PropSpec {
        name: "sizes",
        required: false,
        default: None,
        schema: PropSchema::String {
            min_chars: 1,
            max_chars: 120,
            allow_newlines: false,
            format: StringFormat::Any,
        },
    },
];

static BLOCK_TYPE_DEFS: &[BlockTypeDef] = &[
    BlockTypeDef {
        key: "core/heading",
        aliases: &["heading"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[
            PropSpec {
                name: "text",
                required: true,
                default: None,
                schema: PropSchema::String {
                    min_chars: 1,
                    max_chars: 160,
                    allow_newlines: false,
                    format: StringFormat::Any,
                },
            },
            PropSpec {
                name: "level",
                required: false,
                default: Some(PropDefault::Int(2)),
                schema: PropSchema::Integer { min: 2, max: 3 },
            },
        ],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_heading_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/paragraph",
        aliases: &["paragraph"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[PropSpec {
            name: "text",
            required: true,
            default: None,
            schema: PropSchema::String {
                min_chars: 1,
                max_chars: 2_000,
                allow_newlines: true,
                format: StringFormat::Any,
            },
        }],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_paragraph_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/list",
        aliases: &["list"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[
            PropSpec {
                name: "items",
                required: true,
                default: None,
                schema: PropSchema::Array {
                    min_items: 1,
                    max_items: 50,
                    item: PropItem::String {
                        min_chars: 1,
                        max_chars: 300,
                        allow_newlines: false,
                        format: StringFormat::Any,
                    },
                },
            },
            PropSpec {
                name: "ordered",
                required: false,
                default: Some(PropDefault::Bool(false)),
                schema: PropSchema::Bool,
            },
        ],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_list_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/cards",
        aliases: &["cards"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[PropSpec {
            name: "items",
            required: true,
            default: None,
            schema: PropSchema::Array {
                min_items: 1,
                max_items: 24,
                item: PropItem::Object {
                    fields: CARD_FIELDS,
                },
            },
        }],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_cards_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/note",
        aliases: &["note"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[PropSpec {
            name: "text",
            required: true,
            default: None,
            schema: PropSchema::String {
                min_chars: 1,
                max_chars: 500,
                allow_newlines: true,
                format: StringFormat::Any,
            },
        }],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_note_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/quote",
        aliases: &["quote"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[PropSpec {
            name: "text",
            required: true,
            default: None,
            schema: PropSchema::String {
                min_chars: 1,
                max_chars: 1_000,
                allow_newlines: true,
                format: StringFormat::Any,
            },
        }],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_quote_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/code",
        aliases: &["code"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[
            PropSpec {
                name: "text",
                required: true,
                default: None,
                schema: PropSchema::String {
                    min_chars: 1,
                    max_chars: 8_000,
                    allow_newlines: true,
                    format: StringFormat::Any,
                },
            },
            PropSpec {
                name: "language",
                required: false,
                default: None,
                schema: PropSchema::String {
                    min_chars: 1,
                    max_chars: 20,
                    allow_newlines: false,
                    format: StringFormat::Language,
                },
            },
        ],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_code_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/definitions",
        aliases: &["definitions"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[PropSpec {
            name: "items",
            required: true,
            default: None,
            schema: PropSchema::Array {
                min_items: 1,
                max_items: 24,
                item: PropItem::Object {
                    fields: DEFINITION_FIELDS,
                },
            },
        }],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_definitions_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/links",
        aliases: &["links"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: &[PropSpec {
            name: "items",
            required: true,
            default: None,
            schema: PropSchema::Array {
                min_items: 1,
                max_items: 16,
                item: PropItem::Object {
                    fields: LINK_FIELDS,
                },
            },
        }],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_links_block,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/image",
        aliases: &["image"],
        kind: BlockKind::Semantic,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::Document],
        schema_version: 1,
        props: IMAGE_PROPS,
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_image_block,
        fallback: fallback_plain,
        post_validate: Some(validate_image_props),
    },
    // 布局节点：只在 publicLayout 外壳树中可用（page 仅外壳树，不能作为正文块）。
    // 命名说明：wire 别名 `heading` 在外壳上下文解析为 `core/layout/heading`
    // （级别 1–3、默认 1），在正文上下文解析为 `core/heading`（级别 2–3、默认 2）；
    // 同一上下文内别名必须唯一，跨上下文允许同名别名，由注册表校验与单测保证。
    BlockTypeDef {
        key: "core/layout/stack",
        aliases: &["stack"],
        kind: BlockKind::Layout,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::LayoutShell],
        schema_version: 1,
        props: &[PropSpec {
            name: "gap",
            required: false,
            default: Some(PropDefault::Str("md")),
            schema: PropSchema::Enum {
                values: &["sm", "md", "lg"],
            },
        }],
        children: STACK_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_layout_stack,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/layout/heading",
        aliases: &["heading"],
        kind: BlockKind::Layout,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::LayoutShell],
        schema_version: 1,
        props: &[
            PropSpec {
                name: "text",
                required: true,
                default: None,
                schema: PropSchema::String {
                    min_chars: 1,
                    max_chars: 200,
                    allow_newlines: false,
                    format: StringFormat::TemplateText,
                },
            },
            PropSpec {
                name: "level",
                required: false,
                default: Some(PropDefault::Int(1)),
                schema: PropSchema::Integer { min: 1, max: 3 },
            },
        ],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_layout_heading,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/layout/text",
        aliases: &["text"],
        kind: BlockKind::Layout,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::LayoutShell],
        schema_version: 1,
        props: &[
            PropSpec {
                name: "text",
                required: true,
                default: None,
                schema: PropSchema::String {
                    min_chars: 1,
                    max_chars: 500,
                    allow_newlines: false,
                    format: StringFormat::TemplateText,
                },
            },
            PropSpec {
                name: "tone",
                required: false,
                default: None,
                schema: PropSchema::Enum {
                    values: &["muted", "brand"],
                },
            },
        ],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_layout_text,
        fallback: fallback_plain,
        post_validate: None,
    },
    BlockTypeDef {
        key: "core/layout/page",
        aliases: &["page"],
        kind: BlockKind::Layout,
        source: BlockSource::Core,
        allowed_contexts: &[BlockContext::LayoutShell],
        schema_version: 1,
        props: &[],
        children: NO_CHILDREN,
        migrations: MIGRATIONS_V0_V1,
        render: render_layout_page,
        fallback: fallback_skip,
        post_validate: None,
    },
];

/// 校验注册表不变量：命名空间 key 唯一、别名在同上下文无冲突、来源合法。
pub(crate) fn validate_block_definitions(types: &[BlockTypeDef]) -> Result<(), String> {
    let mut keys = HashSet::new();
    let mut seen: Vec<(BlockContext, &str, &str)> = Vec::new();
    for def in types {
        if def.key.is_empty() || !def.key.contains('/') {
            return Err(format!("块类型 key 必须带命名空间：{}", def.key));
        }
        if !keys.insert(def.key) {
            return Err(format!("块类型 key 重复：{}", def.key));
        }
        if def.source != BlockSource::Core {
            return Err(format!("块类型来源非法：{}", def.key));
        }
        if def.schema_version == 0 {
            return Err(format!("块类型 schemaVersion 不能为 0：{}", def.key));
        }
        if def.allowed_contexts.is_empty() {
            return Err(format!("块类型缺少允许上下文：{}", def.key));
        }
        if def.aliases.is_empty() {
            return Err(format!("块类型缺少 wire 别名：{}", def.key));
        }
        for context in [BlockContext::Document, BlockContext::LayoutShell] {
            if !def.allowed_contexts.contains(&context) {
                continue;
            }
            let mut tokens = vec![def.key];
            tokens.extend_from_slice(def.aliases);
            for token in tokens {
                if token.is_empty() {
                    return Err(format!("块类型别名不能为空：{}", def.key));
                }
                if let Some((_, _, owner)) = seen
                    .iter()
                    .find(|(ctx, seen_token, _)| *ctx == context && *seen_token == token)
                {
                    return Err(format!(
                        "块类型别名冲突（{context:?}）：{token} 同时属于 {owner} 与 {}",
                        def.key
                    ));
                }
                seen.push((context, token, def.key));
            }
        }
    }
    Ok(())
}

impl BlockRegistry {
    /// 内置核心注册表（首次使用时校验 key/别名冲突等不变量）。
    pub fn builtin() -> &'static BlockRegistry {
        static REGISTRY: std::sync::OnceLock<BlockRegistry> = std::sync::OnceLock::new();
        REGISTRY.get_or_init(|| {
            validate_block_definitions(BLOCK_TYPE_DEFS).expect("内置块注册表必须合法");
            BlockRegistry {
                types: BLOCK_TYPE_DEFS,
                plugin_blocks: Vec::new(),
            }
        })
    }

    pub fn definitions(&self) -> &'static [BlockTypeDef] {
        self.types
    }

    pub fn definition_by_key(&self, key: &str) -> Option<&'static BlockTypeDef> {
        self.types.iter().find(|def| def.key == key)
    }

    /// 在指定上下文中解析 wire type（key 或旧别名）。
    pub fn resolve_in_context(
        &self,
        context: BlockContext,
        raw_type: &str,
    ) -> Option<&'static BlockTypeDef> {
        self.types.iter().find(|def| {
            def.allowed_contexts.contains(&context)
                && (def.key == raw_type || def.aliases.contains(&raw_type))
        })
    }

    fn resolve_or_error(
        &self,
        context: BlockContext,
        raw_type: &str,
    ) -> Result<&'static BlockTypeDef, BlockError> {
        if let Some(def) = self.resolve_in_context(context, raw_type) {
            return Ok(def);
        }
        let exists_elsewhere = self
            .types
            .iter()
            .any(|def| def.key == raw_type || def.aliases.contains(&raw_type));
        if exists_elsewhere {
            Err(BlockError::new(
                "block.context",
                format!("块类型 {raw_type} 不允许出现在当前上下文"),
            ))
        } else {
            Err(BlockError::new(
                "block.unknown-type",
                format!("未知块类型：{raw_type}"),
            ))
        }
    }

    /// 规范化节点转为控制台/持久化使用的扁平 wire 形状（类型别名 + 平铺 props + schemaVersion）。
    pub fn node_to_wire_json(&self, node: &BlockNode) -> Value {
        let type_name = self
            .plugin_block_by_key(&node.r#type)
            .map(|def| def.key.clone())
            .or_else(|| {
                self.definition_by_key(&node.r#type)
                    .and_then(|def| def.aliases.first().copied())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| node.r#type.clone());
        let mut obj = Map::new();
        obj.insert("type".into(), Value::String(type_name));
        obj.insert("schemaVersion".into(), Value::from(node.schema_version));
        for (key, value) in &node.props {
            obj.insert(key.clone(), value.clone());
        }
        if !node.children.is_empty() {
            obj.insert(
                "children".into(),
                Value::Array(
                    node.children
                        .iter()
                        .map(|child| self.node_to_wire_json(child))
                        .collect(),
                ),
            );
        }
        Value::Object(obj)
    }

    /// 严格解析单个块（fail-closed）：未知类型、非法 props、子节点违规、版本超前均拒绝。
    pub fn parse_node(
        &self,
        context: BlockContext,
        value: &Value,
        label: &str,
    ) -> Result<BlockNode, BlockError> {
        let mut count = 0usize;
        self.parse_node_inner(context, value, label, 0, &mut count)
    }

    /// 内容写入校验入口：返回规范化节点或错误。
    pub fn validate_node(
        &self,
        context: BlockContext,
        value: &Value,
    ) -> Result<BlockNode, BlockError> {
        self.parse_node(context, value, "块")
    }

    /// 宽松解析（仅用于已落库内容读取）：未知类型/超前版本/迁移缺失降级保留，非法 props 仍 fail-closed。
    pub fn parse_node_lenient(
        &self,
        context: BlockContext,
        value: &Value,
        label: &str,
    ) -> Result<BlockNode, BlockError> {
        let mut count = 0usize;
        self.parse_node_lenient_inner(context, value, label, 0, &mut count)
    }

    /// 统一渲染入口：按上下文解析定义并分派；缺失类型/超前版本走安全降级，绝不 panic。
    pub fn render_node(
        &self,
        context: BlockContext,
        node: &BlockNode,
        render_ctx: &BlockRenderContext<'_>,
    ) -> String {
        if let Some(def) = self.plugin_block_by_key(&node.r#type) {
            if context != BlockContext::Document {
                return fallback_skip(node);
            }
            if node.schema_version > 1 {
                return fallback_plain(node);
            }
            return render_plugin_block(node, def);
        }
        let Some(def) = self.resolve_in_context(context, &node.r#type) else {
            return fallback_plain(node);
        };
        if node.schema_version > def.schema_version {
            return (def.fallback)(node);
        }
        (def.render)(node, render_ctx)
    }

    fn parse_plugin_node(
        &self,
        context: BlockContext,
        def: &PluginBlockDef,
        obj: &Map<String, Value>,
        label: &str,
    ) -> Result<BlockNode, BlockError> {
        if context != BlockContext::Document {
            return Err(BlockError::new(
                "block.context",
                format!("插件块 {} 只允许在正文/页面文档上下文中使用", def.key),
            ));
        }
        if obj.contains_key("children") {
            return Err(BlockError::new(
                "block.children",
                format!("{label} 插件块不允许包含 children"),
            ));
        }
        let has_node_shape = obj.contains_key("props");
        let mut props_raw = Map::new();
        if has_node_shape {
            for key in obj.keys() {
                if !matches!(key.as_str(), "type" | "schemaVersion" | "props") {
                    return Err(BlockError::new(
                        "block.shape",
                        format!("{label} 含未知字段：{key}"),
                    ));
                }
            }
            if let Some(props) = obj.get("props") {
                let Some(map) = props.as_object() else {
                    return Err(BlockError::new(
                        "block.shape",
                        format!("{label}.props 必须是对象"),
                    ));
                };
                props_raw = map.clone();
            }
        } else {
            for (key, item) in obj {
                if matches!(key.as_str(), "type" | "schemaVersion") {
                    continue;
                }
                props_raw.insert(key.clone(), item.clone());
            }
        }
        let declared_version = match obj.get("schemaVersion") {
            None => 0u32,
            Some(value) => {
                let number = value.as_u64().ok_or_else(|| {
                    BlockError::new(
                        "block.shape",
                        format!("{label}.schemaVersion 必须是非负整数"),
                    )
                })?;
                u32::try_from(number).map_err(|_| {
                    BlockError::new("block.shape", format!("{label}.schemaVersion 超出范围"))
                })?
            }
        };
        if declared_version > 1 {
            return Err(BlockError::new(
                "block.version-ahead",
                format!("{label} 版本 {declared_version} 高于当前支持的 1"),
            ));
        }
        if declared_version < 1 {
            return Err(BlockError::new(
                "block.migration",
                format!("{label} 插件块缺少 schemaVersion 1"),
            ));
        }
        for key in props_raw.keys() {
            if !def.fields.iter().any(|field| field.name == *key) {
                return Err(BlockError::new(
                    "block.props",
                    format!("{label} 含未声明字段：{key}"),
                ));
            }
        }
        let mut props = Map::new();
        for field in &def.fields {
            let field_label = format!("{label}.{}", field.name);
            match props_raw.get(&field.name) {
                Some(Value::String(raw)) => {
                    let trimmed = raw.trim();
                    if trimmed.chars().any(|ch| {
                        ch.is_control() && !(field.multiline && matches!(ch, '\n' | '\t'))
                    }) {
                        return Err(prop_error(&field_label, "不能包含控制字符"));
                    }
                    let count = trimmed.chars().count();
                    if count > field.max_chars {
                        return Err(prop_error(
                            &field_label,
                            format!("长度不能超过 {} 字符", field.max_chars),
                        ));
                    }
                    if count == 0 {
                        if field.required {
                            return Err(prop_error(&field_label, "不能为空"));
                        }
                        continue;
                    }
                    props.insert(field.name.clone(), Value::String(trimmed.to_string()));
                }
                Some(_) => {
                    return Err(prop_error(&field_label, "必须是字符串"));
                }
                None => {
                    if field.required {
                        return Err(prop_error(&field_label, "缺少必填字段"));
                    }
                }
            }
        }
        Ok(BlockNode {
            r#type: def.key.clone(),
            schema_version: 1,
            props,
            children: Vec::new(),
        })
    }

    fn parse_node_inner(
        &self,
        context: BlockContext,
        value: &Value,
        label: &str,
        depth: usize,
        count: &mut usize,
    ) -> Result<BlockNode, BlockError> {
        if context == BlockContext::LayoutShell {
            if depth > PUBLIC_LAYOUT_MAX_DEPTH {
                return Err(BlockError::new(
                    "block.depth",
                    format!("{label} 嵌套超过 {PUBLIC_LAYOUT_MAX_DEPTH} 层"),
                ));
            }
            *count += 1;
            if *count > PUBLIC_LAYOUT_MAX_NODES {
                return Err(BlockError::new(
                    "block.limit",
                    format!("块节点数超过 {PUBLIC_LAYOUT_MAX_NODES}"),
                ));
            }
        }
        let Some(obj) = value.as_object() else {
            return Err(BlockError::new(
                "block.shape",
                format!("{label} 必须是对象"),
            ));
        };
        let Some(raw_type) = obj
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            return Err(BlockError::new("block.shape", format!("{label} 缺少 type")));
        };
        if let Some(plugin_def) = self.plugin_block_by_key(raw_type) {
            return self.parse_plugin_node(context, plugin_def, obj, label);
        }
        if raw_type.starts_with("plugin/") {
            return Err(BlockError::new(
                "block.unknown-type",
                format!("未知块类型：{raw_type}"),
            ));
        }
        let def = self.resolve_or_error(context, raw_type)?;
        let declared_version = match obj.get("schemaVersion") {
            None => 0u32,
            Some(value) => {
                let number = value.as_u64().ok_or_else(|| {
                    BlockError::new(
                        "block.shape",
                        format!("{label}.schemaVersion 必须是非负整数"),
                    )
                })?;
                u32::try_from(number).map_err(|_| {
                    BlockError::new("block.shape", format!("{label}.schemaVersion 超出范围"))
                })?
            }
        };
        let has_node_shape = obj.contains_key("props") || obj.contains_key("children");
        let mut props_raw = Map::new();
        if has_node_shape {
            for key in obj.keys() {
                if !matches!(
                    key.as_str(),
                    "type" | "schemaVersion" | "props" | "children"
                ) {
                    return Err(BlockError::new(
                        "block.shape",
                        format!("{label} 含未知字段：{key}"),
                    ));
                }
            }
            if let Some(props) = obj.get("props") {
                let Some(map) = props.as_object() else {
                    return Err(BlockError::new(
                        "block.shape",
                        format!("{label}.props 必须是对象"),
                    ));
                };
                props_raw = map.clone();
            }
        } else {
            for (key, item) in obj {
                if matches!(key.as_str(), "type" | "schemaVersion") {
                    continue;
                }
                props_raw.insert(key.clone(), item.clone());
            }
        }
        if declared_version > def.schema_version {
            return Err(BlockError::new(
                "block.version-ahead",
                format!(
                    "{label} 版本 {} 高于当前支持的 {}",
                    declared_version, def.schema_version
                ),
            ));
        }
        let mut version = declared_version;
        while version < def.schema_version {
            let Some(step) = def.migrations.iter().find(|step| {
                step.from == version && step.to > version && step.to <= def.schema_version
            }) else {
                return Err(BlockError::new(
                    "block.migration",
                    format!("{label} 缺少从版本 {version} 开始的迁移路径"),
                ));
            };
            (step.apply)(&mut props_raw).map_err(|message| {
                BlockError::new(
                    "block.migration",
                    format!("{label} 版本 {version}→{} 迁移失败：{message}", step.to),
                )
            })?;
            version = step.to;
        }
        let props = validate_props_fields(def.props, &props_raw, label)?;
        if let Some(post_validate) = def.post_validate {
            post_validate(&props, label)
                .map_err(|message| BlockError::new("block.props", format!("{label}：{message}")))?;
        }
        let children = if !def.children.allowed {
            if obj.contains_key("children") {
                return Err(BlockError::new(
                    "block.children",
                    format!("{label} 类型不允许包含 children"),
                ));
            }
            Vec::new()
        } else {
            let Some(children_value) = obj.get("children") else {
                return Err(BlockError::new(
                    "block.children",
                    format!("{label} 缺少 children"),
                ));
            };
            let Some(items) = children_value.as_array() else {
                return Err(BlockError::new(
                    "block.children",
                    format!("{label}.children 必须是数组"),
                ));
            };
            let rule = def.children;
            if items.len() < rule.min || items.len() > rule.max {
                return Err(BlockError::new(
                    "block.children",
                    format!("{label}.children 数量需在 {}–{} 之间", rule.min, rule.max),
                ));
            }
            if depth + 1 > rule.max_depth {
                return Err(BlockError::new(
                    "block.depth",
                    format!("{label} 嵌套超过 {} 层", rule.max_depth),
                ));
            }
            let mut children = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let child_label = format!("{label}.children[{index}]");
                let child = self.parse_node_inner(context, item, &child_label, depth + 1, count)?;
                let Some(child_def) = self.definition_by_key(&child.r#type) else {
                    return Err(BlockError::new(
                        "block.children",
                        format!("{child_label} 子节点定义缺失"),
                    ));
                };
                if !rule.allowed_kinds.contains(&child_def.kind) {
                    return Err(BlockError::new(
                        "block.children",
                        format!(
                            "{child_label} 类型 {}（{:?}）不允许作为子节点",
                            child_def.key, child_def.kind
                        ),
                    ));
                }
                children.push(child);
            }
            children
        };
        Ok(BlockNode {
            r#type: def.key.to_string(),
            schema_version: def.schema_version,
            props,
            children,
        })
    }

    fn parse_node_lenient_inner(
        &self,
        context: BlockContext,
        value: &Value,
        label: &str,
        depth: usize,
        count: &mut usize,
    ) -> Result<BlockNode, BlockError> {
        match self.parse_node_inner(context, value, label, depth, count) {
            Ok(node) => Ok(node),
            Err(error)
                if matches!(
                    error.code,
                    "block.unknown-type" | "block.version-ahead" | "block.migration"
                ) =>
            {
                Ok(degraded_node(value))
            }
            Err(error) => Err(error),
        }
    }
}

fn degraded_node(value: &Value) -> BlockNode {
    let Some(obj) = value.as_object() else {
        return BlockNode {
            r#type: "unknown".into(),
            schema_version: 0,
            props: Map::new(),
            children: Vec::new(),
        };
    };
    let raw_type = obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let schema_version = obj
        .get("schemaVersion")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0);
    let has_node_shape = obj.contains_key("props") || obj.contains_key("children");
    let props = if has_node_shape {
        obj.get("props")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    } else {
        let mut map = Map::new();
        for (key, item) in obj {
            if !matches!(key.as_str(), "type" | "schemaVersion") {
                map.insert(key.clone(), item.clone());
            }
        }
        map
    };
    let children = obj
        .get("children")
        .and_then(Value::as_array)
        .map(|items| items.iter().map(degraded_node).collect())
        .unwrap_or_default();
    BlockNode {
        r#type: raw_type,
        schema_version,
        props,
        children,
    }
}

fn prop_error(label: &str, message: impl Into<String>) -> BlockError {
    BlockError::new("block.props", format!("{label}：{}", message.into()))
}

fn clean_prop_text(
    raw: &str,
    label: &str,
    min_chars: usize,
    max_chars: usize,
    allow_newlines: bool,
) -> Result<String, BlockError> {
    let trimmed = raw.trim();
    if trimmed
        .chars()
        .any(|ch| ch.is_control() && !(allow_newlines && matches!(ch, '\n' | '\t')))
    {
        return Err(prop_error(label, "不能包含控制字符"));
    }
    let count = trimmed.chars().count();
    if count < min_chars || count > max_chars {
        return Err(prop_error(
            label,
            format!("长度需在 {min_chars}–{max_chars} 字符之间"),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_string_schema(
    raw: &str,
    label: &str,
    min_chars: usize,
    max_chars: usize,
    allow_newlines: bool,
    format: StringFormat,
) -> Result<String, BlockError> {
    match format {
        StringFormat::TemplateText => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > max_chars
                || trimmed.chars().any(char::is_control)
            {
                return Err(prop_error(
                    label,
                    format!("需为 1–{max_chars} 字符且不含控制字符"),
                ));
            }
            Ok(raw.to_string())
        }
        StringFormat::ImageAlt => {
            let trimmed = raw.trim();
            if trimmed.chars().count() > max_chars || trimmed.chars().any(char::is_control) {
                return Err(prop_error(
                    label,
                    format!("最多 {max_chars} 字符且不能包含控制字符"),
                ));
            }
            if trimmed.is_empty() && min_chars > 0 {
                return Err(prop_error(label, "不能为空"));
            }
            Ok(trimmed.to_string())
        }
        StringFormat::Language => {
            let trimmed = raw.trim();
            let valid = !trimmed.is_empty()
                && trimmed.chars().count() <= max_chars
                && trimmed.chars().all(|ch| {
                    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '#' | '_' | '.')
                });
            if !valid {
                return Err(prop_error(
                    label,
                    format!("只能是 1–{max_chars} 位字母、数字或 + - # _ ."),
                ));
            }
            Ok(trimmed.to_string())
        }
        StringFormat::Srcset => {
            validate_srcset(raw, label).map_err(|message| prop_error(label, message))
        }
        StringFormat::Href => {
            validate_public_href(raw).map_err(|message| prop_error(label, message))
        }
        StringFormat::Sha256 => {
            let trimmed = raw.trim();
            if trimmed.len() != 64
                || !trimmed
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(prop_error(label, "必须是 64 位小写十六进制 SHA-256"));
            }
            Ok(trimmed.to_string())
        }
        StringFormat::Any => clean_prop_text(raw, label, min_chars, max_chars, allow_newlines),
    }
}

fn validate_prop_value(
    schema: PropSchema,
    value: &Value,
    label: &str,
) -> Result<Value, BlockError> {
    match schema {
        PropSchema::String {
            min_chars,
            max_chars,
            allow_newlines,
            format,
        } => {
            let Some(raw) = value.as_str() else {
                return Err(prop_error(label, "必须是字符串"));
            };
            validate_string_schema(raw, label, min_chars, max_chars, allow_newlines, format)
                .map(Value::String)
        }
        PropSchema::Bool => {
            let Some(flag) = value.as_bool() else {
                return Err(prop_error(label, "必须是布尔值"));
            };
            Ok(Value::Bool(flag))
        }
        PropSchema::Integer { min, max } => {
            let Some(number) = value.as_i64() else {
                return Err(prop_error(label, "必须是整数"));
            };
            if number < min || number > max {
                return Err(prop_error(label, format!("需在 {min}–{max} 之间")));
            }
            Ok(Value::from(number))
        }
        PropSchema::Enum { values } => {
            let Some(raw) = value.as_str() else {
                return Err(prop_error(label, "必须是字符串"));
            };
            if !values.contains(&raw) {
                return Err(prop_error(label, format!("只能是 {}", values.join(" / "))));
            }
            Ok(Value::String(raw.to_string()))
        }
        PropSchema::Array {
            min_items,
            max_items,
            item,
        } => {
            let Some(items) = value.as_array() else {
                return Err(prop_error(label, "必须是数组"));
            };
            if items.len() < min_items || items.len() > max_items {
                return Err(prop_error(
                    label,
                    format!("数量需在 {min_items}–{max_items} 之间"),
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for (index, entry) in items.iter().enumerate() {
                let item_label = format!("{label}[{index}]");
                match item {
                    PropItem::String {
                        min_chars,
                        max_chars,
                        allow_newlines,
                        format,
                    } => {
                        let Some(raw) = entry.as_str() else {
                            return Err(prop_error(&item_label, "必须是字符串"));
                        };
                        let text = validate_string_schema(
                            raw,
                            &item_label,
                            min_chars,
                            max_chars,
                            allow_newlines,
                            format,
                        )?;
                        out.push(Value::String(text));
                    }
                    PropItem::Object { fields } => {
                        let Some(obj) = entry.as_object() else {
                            return Err(prop_error(&item_label, "必须是对象"));
                        };
                        let normalized = validate_props_fields(fields, obj, &item_label)?;
                        out.push(Value::Object(normalized));
                    }
                }
            }
            Ok(Value::Array(out))
        }
    }
}

fn validate_props_fields(
    fields: &'static [PropSpec],
    raw: &Map<String, Value>,
    label: &str,
) -> Result<Map<String, Value>, BlockError> {
    for key in raw.keys() {
        if !fields.iter().any(|spec| spec.name == key) {
            return Err(BlockError::new(
                "block.props",
                format!("{label} 含未知字段：{key}"),
            ));
        }
    }
    let mut out = Map::new();
    for spec in fields {
        let field_label = format!("{label}.{}", spec.name);
        match raw.get(spec.name) {
            Some(value) => {
                let normalized = validate_prop_value(spec.schema, value, &field_label)?;
                out.insert(spec.name.to_string(), normalized);
            }
            None => {
                if let Some(default) = spec.default {
                    let value = match default {
                        PropDefault::Bool(flag) => Value::Bool(flag),
                        PropDefault::Int(number) => Value::from(number),
                        PropDefault::Str(text) => Value::String(text.to_string()),
                    };
                    out.insert(spec.name.to_string(), value);
                } else if spec.required {
                    return Err(BlockError::new(
                        "block.props",
                        format!("{label} 缺少 {}", spec.name),
                    ));
                }
            }
        }
    }
    Ok(out)
}

pub(crate) fn node_to_json(node: &BlockNode, registry: &BlockRegistry) -> Value {
    let type_name = registry
        .definition_by_key(&node.r#type)
        .and_then(|def| def.aliases.first().copied())
        .unwrap_or(node.r#type.as_str());
    let mut obj = Map::new();
    obj.insert("type".into(), Value::String(type_name.to_string()));
    obj.insert("schemaVersion".into(), Value::from(node.schema_version));
    if !node.props.is_empty() {
        obj.insert("props".into(), Value::Object(node.props.clone()));
    }
    if !node.children.is_empty() {
        obj.insert(
            "children".into(),
            Value::Array(
                node.children
                    .iter()
                    .map(|child| node_to_json(child, registry))
                    .collect(),
            ),
        );
    }
    Value::Object(obj)
}

fn validate_image_props(props: &Map<String, Value>, label: &str) -> Result<(), String> {
    if props.contains_key("src") || props.contains_key("sha256") {
        Ok(())
    } else {
        Err(format!("{label} 缺少 src 或 sha256"))
    }
}

// ───────────────────────── 内置渲染器（HTML 输出与旧版逐字节一致） ─────────────────────────

fn map_str<'a>(obj: &'a Map<String, Value>, key: &str) -> &'a str {
    obj.get(key).and_then(Value::as_str).unwrap_or("")
}

fn prop_items(node: &BlockNode) -> &[Value] {
    node.props
        .get("items")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn render_heading_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    let level = match node.prop_u64("level", 2) {
        3 => 3,
        _ => 2,
    };
    format!(
        "<h{level} class=\"hp-block-heading\">{}</h{level}>",
        escape_html(node.prop_str("text"))
    )
}

fn render_paragraph_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    format!(
        "<p class=\"hp-paragraph\">{}</p>",
        escape_html(node.prop_str("text"))
    )
}

fn render_list_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    let tag = if node.prop_bool("ordered", false) {
        "ol"
    } else {
        "ul"
    };
    let mut out = format!("<{tag} class=\"hp-list\">");
    for item in prop_items(node) {
        out.push_str(&format!(
            "<li>{}</li>",
            escape_html(item.as_str().unwrap_or(""))
        ));
    }
    out.push_str(&format!("</{tag}>"));
    out
}

fn render_cards_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    let mut out = String::from("<div class=\"hp-cards\">");
    for item in prop_items(node) {
        let Some(card) = item.as_object() else {
            continue;
        };
        out.push_str("<article class=\"hp-card\">");
        if let Some(meta) = card.get("meta").and_then(Value::as_str) {
            out.push_str(&format!(
                "<span class=\"hp-card-meta\">{}</span>",
                escape_html(meta)
            ));
        }
        let title = escape_html(map_str(card, "title"));
        match card.get("href").and_then(Value::as_str) {
            Some(href) => out.push_str(&format!(
                "<h3 class=\"hp-card-title\"><a class=\"hp-card-link\" href=\"{}\">{}</a></h3>",
                escape_html(href),
                title
            )),
            None => out.push_str(&format!("<h3 class=\"hp-card-title\">{}</h3>", title)),
        }
        if let Some(text) = card.get("text").and_then(Value::as_str) {
            out.push_str(&format!(
                "<p class=\"hp-card-text\">{}</p>",
                escape_html(text)
            ));
        }
        out.push_str("</article>");
    }
    out.push_str("</div>");
    out
}

fn render_note_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    format!(
        "<aside class=\"hp-note\">{}</aside>",
        escape_html(node.prop_str("text"))
    )
}

fn render_quote_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    format!(
        "<blockquote class=\"hp-quote\"><p>{}</p></blockquote>",
        escape_html(node.prop_str("text"))
    )
}

fn render_code_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    let mut out = String::from("<pre class=\"hp-code\"><code");
    if let Some(language) = node.props.get("language").and_then(Value::as_str) {
        out.push_str(&format!(" data-lang=\"{}\"", escape_html(language)));
    }
    out.push_str(&format!(
        ">{}</code></pre>",
        escape_html(node.prop_str("text"))
    ));
    out
}

fn render_definitions_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    let mut out = String::from("<dl class=\"hp-definitions\">");
    for item in prop_items(node) {
        let Some(entry) = item.as_object() else {
            continue;
        };
        out.push_str(&format!(
            "<div class=\"hp-definition\"><dt>{}</dt><dd>{}</dd></div>",
            escape_html(map_str(entry, "term")),
            escape_html(map_str(entry, "detail"))
        ));
    }
    out.push_str("</dl>");
    out
}

fn render_links_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    let mut out = String::from("<nav class=\"hp-links\" aria-label=\"页面导航\">");
    for item in prop_items(node) {
        let Some(entry) = item.as_object() else {
            continue;
        };
        out.push_str(&format!(
            "<a class=\"hp-link\" href=\"{}\">{}</a>",
            escape_html(map_str(entry, "href")),
            escape_html(map_str(entry, "label"))
        ));
    }
    out.push_str("</nav>");
    out
}

fn render_image_block(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
    let mut out = String::from("<figure class=\"hp-figure\"><img class=\"hp-image\" src=\"");
    if node.props.get("src").is_some() {
        out.push_str(&escape_html(node.prop_str("src")));
    } else {
        out.push_str(&escape_html(&format!("/media/{}", node.prop_str("sha256"))));
    }
    out.push_str("\" alt=\"");
    out.push_str(&escape_html(node.prop_str("alt")));
    out.push('"');
    if let Some(width) = node.props.get("width").and_then(Value::as_u64) {
        out.push_str(&format!(" width=\"{width}\""));
    }
    if let Some(height) = node.props.get("height").and_then(Value::as_u64) {
        out.push_str(&format!(" height=\"{height}\""));
    }
    if let Some(srcset) = node.props.get("srcset").and_then(Value::as_str) {
        out.push_str(&format!(" srcset=\"{}\"", escape_html(srcset)));
    }
    if let Some(sizes) = node.props.get("sizes").and_then(Value::as_str) {
        out.push_str(&format!(" sizes=\"{}\"", escape_html(sizes)));
    }
    out.push_str(" loading=\"lazy\" decoding=\"async\">");
    if let Some(caption) = node.props.get("caption").and_then(Value::as_str) {
        out.push_str(&format!(
            "<figcaption class=\"hp-caption\">{}</figcaption>",
            escape_html(caption)
        ));
    }
    out.push_str("</figure>");
    out
}

fn render_layout_stack(node: &BlockNode, ctx: &BlockRenderContext<'_>) -> String {
    let gap = match node.prop_str("gap") {
        "sm" => "sm",
        "lg" => "lg",
        _ => "md",
    };
    let inner: String = node
        .children
        .iter()
        .map(|child| {
            ctx.registry
                .render_node(BlockContext::LayoutShell, child, ctx)
        })
        .collect();
    format!("<div class=\"hp-stack hp-gap-{gap}\">{inner}</div>")
}

fn render_layout_heading(node: &BlockNode, ctx: &BlockRenderContext<'_>) -> String {
    let level = match node.prop_u64("level", 1) {
        2 => 2,
        3 => 3,
        _ => 1,
    };
    let content = render_template_text(node.prop_str("text"), ctx.template_vars);
    format!("<h{level} class=\"hp-heading\">{content}</h{level}>")
}

fn render_layout_text(node: &BlockNode, ctx: &BlockRenderContext<'_>) -> String {
    let content = render_template_text(node.prop_str("text"), ctx.template_vars);
    let class = match node.prop_str("tone") {
        "muted" => "hp-text hp-text-muted",
        "brand" => "hp-text hp-text-brand",
        _ => "hp-text",
    };
    format!("<p class=\"{class}\">{content}</p>")
}

fn render_layout_page(node: &BlockNode, ctx: &BlockRenderContext<'_>) -> String {
    let _ = node;
    crate::public_page::render_page_document(ctx.page, ctx.registry)
}

fn render_plugin_block(node: &BlockNode, def: &PluginBlockDef) -> String {
    let mut out = format!(
        "<section class=\"hp-plugin-block\" data-block=\"{}\">",
        escape_html(&def.key)
    );
    for field in &def.fields {
        let Some(value) = node.props.get(&field.name).and_then(Value::as_str) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "<p class=\"hp-plugin-field\"><span class=\"hp-plugin-field-label\">{}</span><span class=\"hp-plugin-field-value\">{}</span></p>",
            escape_html(field.label.trim()),
            escape_html(value)
        ));
    }
    out.push_str("</section>");
    out
}

// ───────────────────────── 安全降级渲染 ─────────────────────────

fn fallback_skip(_node: &BlockNode) -> String {
    String::new()
}

/// 降级策略：只输出转义后的纯文本（text/title 或 items 中的文本字段），无文本则跳过。
fn fallback_plain(node: &BlockNode) -> String {
    let mut parts: Vec<String> = Vec::new();
    for key in ["text", "title", "label", "term", "detail"] {
        if let Some(text) = node.props.get(key).and_then(Value::as_str) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
                break;
            }
        }
    }
    if parts.is_empty() {
        if let Some(items) = node.props.get("items").and_then(Value::as_array) {
            for item in items {
                if let Some(text) = item.as_str() {
                    if !text.trim().is_empty() {
                        parts.push(text.trim().to_string());
                    }
                } else if let Some(obj) = item.as_object() {
                    for key in ["title", "label", "term", "text", "detail"] {
                        if let Some(text) = obj.get(key).and_then(Value::as_str) {
                            if !text.trim().is_empty() {
                                parts.push(text.trim().to_string());
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    if parts.is_empty() {
        return String::new();
    }
    format!(
        "<p class=\"hp-block-fallback\">{}</p>",
        escape_html(&parts.join(" · "))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_page::{
        render_public_page, PublicLayout, PublicPageDocument, PublicRenderContext,
    };
    use serde_json::json;

    fn parse_doc(blocks: Value) -> Result<PublicPageDocument, String> {
        PublicPageDocument::parse(&json!({ "title": "标题", "blocks": blocks }))
    }

    #[test]
    fn registry_definitions_are_namespaced_unique_and_context_aware() {
        let registry = BlockRegistry::builtin();
        assert!(validate_block_definitions(registry.definitions()).is_ok());
        assert_eq!(registry.definitions().len(), 14);
        for def in registry.definitions() {
            assert!(def.key.starts_with("core/"), "{}", def.key);
            assert_eq!(def.source, BlockSource::Core);
            assert_eq!(def.schema_version, 1);
            assert!(!def.migrations.is_empty());
        }
        let doc_heading = registry
            .resolve_in_context(BlockContext::Document, "heading")
            .unwrap();
        assert_eq!(doc_heading.key, "core/heading");
        assert_eq!(doc_heading.kind, BlockKind::Semantic);
        let layout_heading = registry
            .resolve_in_context(BlockContext::LayoutShell, "heading")
            .unwrap();
        assert_eq!(layout_heading.key, "core/layout/heading");
        assert_eq!(layout_heading.kind, BlockKind::Layout);
        // page 仅在 publicLayout 外壳树；语义块不能进入 layout 上下文。
        assert!(registry
            .resolve_in_context(BlockContext::LayoutShell, "page")
            .is_some());
        assert!(registry
            .resolve_in_context(BlockContext::Document, "page")
            .is_none());
        assert!(registry
            .resolve_in_context(BlockContext::LayoutShell, "paragraph")
            .is_none());
        assert!(registry
            .resolve_in_context(BlockContext::Document, "stack")
            .is_none());

        // 同上下文别名冲突必须被注册表校验拒绝。
        fn noop_render(_node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
            String::new()
        }
        fn noop_fallback(_node: &BlockNode) -> String {
            String::new()
        }
        let conflict = [
            BlockTypeDef {
                key: "test/one",
                aliases: &["same"],
                kind: BlockKind::Semantic,
                source: BlockSource::Core,
                allowed_contexts: &[BlockContext::Document],
                schema_version: 1,
                props: &[],
                children: NO_CHILDREN,
                migrations: MIGRATIONS_V0_V1,
                render: noop_render,
                fallback: noop_fallback,
                post_validate: None,
            },
            BlockTypeDef {
                key: "test/two",
                aliases: &["same"],
                kind: BlockKind::Semantic,
                source: BlockSource::Core,
                allowed_contexts: &[BlockContext::Document],
                schema_version: 1,
                props: &[],
                children: NO_CHILDREN,
                migrations: MIGRATIONS_V0_V1,
                render: noop_render,
                fallback: noop_fallback,
                post_validate: None,
            },
        ];
        let err = validate_block_definitions(&conflict).unwrap_err();
        assert!(err.contains("别名冲突"), "{err}");
        // 不同上下文复用别名是允许的（语义 heading 与布局 heading）。
        let separate = [
            BlockTypeDef {
                key: "test/doc-heading",
                aliases: &["heading"],
                kind: BlockKind::Semantic,
                source: BlockSource::Core,
                allowed_contexts: &[BlockContext::Document],
                schema_version: 1,
                props: &[],
                children: NO_CHILDREN,
                migrations: MIGRATIONS_V0_V1,
                render: noop_render,
                fallback: noop_fallback,
                post_validate: None,
            },
            BlockTypeDef {
                key: "test/layout-heading",
                aliases: &["heading"],
                kind: BlockKind::Layout,
                source: BlockSource::Core,
                allowed_contexts: &[BlockContext::LayoutShell],
                schema_version: 1,
                props: &[],
                children: NO_CHILDREN,
                migrations: MIGRATIONS_V0_V1,
                render: noop_render,
                fallback: noop_fallback,
                post_validate: None,
            },
        ];
        assert!(validate_block_definitions(&separate).is_ok());
    }

    #[test]
    fn legacy_flat_nodes_migrate_and_versioned_nodes_validate() {
        let registry = BlockRegistry::builtin();
        let legacy = registry
            .parse_node(
                BlockContext::Document,
                &json!({ "type": "quote", "text": "旧引用" }),
                "blocks[0]",
            )
            .unwrap();
        assert_eq!(legacy.r#type, "core/quote");
        assert_eq!(legacy.schema_version, 1);
        assert_eq!(legacy.prop_str("text"), "旧引用");
        assert!(legacy.children.is_empty());

        // 显式 schemaVersion=1 的规范节点与扁平旧节点归一化后一致。
        let versioned = registry
            .parse_node(
                BlockContext::Document,
                &json!({
                    "type": "core/quote",
                    "schemaVersion": 1,
                    "props": { "text": "旧引用" }
                }),
                "blocks[0]",
            )
            .unwrap();
        assert_eq!(legacy, versioned);

        // 写入路径落盘的扁平块（含 schemaVersion）也能往返解析。
        let persisted = registry
            .parse_node(
                BlockContext::Document,
                &json!({ "type": "paragraph", "schemaVersion": 1, "text": "落盘正文" }),
                "blocks[0]",
            )
            .unwrap();
        assert_eq!(persisted.r#type, "core/paragraph");
        assert_eq!(persisted.schema_version, 1);

        // 缺失版本默认 0 并迁移；heading 默认 level 补齐。
        let heading = registry
            .parse_node(
                BlockContext::Document,
                &json!({ "type": "heading", "text": "二级" }),
                "blocks[0]",
            )
            .unwrap();
        assert_eq!(heading.schema_version, 1);
        assert_eq!(heading.prop_u64("level", 0), 2);

        // 真实字段迁移：测试类型 v1 -> v2 把 oldText 迁移为 text。
        fn migrate_v1_to_v2(props: &mut Map<String, Value>) -> Result<(), String> {
            let old = props
                .remove("oldText")
                .ok_or_else(|| "缺少 oldText".to_string())?;
            props.insert("text".into(), old);
            Ok(())
        }
        fn render_test(node: &BlockNode, _ctx: &BlockRenderContext<'_>) -> String {
            node.prop_str("text").to_string()
        }
        let types: &'static [BlockTypeDef] = Box::leak(Box::new([BlockTypeDef {
            key: "test/text",
            aliases: &["test-text"],
            kind: BlockKind::Semantic,
            source: BlockSource::Core,
            allowed_contexts: &[BlockContext::Document],
            schema_version: 2,
            props: &[PropSpec {
                name: "text",
                required: true,
                default: None,
                schema: PropSchema::String {
                    min_chars: 1,
                    max_chars: 100,
                    allow_newlines: false,
                    format: StringFormat::Any,
                },
            }],
            children: NO_CHILDREN,
            migrations: &[
                Migration {
                    from: 0,
                    to: 1,
                    apply: |_| Ok(()),
                },
                Migration {
                    from: 1,
                    to: 2,
                    apply: migrate_v1_to_v2,
                },
            ],
            render: render_test,
            fallback: fallback_plain,
            post_validate: None,
        }]));
        assert!(validate_block_definitions(types).is_ok());
        let registry = BlockRegistry {
            types,
            plugin_blocks: Vec::new(),
        };
        let migrated = registry
            .parse_node(
                BlockContext::Document,
                &json!({
                    "type": "test-text",
                    "schemaVersion": 1,
                    "props": { "oldText": "迁移后文本" }
                }),
                "blocks[0]",
            )
            .unwrap();
        assert_eq!(migrated.schema_version, 2);
        assert_eq!(migrated.prop_str("text"), "迁移后文本");
        assert!(migrated.props.get("oldText").is_none());
        // 超前版本严格校验失败。
        let ahead = registry
            .parse_node(
                BlockContext::Document,
                &json!({
                    "type": "test-text",
                    "schemaVersion": 3,
                    "props": { "text": "未来" }
                }),
                "blocks[0]",
            )
            .unwrap_err();
        assert_eq!(ahead.code, "block.version-ahead");
    }

    #[test]
    fn strict_validation_rejects_unknown_invalid_props_and_child_violations() {
        for bad in [
            json!({ "type": "rawHtml", "text": "<script>alert(1)</script>" }),
            json!({ "type": "heading", "level": 1, "text": "x" }),
            json!({ "type": "heading", "level": 2, "text": "" }),
            json!({ "type": "paragraph", "text": "x", "extra": 1 }),
            json!({ "type": "list", "items": [] }),
            json!({ "type": "list", "items": ["a"], "ordered": "yes" }),
            json!({ "type": "cards", "items": [{ "title": "a", "extra": 1 }] }),
            json!({ "type": "quote", "text": "", "children": [] }),
            json!({ "type": "quote", "text": "x", "children": [{ "type": "paragraph", "text": "y" }] }),
            json!({ "type": "links", "items": [{ "label": "x", "href": "javascript:alert(1)" }] }),
            json!({ "type": "code", "text": "x", "language": "bad lang" }),
            json!({ "type": "page" }),
        ] {
            assert!(parse_doc(json!([bad.clone()])).is_err(), "应拒绝：{bad}");
        }
        // stack 子节点规则：只允许 layout kind，1–16 个子节点，深度上限 6。
        let semantic_in_stack = json!({
            "type": "stack",
            "children": [
                { "type": "paragraph", "text": "语义块不能进入 stack" },
                { "type": "page" }
            ]
        });
        let layout = PublicLayout::parse(&json!({ "schema": 1, "root": semantic_in_stack }));
        assert!(layout.is_err(), "stack 内语义块应被拒绝");
        let empty_stack = PublicLayout::parse(
            &json!({ "schema": 1, "root": { "type": "stack", "children": [] } }),
        );
        assert!(empty_stack.is_err());
        let too_many = json!({
            "type": "stack",
            "children": (0..17).map(|_| json!({ "type": "page" })).collect::<Vec<_>>()
        });
        assert!(PublicLayout::parse(&json!({ "schema": 1, "root": too_many })).is_err());
        let heading_in_stack = json!({
            "type": "stack",
            "children": [{ "type": "heading", "props": { "text": "x" }, "children": [] }]
        });
        assert!(PublicLayout::parse(&json!({ "schema": 1, "root": heading_in_stack })).is_err());
        let mut nested = json!({ "type": "page" });
        for _ in 0..7 {
            nested = json!({ "type": "stack", "children": [nested] });
        }
        assert!(PublicLayout::parse(&json!({ "schema": 1, "root": nested })).is_err());

        // 超前版本节点严格拒绝。
        let ahead = parse_doc(json!([{
            "type": "quote",
            "schemaVersion": 99,
            "props": { "text": "未来版本" }
        }]));
        assert!(ahead.unwrap_err().contains("高于当前支持"));
    }

    #[test]
    fn missing_type_and_ahead_version_degrade_without_xss_or_panic() {
        let page = PublicPageDocument::parse_lenient(&json!({
            "title": "降级页面",
            "blocks": [
                { "type": "paragraph", "text": "已知段落" },
                { "type": "future-widget", "text": "未知 <script>alert(1)</script>" },
                { "type": "mystery", "props": { "title": "无文本 <b>x</b>" } }
            ]
        }))
        .unwrap();
        let settings = Map::new();
        let html = render_public_page(&PublicRenderContext {
            site_name: "站点",
            theme_id: "demo",
            theme_name: "主题",
            settings: &settings,
            layout: None,
            page: &page,
            stylesheet: "/public.css",
            canonical: None,
            robots: None,
            og_type: None,
            og_image: None,
            feed_links: &[],
            block_registry: None,
        });
        assert!(html.contains("已知段落"), "{html}");
        assert!(html.contains("hp-block-fallback"), "{html}");
        assert!(
            html.contains("未知 &lt;script&gt;alert(1)&lt;/script&gt;"),
            "{html}"
        );
        assert!(html.contains("无文本 &lt;b&gt;x&lt;/b&gt;"), "{html}");
        assert!(!html.contains("<script"), "{html}");
        assert!(!html.contains("<b>x</b>"), "{html}");

        // 宽松解析：未知类型节点保留原始 type 供降级；非法 props 仍 fail-closed。
        let registry = BlockRegistry::builtin();
        let degraded = registry
            .parse_node_lenient(
                BlockContext::Document,
                &json!({ "type": "future-widget", "text": "降级" }),
                "blocks[0]",
            )
            .unwrap();
        assert_eq!(degraded.r#type, "future-widget");
        let ctx_page = parse_doc(json!([])).unwrap();
        let ctx = BlockRenderContext {
            registry,
            page: &ctx_page,
            template_vars: &[],
        };
        let rendered = registry.render_node(BlockContext::Document, &degraded, &ctx);
        assert_eq!(rendered, "<p class=\"hp-block-fallback\">降级</p>");

        // 超前版本在宽松路径降级为安全 fallback。
        let ahead = registry
            .parse_node_lenient(
                BlockContext::Document,
                &json!({
                    "type": "quote",
                    "schemaVersion": 99,
                    "props": { "text": "新版本 <script>x</script>" }
                }),
                "blocks[0]",
            )
            .unwrap();
        let rendered = registry.render_node(BlockContext::Document, &ahead, &ctx);
        assert!(
            rendered.contains("新版本 &lt;script&gt;x&lt;/script&gt;"),
            "{rendered}"
        );
        assert!(!rendered.contains("<script"), "{rendered}");
        // 非法 props 不走降级，仍拒绝。
        let invalid = registry.parse_node_lenient(
            BlockContext::Document,
            &json!({ "type": "quote", "text": "" }),
            "blocks[0]",
        );
        assert!(invalid.is_err());
    }

    fn plugin_block_registry() -> BlockRegistry {
        BlockRegistry::with_plugin_blocks(vec![PluginBlockDef {
            key: "plugin/demo/callout".into(),
            plugin_id: "demo".into(),
            id: "callout".into(),
            title: "提示框".into(),
            purpose: "在页面文档中展示提示信息".into(),
            fields: vec![
                PluginBlockField {
                    name: "title".into(),
                    label: "标题".into(),
                    required: true,
                    max_chars: 60,
                    multiline: false,
                },
                PluginBlockField {
                    name: "text".into(),
                    label: "正文".into(),
                    required: false,
                    max_chars: 60,
                    multiline: true,
                },
            ],
        }])
        .unwrap()
    }

    #[test]
    fn plugin_blocks_validate_render_and_degrade_safely() {
        let registry = plugin_block_registry();
        assert_eq!(registry.plugin_blocks().len(), 1);
        let def = registry.plugin_block_by_key("plugin/demo/callout").unwrap();
        assert_eq!(def.source(), BlockSource::Plugin);

        let node = registry
            .parse_node(
                BlockContext::Document,
                &json!({
                    "type": "plugin/demo/callout",
                    "schemaVersion": 1,
                    "title": " 标题 <b>粗体</b> ",
                    "text": "第一行\n<script>alert(1)</script>"
                }),
                "blocks[0]",
            )
            .unwrap();
        assert_eq!(node.r#type, "plugin/demo/callout");
        assert_eq!(node.schema_version, 1);
        assert_eq!(node.props["title"], "标题 <b>粗体</b>");
        let canonical = registry
            .parse_node(
                BlockContext::Document,
                &json!({
                    "type": "plugin/demo/callout",
                    "schemaVersion": 1,
                    "props": { "title": "规范节点" }
                }),
                "blocks[0]",
            )
            .unwrap();
        assert_eq!(canonical.props["title"], "规范节点");
        assert!(!canonical.props.contains_key("text"));

        let page = PublicPageDocument::parse_with_registry(
            &json!({
                "title": "插件块页",
                "blocks": [{
                    "type": "plugin/demo/callout",
                    "schemaVersion": 1,
                    "title": "注入 <script>x</script>",
                    "text": "文本 & <img src=x>"
                }]
            }),
            &registry,
            false,
        )
        .unwrap();
        let ctx = BlockRenderContext {
            registry: &registry,
            page: &page,
            template_vars: &[],
        };
        let rendered = registry.render_node(BlockContext::Document, &page.blocks[0], &ctx);
        assert!(
            rendered.contains("data-block=\"plugin/demo/callout\""),
            "{rendered}"
        );
        assert!(rendered.contains("hp-plugin-field-label"), "{rendered}");
        assert!(
            rendered.contains("注入 &lt;script&gt;x&lt;/script&gt;"),
            "{rendered}"
        );
        assert!(
            rendered.contains("文本 &amp; &lt;img src=x&gt;"),
            "{rendered}"
        );
        assert!(!rendered.contains("<script"), "{rendered}");
        assert!(!rendered.contains("<img"), "{rendered}");

        for bad in [
            json!({ "type": "plugin/demo/callout", "schemaVersion": 1 }),
            json!({ "type": "plugin/demo/callout", "schemaVersion": 1, "title": "ok", "extra": "x" }),
            json!({ "type": "plugin/demo/callout", "schemaVersion": 1, "title": "ok", "text": "x".repeat(61) }),
            json!({ "type": "plugin/demo/callout", "schemaVersion": 1, "title": 5 }),
            json!({ "type": "plugin/demo/callout", "schemaVersion": 1, "title": "ok", "children": [] }),
            json!({ "type": "plugin/demo/callout", "schemaVersion": 1, "title": "坏\u{0007}" }),
            json!({ "type": "plugin/demo/callout", "schemaVersion": 1, "props": { "title": "ok", "extra": "x" } }),
            json!({ "type": "plugin/demo/callout", "schemaVersion": 2, "title": "ok" }),
            json!({ "type": "plugin/demo/callout", "title": "ok" }),
        ] {
            assert!(
                registry
                    .parse_node(BlockContext::Document, &bad, "blocks[0]")
                    .is_err(),
                "非法插件块应被拒绝：{bad}"
            );
        }
        assert_eq!(
            registry
                .parse_node(
                    BlockContext::LayoutShell,
                    &json!({"type": "plugin/demo/callout", "schemaVersion": 1, "title": "ok"}),
                    "节点"
                )
                .unwrap_err()
                .code,
            "block.context"
        );
        assert_eq!(
            registry
                .parse_node(
                    BlockContext::Document,
                    &json!({"type": "plugin/demo/missing", "schemaVersion": 1}),
                    "blocks[0]"
                )
                .unwrap_err()
                .code,
            "block.unknown-type"
        );

        // 宽松解析：插件未启用/未安装与超前版本均降级为安全转义文本；非法字段仍拒绝。
        let degraded = registry
            .parse_node_lenient(
                BlockContext::Document,
                &json!({ "type": "plugin/demo/missing", "title": "降级 <b>x</b>" }),
                "blocks[0]",
            )
            .unwrap();
        let rendered = registry.render_node(BlockContext::Document, &degraded, &ctx);
        assert!(rendered.contains("hp-block-fallback"), "{rendered}");
        assert!(rendered.contains("降级 &lt;b&gt;x&lt;/b&gt;"), "{rendered}");
        assert!(!rendered.contains("<b>x</b>"), "{rendered}");
        let ahead = registry
            .parse_node_lenient(
                BlockContext::Document,
                &json!({
                    "type": "plugin/demo/callout",
                    "schemaVersion": 9,
                    "title": "新版本 <script>y</script>"
                }),
                "blocks[0]",
            )
            .unwrap();
        let rendered = registry.render_node(BlockContext::Document, &ahead, &ctx);
        assert!(rendered.contains("hp-block-fallback"), "{rendered}");
        assert!(
            rendered.contains("新版本 &lt;script&gt;y&lt;/script&gt;"),
            "{rendered}"
        );
        assert!(!rendered.contains("<script"), "{rendered}");
        assert!(registry
            .parse_node_lenient(
                BlockContext::Document,
                &json!({"type": "plugin/demo/callout", "schemaVersion": 1, "title": ""}),
                "blocks[0]"
            )
            .is_err());

        // 重复 key 的插件块注册表拒绝构建。
        let duplicate = PluginBlockDef {
            key: "plugin/demo/callout".into(),
            plugin_id: "demo".into(),
            id: "callout".into(),
            title: "重复".into(),
            purpose: "重复".into(),
            fields: vec![PluginBlockField {
                name: "title".into(),
                label: "标题".into(),
                required: false,
                max_chars: 20,
                multiline: false,
            }],
        };
        assert!(BlockRegistry::with_plugin_blocks(vec![duplicate.clone(), duplicate]).is_err());
    }
}
