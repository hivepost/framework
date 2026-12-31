use crate::error::KernelError;
use crate::jobs::{self, BackgroundJobSpec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Component, Path};

/// 清单 `needs` 的已知能力词表（宿主实际给不给由 HostProfile 决定）。
pub const KNOWN_NEEDS: &[&str] = &[
    "pick-read",
    "pick-write",
    "keystore",
    "offline",
    "endpoint-model",
    "always-online",
    "public-entry",
    "network",
    "loopback-http",
    "timer",
    "window-display",
    "wasm-engine",
    "crypto-sha256",
    "js-runtime",
    "cloud-recovery",
    // ADR 0045：AI 能力词表（只做声明 + 运行时校验；参考宿主不默认声明）。
    "local-inference",
    "background-jobs",
    "sync-transport",
    "secure-storage",
    "notifications",
];

pub const PERMISSION_SCOPES: &[&str] = &[
    "read-local",
    "write-local-file",
    "write-public-ledger",
    "export-external",
    "network",
    "device-hardware",
];

/// 公开只读页路径统一前缀：公开页面只允许挂载在 `/p/` 命名空间下，
/// 避免与登录、控制台、静态资产、API 等宿主保留路径冲突。
pub const PUBLIC_PAGE_PREFIX: &str = "/p/";
/// 单个插件最多声明的公开只读页数量。
pub const MAX_PUBLIC_PAGES_PER_PLUGIN: usize = 8;
const PUBLIC_PAGE_PATH_MAX_CHARS: usize = 128;
const PUBLIC_PAGE_TITLE_MAX_CHARS: usize = 60;
/// 单个插件最多声明的事件订阅数量。
pub const MAX_EVENTS_PER_PLUGIN: usize = 16;
/// 单个插件最多声明可发布的自定义事件数量。
pub const MAX_PUBLISHED_EVENTS_PER_PLUGIN: usize = 16;
/// 单个插件最多声明的自定义块（组件）数量。
pub const MAX_BLOCKS_PER_PLUGIN: usize = 8;
/// 单个自定义块最多声明的字段数量。
pub const MAX_BLOCK_FIELDS: usize = 8;
/// 插件自定义块完整类型 key 前缀：`plugin/<pluginId>/<blockId>`。
pub const PLUGIN_BLOCK_PREFIX: &str = "plugin/";
pub const PLUGIN_BLOCK_KEY_MAX_CHARS: usize = 128;
pub const BLOCK_ID_MAX_CHARS: usize = 32;
pub const BLOCK_FIELD_MAX_CHARS: usize = 2000;
/// 插件自定义事件完整 kind 的统一前缀：`plugin.<pluginId>.<eventId>`。
pub const PLUGIN_EVENT_PREFIX: &str = "plugin.";
/// 事件 kind 的最大字符数（覆盖 `plugin.<pluginId>.<eventId>`）。
pub const MAX_EVENT_KIND_CHARS: usize = 128;

/// 宿主事件总线上可被插件订阅的系统事件（kind, title, purpose）。
/// 插件清单 `events[]` 只能订阅这张白名单里的事件，避免伪造/监听未声明事件。
pub const HOST_EVENT_KINDS: &[(&str, &str, &str)] = &[
    ("task.succeeded", "任务执行成功", "宿主计划任务成功完成"),
    ("task.failed", "任务执行失败", "宿主计划任务执行失败"),
    (
        "backup.scheduled.succeeded",
        "定时备份成功",
        "定时备份创建并校验成功",
    ),
    (
        "backup.scheduled.failed",
        "定时备份失败",
        "定时备份失败并记录失败状态",
    ),
    (
        "system.upgrade.available",
        "发现可用更新",
        "更新系统发现新版本",
    ),
    ("system.upgrade.succeeded", "系统升级成功", "系统升级完成"),
    ("system.upgrade.failed", "系统升级失败", "系统升级失败"),
    (
        "system.upgrade.rollback",
        "系统升级回滚",
        "系统升级失败后自动回滚",
    ),
    (
        "extension.update.succeeded",
        "扩展更新成功",
        "插件/主题/应用更新已应用",
    ),
    (
        "extension.update.failed",
        "扩展更新失败",
        "插件/主题/应用更新应用失败",
    ),
    (
        "agent.run.waiting_approval",
        "Agent 等待工具审批",
        "Agent 运行登记了待确认工具调用并等待控制台批准",
    ),
    (
        "agent.run.completed",
        "Agent 运行完成",
        "Agent 运行给出最终回复并完成",
    ),
    (
        "agent.run.failed",
        "Agent 运行失败",
        "Agent 运行因模型错误、策略限制或内部错误失败",
    ),
    (
        "agent.run.cancelled",
        "Agent 运行已取消",
        "Agent 运行被实例管理员取消",
    ),
];

pub fn host_event_kind_known(kind: &str) -> bool {
    HOST_EVENT_KINDS.iter().any(|(known, _, _)| *known == kind)
}

/// 由发包插件与本地事件 id 构造完整事件 kind（来源绑定命名空间）。
pub fn plugin_event_kind(plugin_id: &str, event_id: &str) -> String {
    format!("{PLUGIN_EVENT_PREFIX}{plugin_id}.{event_id}")
}

/// 解析插件自定义事件 kind：必须是 `plugin.<插件 id>.<事件 id>`，两段都符合各自 id 规则。
pub fn parse_plugin_event_kind(kind: &str) -> Option<(&str, &str)> {
    let rest = kind.strip_prefix(PLUGIN_EVENT_PREFIX)?;
    let (plugin_id, event_id) = rest.split_once('.')?;
    if !is_valid_plugin_id(plugin_id) || !jobs::is_valid_job_id(event_id) {
        return None;
    }
    Some((plugin_id, event_id))
}

pub fn is_plugin_event_kind(kind: &str) -> bool {
    parse_plugin_event_kind(kind).is_some()
}

/// 事件白名单：宿主事件静态白名单 ∪ 插件自定义事件 `plugin.<插件 id>.<事件 id>` 命名空间。
/// 插件声明的事件是否真实存在由内核目录/发布校验按已安装插件清单确认（fail-closed）。
pub fn event_kind_known(kind: &str) -> bool {
    host_event_kind_known(kind) || is_plugin_event_kind(kind)
}

pub fn host_event_meta(kind: &str) -> Option<(&'static str, &'static str)> {
    HOST_EVENT_KINDS
        .iter()
        .find(|(known, _, _)| *known == kind)
        .map(|(_, title, purpose)| (*title, *purpose))
}

/// 插件可在清单里声明的「能力角色」（`provides`）：宿主按角色发现可替换的插件实现。
/// 第一版角色：
/// - `layout-editor`：布局编辑面板提供者（第三方声明同一角色即可替换官方布局器）；
/// - `console-section`：向宿主控制台贡献一个已声明槽位的面板（需 `panel` + `console`）。
pub const PROVIDED_ROLES: &[&str] = &["layout-editor", "console-section"];

/// 宿主控制台槽位：第一版 `facts`（事实日志页）、`users`（用户管理页）；
/// 插件通过 `console.slot` 声明，宿主按槽位发现已启用的 `console-section` provider。
pub const CONSOLE_SLOTS: &[&str] = &["facts", "users"];

/// 宿主桥接给沙箱插件面板的控制台接口白名单（通过 `consoleApis` 声明，逐调用校验）：
/// - `facts.read`：事实日志筛选、分页只读查询；
/// - `users.read`：用户与角色只读列表（追加当前操作者与可管理标记）；
/// - `users.manage`：受控账号写接口（宿主逐次能力检查 + 宿主确认，再代理 `/api/users/*`）。
pub const CONSOLE_BRIDGE_APIS: &[&str] = &["facts.read", "users.read", "users.manage"];

/// needs ↔ permissions 映射：声明这些宿主能力需求时必须同时声明对应权限范围，
/// 宿主注入点据此把能力调用映射到权限检查。
pub const NEED_PERMISSION_MAP: &[(&str, &str)] = &[
    ("pick-read", "read-local"),
    ("pick-write", "write-local-file"),
    ("network", "network"),
    ("loopback-http", "network"),
    ("public-entry", "network"),
    // ADR 0045：同步传输把数据经网络发出去，仍受 network 权限约束。
    ("sync-transport", "network"),
    // ADR 0045：安全存储按读/写分离最小授权——清单层只强制读取底线 `read-local`；
    // 写路径在宿主写入口另行要求 `write-local-file`，不强迫只读插件申请写权限。
    ("secure-storage", "read-local"),
];

pub fn permission_required_by_need(need: &str) -> Option<&'static str> {
    NEED_PERMISSION_MAP
        .iter()
        .find(|(cap, _)| *cap == need)
        .map(|(_, perm)| *perm)
}

/// 一个 need 可能需要多项权限（保留多项映射能力，按最小权限逐项校验）。
pub fn permissions_required_by_need(need: &str) -> Vec<&'static str> {
    NEED_PERMISSION_MAP
        .iter()
        .filter(|(cap, _)| *cap == need)
        .map(|(_, perm)| *perm)
        .collect()
}

const DATA_WHERE_VALUES: &[&str] = &[
    "local-vault",
    "local-vault+cloud-cipher",
    "product-db",
    "remote-owner",
    "remote-vault",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PermissionTier {
    Permanent,
    Once,
}

impl PermissionTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Permanent => "permanent",
            Self::Once => "once",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "permanent" => Some(Self::Permanent),
            "once" => Some(Self::Once),
            _ => None,
        }
    }
}

/// 本机插件的档位推荐项；远程入口没有默认档（返回 None）。
pub fn recommended_tier(runs: &str, permission: &str) -> Option<PermissionTier> {
    if runs == "remote-entry" {
        return None;
    }
    Some(match permission {
        "export-external" | "network" => PermissionTier::Once,
        _ => PermissionTier::Permanent,
    })
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NeedLevel {
    Required,
    Optional,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataSpec {
    #[serde(rename = "where")]
    pub where_: String,
    pub operator: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Permission {
    pub id: String,
    pub why: String,
}

/// 插件向宿主控制台贡献的槽位声明：必须同时声明 `provides: ["console-section"]` 与 `panel`。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsoleSectionSpec {
    /// 宿主槽位 id（第一版仅 `facts`）。
    pub slot: String,
    /// 展示标题（1–40 字符；不改变宿主菜单骨架，仅用于插件页内说明/宿主展示）。
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub schema: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub runs: String,
    #[serde(rename = "hostVersion")]
    pub host_version: String,
    pub needs: BTreeMap<String, NeedLevel>,
    pub data: DataSpec,
    pub permissions: Vec<Permission>,
    #[serde(default)]
    pub requires: Vec<String>,
    pub keeps: Vec<String>,
    /// 可选：插件包内 UI 面板入口（相对路径），对应 Figma manifest 的 `ui`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel: Option<String>,
    /// 可选：插件包内 WASM 引擎入口（相对路径），由宿主用 Wasmtime 执行。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// 可选：TS/JS 应用插件入口（相对路径），由宿主用受限 QuickJS 执行。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main: Option<String>,
    /// 可选：远程入口的远程服务地址（remote-entry 必填；界面必须显示联网地址）。
    #[serde(
        default,
        rename = "remoteEndpoint",
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_endpoint: Option<String>,
    /// 可选：插件提供的能力角色（如 `layout-editor`、`console-section`），宿主按角色发现 provider，不写死插件 id。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    /// 可选：控制台槽位声明（声明 `provides: ["console-section"]` 时必填）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<ConsoleSectionSpec>,
    /// 可选：插件面板可通过宿主桥调用的控制台只读接口白名单（如 `facts.read`）。
    #[serde(default, rename = "consoleApis", skip_serializing_if = "Vec::is_empty")]
    pub console_apis: Vec<String>,
    /// 可选：声明式后台任务（ADR 0045）。仅 `runs = local` 可声明，必须同时声明
    /// `needs.background-jobs`；每项公开上限且用户可见可暂停。
    #[serde(
        default,
        rename = "backgroundJobs",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub background_jobs: Vec<BackgroundJobSpec>,
    /// 可选：能力契约 v2 的机器可读动作声明（ADR 0072）：供 Agent / 控制台发现与权限核对；
    /// 目前是声明层，执行绑定在 P1-C；执行前仍须权限门控与动作闸确认。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ActionSpec>,
    /// 可选：公开只读页声明（扩展契约 v2）：`path` 必须位于 `/p/` 命名空间下，
    /// 页面内容由 `actions[]` 中同 id 的只读动作（`sideEffect = read`、`confirm = false`、
    /// `binding.entry = app`）生成结构化页面文档，再由当前主题在服务端渲染。
    /// 声明后必须同时声明 `needs.public-entry`（按既有映射同时声明 `network` 权限）。
    #[serde(default, rename = "publicPages", skip_serializing_if = "Vec::is_empty")]
    pub public_pages: Vec<PublicPageSpec>,
    /// 可选：事件订阅声明（扩展契约 v2）：声明订阅哪些事件（宿主白名单事件或插件自定义事件）；
    /// 宿主事件总线发布匹配事件时，以 `{"kind", "atMs", "payload"}` 调用 `actions[]` 中对应的
    /// 本机只读动作并记录投递结果。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<EventSpec>,
    /// 可选：插件自定义事件发布声明（扩展契约 v2）：声明本插件可发布的事件；
    /// 完整事件 kind 固定为 `plugin.<插件 id>.<事件 id>`，只能由本插件动作经宿主注入点发布。
    #[serde(
        default,
        rename = "publishEvents",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub publish_events: Vec<PublishEventSpec>,
    /// 可选：插件自定义块（组件）声明（统一块契约 S4）：声明本插件可在页面文档/正文中使用的
    /// 语义块；完整类型 key 固定为 `plugin/<插件 id>/<块 id>`，宿主以固定安全模板渲染并转义文本。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<PluginBlockSpec>,
}

/// 插件自定义块声明（统一块契约 S4）：块本地 id + 展示信息 + 字段声明。
/// 字段严格解析（`deny_unknown_fields`），宿主只渲染声明字段的纯文本并全部 HTML 转义。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginBlockSpec {
    /// 块本地 id（1–32 字符，小写字母/数字/连字符，首尾不能是连字符，插件内唯一）。
    pub id: String,
    /// 展示标题（1–60 字符）。
    pub title: String,
    /// 用途说明（1–200 字符）。
    pub purpose: String,
    /// 字段声明（1–8 个，名称唯一）。
    pub fields: Vec<PluginBlockFieldSpec>,
}

/// 插件自定义块字段声明：仅纯文本字段（单行/多行），有界长度。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginBlockFieldSpec {
    /// 字段名（`[a-z][a-z0-9_]{0,31}`，块内唯一）。
    pub name: String,
    /// 展示标签（1–40 字符）。
    pub label: String,
    #[serde(default)]
    pub required: bool,
    /// 最大字符数（1–2000，默认 400）。
    #[serde(default = "default_block_field_max_chars")]
    pub max_chars: usize,
    /// 是否允许多行与换行/制表符（默认 false）。
    #[serde(default)]
    pub multiline: bool,
}

fn default_block_field_max_chars() -> usize {
    400
}

/// 插件自定义块的完整类型 key：`plugin/<pluginId>/<blockId>`。
pub fn plugin_block_key(plugin_id: &str, block_id: &str) -> String {
    format!("{PLUGIN_BLOCK_PREFIX}{plugin_id}/{block_id}")
}

/// 插件自定义事件发布声明（扩展契约 v2）：事件本地 id + 展示标题/用途 + 可选权限约束。
/// 字段严格解析（`deny_unknown_fields`），防止藏开关或绕过权限声明。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishEventSpec {
    /// 事件本地 id（1–48 字符，小写字母/数字/连字符，插件内唯一；完整 kind 带插件命名空间）。
    pub id: String,
    /// 展示标题（1–60 字符）。
    pub title: String,
    /// 用途说明（1–200 字符）。
    pub purpose: String,
    /// 可选：发布该事件额外要求的权限范围（必须已在 `permissions` 中声明并授予；始终还要求 read-local）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
}

/// 事件订阅声明（扩展契约 v2）：订阅的宿主事件 + 处理动作。
/// 字段严格解析（`deny_unknown_fields`），防止藏开关或绕过只读动作约束。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventSpec {
    /// 订阅项本地 id（1–48 字符，小写字母/数字/连字符，插件内唯一）。
    pub id: String,
    /// 订阅的宿主事件 kind（必须来自 [`HOST_EVENT_KINDS`]）。
    pub event: String,
    /// 事件处理动作 id（`actions[]` 中声明的只读、免确认、app 绑定动作）。
    pub action: String,
    /// 展示标题（1–60 字符）。
    pub title: String,
    /// 用途说明（1–200 字符）。
    pub purpose: String,
}

/// 公开只读页声明（扩展契约 v2）：路由路径 + 展示标题 + 只读动作 id。
/// 字段严格解析（`deny_unknown_fields`），防止藏开关或绕过权限声明。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicPageSpec {
    /// 公开路径：以 `/p/` 开头，只允许小写字母、数字、连字符与下划线分段。
    pub path: String,
    /// 发现/路由说明用标题（1–60 字符；实际页面标题由只读动作输出的页面文档提供）。
    pub title: String,
    /// 生成页面文档的只读动作 id（必须在 `actions` 中声明且可执行）。
    pub action: String,
}

pub fn is_valid_plugin_block_id(raw: &str) -> bool {
    let count = raw.chars().count();
    if count == 0 || count > BLOCK_ID_MAX_CHARS {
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

pub fn is_valid_block_field_name(raw: &str) -> bool {
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() || raw.chars().count() > 32 {
        return false;
    }
    chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}

pub fn is_valid_public_page_path(raw: &str) -> bool {
    if raw.len() > PUBLIC_PAGE_PATH_MAX_CHARS || raw.chars().any(char::is_control) {
        return false;
    }
    let Some(rest) = raw.strip_prefix(PUBLIC_PAGE_PREFIX) else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('/') || rest.ends_with('/') {
        return false;
    }
    rest.split('/').all(|segment| {
        !segment.is_empty()
            && segment.len() <= 48
            && segment != "."
            && segment != ".."
            && segment.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
            })
    })
}

/// 机器可读动作声明（能力契约 v2，ADR 0072）：动作 id、用途、权限、副作用、确认要求与
/// 输入/输出 JSON Schema 摘要。`deny_unknown_fields` 防止藏开关。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionSpec {
    pub id: String,
    pub title: String,
    pub purpose: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    pub input: Value,
    pub output: Value,
    /// `read` | `local-write` | `external` | `payment`
    pub side_effect: String,
    /// 每次调用是否必须经用户确认；写 / 外部 / 支付动作必须为 true。
    pub confirm: bool,
    /// 可选：能力面执行绑定（ADR 0073）。只有带绑定且当前可用的动作能经能力面（控制台 / MCP / Agent）调用；
    /// 不带绑定的动作只是声明，供发现与权限核对。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<ActionBinding>,
}

/// 能力动作执行绑定（ADR 0073）：目前只支持本机 JS 应用入口 `app`。
/// 调用时宿主把 `{"action":"<动作 id>","input":<已校验输入>}` 序列化为 `run(input)` 的输入字符串；
/// 应用返回值即动作输出（按 `output` schema 应可结构化，内核返回原样 JSON）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionBinding {
    /// 目前只能是 `app`（本机 JS 应用 `main` 入口）。
    pub entry: String,
}

impl ActionSpec {
    fn validate(&self, manifest: &Manifest) -> Result<(), String> {
        if !jobs::is_valid_job_id(&self.id) {
            return Err(format!(
                "actions.id 只能是小写字母、数字、连字符，1–48 字符，首尾不能是连字符：{}",
                self.id
            ));
        }
        if self.title.trim().is_empty() || self.title.chars().count() > 60 {
            return Err(format!(
                "动作 {} 的 title 不能为空且不超过 60 字符",
                self.id
            ));
        }
        if self.purpose.trim().is_empty() || self.purpose.chars().count() > 200 {
            return Err(format!(
                "动作 {} 的 purpose 不能为空且不超过 200 字符",
                self.id
            ));
        }
        if let Some(permission) = &self.permission {
            if !manifest.permissions.iter().any(|p| &p.id == permission) {
                return Err(format!(
                    "动作 {} 声明了未在 permissions 中列出的权限：{permission}",
                    self.id
                ));
            }
        }
        if !matches!(
            self.side_effect.as_str(),
            "read" | "local-write" | "external" | "payment"
        ) {
            return Err(format!(
                "动作 {} 的 sideEffect 只能是 read / local-write / external / payment",
                self.id
            ));
        }
        if matches!(
            self.side_effect.as_str(),
            "local-write" | "external" | "payment"
        ) && !self.confirm
        {
            return Err(format!(
                "动作 {} 有副作用（{}），confirm 必须为 true",
                self.id, self.side_effect
            ));
        }
        fn schema_type_ok(value: &Value, require_object: bool) -> bool {
            let Some(obj) = value.as_object() else {
                return false;
            };
            let Some(kind) = obj.get("type").and_then(Value::as_str) else {
                return false;
            };
            if kind.trim().is_empty() {
                return false;
            }
            if require_object && kind != "object" {
                return false;
            }
            value.to_string().len() <= 16_384
        }
        if !schema_type_ok(&self.input, true) {
            return Err(format!(
                "动作 {} 的 input 必须是 JSON Schema 对象且 type=object（≤16KiB）",
                self.id
            ));
        }
        if !schema_type_ok(&self.output, false) {
            return Err(format!(
                "动作 {} 的 output 必须是带 type 的 JSON Schema 对象（≤16KiB）",
                self.id
            ));
        }
        if let Some(binding) = &self.binding {
            if binding.entry != "app" {
                return Err(format!(
                    "动作 {} 的 binding.entry 目前只支持 app（本机 JS 应用入口）",
                    self.id
                ));
            }
            if manifest.runs != "local" {
                return Err(format!(
                    "动作 {} 不能声明 binding：只有本机插件（runs=local）能经能力面执行",
                    self.id
                ));
            }
            if manifest.main.is_none() {
                return Err(format!("动作 {} 绑定 app 入口要求清单声明 main", self.id));
            }
            if !manifest.needs.contains_key("js-runtime") {
                return Err(format!(
                    "动作 {} 绑定 app 入口要求清单声明 needs.js-runtime",
                    self.id
                ));
            }
            if !manifest.declares_permission("read-local") {
                return Err(format!(
                    "动作 {} 绑定 app 入口要求清单声明 read-local 权限（运行应用插件的最低权限）",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionReq {
    Any,
    Gte((u64, u64, u64)),
    Caret((u64, u64, u64)),
    Exact((u64, u64, u64)),
}

impl VersionReq {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("hostVersion 不能为空".into());
        }
        if s == "*" {
            return Ok(Self::Any);
        }
        if let Some(rest) = s.strip_prefix(">=") {
            let v = parse_semver(rest).ok_or_else(|| format!("hostVersion 无法解析：{raw}"))?;
            return Ok(Self::Gte(v));
        }
        if let Some(rest) = s.strip_prefix('^') {
            let v = parse_semver(rest).ok_or_else(|| format!("hostVersion 无法解析：{raw}"))?;
            return Ok(Self::Caret(v));
        }
        let v = parse_semver(s).ok_or_else(|| format!("hostVersion 无法解析：{raw}"))?;
        Ok(Self::Exact(v))
    }

    pub fn allows(&self, version: &str) -> bool {
        let Some(host) = parse_semver(version) else {
            return false;
        };
        match *self {
            Self::Any => true,
            Self::Gte(req) => host >= req,
            Self::Exact(req) => host == req,
            Self::Caret(req) => {
                if req.0 > 0 {
                    host >= req && host.0 == req.0
                } else if req.1 > 0 {
                    host >= req && host.0 == 0 && host.1 == req.1
                } else {
                    host == req
                }
            }
        }
    }
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return None;
    }
    let mut nums = [0u64; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        nums[i] = part.parse().ok()?;
    }
    Some((nums[0], nums[1], nums[2]))
}

pub fn is_valid_plugin_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    let bytes = id.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn validate_relative_path(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.contains('\\') || raw.contains('\0') {
        return Err("panel 必须是包内相对路径（正斜杠）".into());
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err("panel 不能是绝对路径".into());
    }
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err("panel 不能包含 . 或 .. 路径段".into());
        }
    }
    Ok(())
}

fn validate_remote_endpoint(raw: &str) -> Result<(), String> {
    let target = raw.trim();
    if target.is_empty() || target.len() > 200 {
        return Err("remoteEndpoint 长度需在 1–200 字符".into());
    }
    if target.chars().any(|c| c.is_whitespace()) {
        return Err("remoteEndpoint 不能包含空白字符".into());
    }
    if !(target.starts_with("http://") || target.starts_with("https://")) {
        return Err("remoteEndpoint 必须是 http:// 或 https:// 地址".into());
    }
    Ok(())
}

impl Manifest {
    pub fn from_json_str(raw: &str) -> Result<Self, KernelError> {
        let manifest: Self = serde_json::from_str(raw)?;
        manifest.validate().map_err(KernelError::Validation)?;
        Ok(manifest)
    }

    pub fn from_file(path: &Path) -> Result<Self, KernelError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_json_str(&raw)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_with(true)
    }

    /// 加载历史事实时使用：保留基线结构校验，但跳过本版本新增的映射/远程入口清单约束；
    /// 这些约束在运行时仍由宿主注入点与远程入口检查强制。
    pub fn validate_installed_legacy_compatible(&self) -> Result<(), String> {
        self.validate_with(false)
    }

    fn validate_with(&self, strict_new_rules: bool) -> Result<(), String> {
        if self.schema != 1 {
            return Err(format!("schema 只支持 1，收到 {}", self.schema));
        }
        if !is_valid_plugin_id(&self.id) {
            return Err(
                "id 只能是小写字母、数字、连字符，1–64 字符，且不能以连字符开头/结尾".into(),
            );
        }
        if self.name.trim().is_empty() {
            return Err("name 不能为空".into());
        }
        if parse_semver(&self.version).is_none() {
            return Err("version 需为 x.y 或 x.y.z".into());
        }
        if !matches!(self.runs.as_str(), "local" | "remote-entry") {
            return Err("runs 只能是 local 或 remote-entry".into());
        }
        VersionReq::parse(&self.host_version)?;
        for cap in self.needs.keys() {
            if cap.trim().is_empty() {
                return Err("needs 的键不能为空".into());
            }
            if !KNOWN_NEEDS.contains(&cap.as_str()) {
                return Err(format!("needs 含未知能力：{cap}"));
            }
            if strict_new_rules {
                for perm in permissions_required_by_need(cap) {
                    if !self.permissions.iter().any(|p| p.id == perm) {
                        return Err(format!("needs 声明了 {cap}，必须同时声明权限 {perm}"));
                    }
                }
            }
        }
        if !DATA_WHERE_VALUES.contains(&self.data.where_.as_str()) {
            return Err(format!("data.where 不在允许取值内：{}", self.data.where_));
        }
        if matches!(self.data.where_.as_str(), "product-db" | "remote-vault") {
            let operator_ok = self
                .data
                .operator
                .as_deref()
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            if !operator_ok {
                return Err(format!(
                    "data.where = {} 时必须写清 operator",
                    self.data.where_
                ));
            }
        }
        if let Some(op) = &self.data.operator {
            if op.trim().is_empty() {
                return Err("data.operator 不能是空字符串（没有运营者写 null）".into());
            }
        }
        let mut seen = HashSet::new();
        for p in &self.permissions {
            if !PERMISSION_SCOPES.contains(&p.id.as_str()) {
                return Err(format!("未知权限范围：{}", p.id));
            }
            if p.why.trim().is_empty() {
                return Err(format!("权限 {} 缺少 why（理由必填）", p.id));
            }
            if !seen.insert(p.id.as_str()) {
                return Err(format!("权限 {} 重复声明", p.id));
            }
            if self.runs == "remote-entry" && p.id == "export-external" {
                return Err("远程入口不给申请「导出到外部位置」权限（硬约束 6）".into());
            }
        }
        for dep in &self.requires {
            if !is_valid_plugin_id(dep) {
                return Err(format!("requires 里的插件 id 非法：{dep}"));
            }
        }
        for keep in &self.keeps {
            if keep.trim().is_empty() {
                return Err("keeps 的项不能为空".into());
            }
        }
        if let Some(panel) = &self.panel {
            validate_relative_path(panel)?;
        }
        if let Some(engine) = &self.engine {
            validate_relative_path(engine)?;
        }
        if let Some(main) = &self.main {
            validate_relative_path(main)?;
        }
        let mut seen_roles = HashSet::new();
        for role in &self.provides {
            if !PROVIDED_ROLES.contains(&role.as_str()) {
                return Err(format!("provides 含未知角色：{role}"));
            }
            if !seen_roles.insert(role.as_str()) {
                return Err(format!("provides 角色重复：{role}"));
            }
        }
        if self.provides.iter().any(|role| role == "layout-editor") {
            if self.runs != "local" {
                return Err("layout-editor 提供者必须是本机插件（runs = local）".into());
            }
            if self.panel.is_none() {
                return Err("layout-editor 提供者必须声明 panel 面板入口".into());
            }
        }
        let provides_console_section = self.provides.iter().any(|role| role == "console-section");
        if provides_console_section {
            if self.runs != "local" {
                return Err("console-section 提供者必须是本机插件（runs = local）".into());
            }
            if self.panel.is_none() {
                return Err("console-section 提供者必须声明 panel 面板入口".into());
            }
            let Some(section) = &self.console else {
                return Err("console-section 提供者必须声明 console.slot 与 console.title".into());
            };
            if !CONSOLE_SLOTS.contains(&section.slot.as_str()) {
                return Err(format!("console.slot 含未知槽位：{}", section.slot));
            }
            let title = section.title.trim();
            if title.is_empty() || title.chars().count() > 40 {
                return Err("console.title 不能为空且不能超过 40 字符".into());
            }
        } else if self.console.is_some() {
            return Err("声明 console 时必须同时在 provides 中声明 console-section".into());
        }
        let mut seen_apis = HashSet::new();
        for api in &self.console_apis {
            if !CONSOLE_BRIDGE_APIS.contains(&api.as_str()) {
                return Err(format!("consoleApis 含未知控制台接口：{api}"));
            }
            if !seen_apis.insert(api.as_str()) {
                return Err(format!("consoleApis 接口重复：{api}"));
            }
        }
        if !self.console_apis.is_empty() && !provides_console_section {
            return Err("声明 consoleApis 时必须同时在 provides 中声明 console-section".into());
        }
        if !self.background_jobs.is_empty() {
            if self.runs != "local" {
                return Err("远程入口不能声明 backgroundJobs（后台任务只允许本机插件）".into());
            }
            if self.background_jobs.len() > jobs::MAX_BACKGROUND_JOBS_PER_PLUGIN {
                return Err(format!(
                    "backgroundJobs 最多声明 {} 项",
                    jobs::MAX_BACKGROUND_JOBS_PER_PLUGIN
                ));
            }
            if !self.needs.contains_key("background-jobs") {
                return Err("声明 backgroundJobs 必须同时声明 needs.background-jobs".into());
            }
            let mut seen_jobs = HashSet::new();
            for job in &self.background_jobs {
                job.validate()?;
                if !seen_jobs.insert(job.id.as_str()) {
                    return Err(format!("backgroundJobs.id 重复：{}", job.id));
                }
                if !self.permissions.iter().any(|p| p.id == job.permission) {
                    return Err(format!(
                        "backgroundJobs 任务 {} 的权限 {} 必须在 permissions 中声明",
                        job.id, job.permission
                    ));
                }
            }
        }
        if strict_new_rules {
            if let Some(endpoint) = &self.remote_endpoint {
                validate_remote_endpoint(endpoint)?;
            }
            if self.runs == "remote-entry" {
                if !self.permissions.iter().any(|p| p.id == "network") {
                    return Err("远程入口必须声明 network 权限（联网必须有）".into());
                }
                if !self.needs.contains_key("network") {
                    return Err("远程入口必须声明 needs.network".into());
                }
                if matches!(
                    self.data.where_.as_str(),
                    "local-vault" | "local-vault+cloud-cipher"
                ) {
                    return Err("远程入口不能声明用户本机柜 data.where（硬约束 4）".into());
                }
                let operator_ok = self
                    .data
                    .operator
                    .as_deref()
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
                if !operator_ok {
                    return Err("远程入口必须写清 operator（谁在运营）".into());
                }
                if self.remote_endpoint.is_none() {
                    return Err("远程入口必须声明 remoteEndpoint（界面要显示联网地址）".into());
                }
            }
        }
        if self.actions.len() > 32 {
            return Err("actions 最多声明 32 项".into());
        }
        let mut seen_actions = HashSet::new();
        for action in &self.actions {
            action.validate(self)?;
            if !seen_actions.insert(action.id.as_str()) {
                return Err(format!("actions.id 重复：{}", action.id));
            }
        }
        if self.public_pages.len() > MAX_PUBLIC_PAGES_PER_PLUGIN {
            return Err(format!(
                "publicPages 最多声明 {MAX_PUBLIC_PAGES_PER_PLUGIN} 项"
            ));
        }
        if !self.public_pages.is_empty() {
            if self.runs != "local" {
                return Err("远程入口不能声明 publicPages（公开页只允许本机插件）".into());
            }
            if !self.needs.contains_key("public-entry") {
                return Err("声明 publicPages 必须同时声明 needs.public-entry".into());
            }
            if self.main.is_none() {
                return Err("声明 publicPages 必须声明 main 应用入口".into());
            }
            if !self.needs.contains_key("js-runtime") {
                return Err("声明 publicPages 必须声明 needs.js-runtime".into());
            }
        }
        let mut seen_public_paths = HashSet::new();
        for page in &self.public_pages {
            if !is_valid_public_page_path(&page.path) {
                return Err(format!(
                    "publicPages.path 必须以 {} 开头，且只含小写字母、数字、连字符与下划线分段：{}",
                    PUBLIC_PAGE_PREFIX, page.path
                ));
            }
            if !seen_public_paths.insert(page.path.as_str()) {
                return Err(format!("publicPages.path 重复：{}", page.path));
            }
            let title = page.title.trim();
            if title.is_empty()
                || title.chars().count() > PUBLIC_PAGE_TITLE_MAX_CHARS
                || title.chars().any(char::is_control)
            {
                return Err(format!(
                    "publicPages 页面 {} 的 title 不能为空、不能含控制字符且不超过 {PUBLIC_PAGE_TITLE_MAX_CHARS} 字符",
                    page.path
                ));
            }
            let Some(action) = self.actions.iter().find(|item| item.id == page.action) else {
                return Err(format!(
                    "publicPages 页面 {} 引用了未在 actions 中声明的动作：{}",
                    page.path, page.action
                ));
            };
            if action.side_effect != "read" {
                return Err(format!(
                    "publicPages 页面 {} 的动作 {} 必须是只读动作（sideEffect = read）",
                    page.path, page.action
                ));
            }
            if action.confirm {
                return Err(format!(
                    "publicPages 页面 {} 的动作 {} 必须 confirm = false（公开访问不能要求人工确认）",
                    page.path, page.action
                ));
            }
            if action
                .binding
                .as_ref()
                .map(|binding| binding.entry.as_str())
                != Some("app")
            {
                return Err(format!(
                    "publicPages 页面 {} 的动作 {} 必须绑定 binding.entry = app",
                    page.path, page.action
                ));
            }
        }
        if self.events.len() > MAX_EVENTS_PER_PLUGIN {
            return Err(format!("events 最多声明 {MAX_EVENTS_PER_PLUGIN} 项"));
        }
        let mut seen_event_ids = HashSet::new();
        for event in &self.events {
            if !jobs::is_valid_job_id(&event.id) {
                return Err(format!(
                    "events.id 只能是小写字母、数字、连字符，1–48 字符，首尾不能是连字符：{}",
                    event.id
                ));
            }
            if !seen_event_ids.insert(event.id.as_str()) {
                return Err(format!("events.id 重复：{}", event.id));
            }
            if !event_kind_known(&event.event) {
                let known = HOST_EVENT_KINDS
                    .iter()
                    .map(|(kind, _, _)| *kind)
                    .collect::<Vec<_>>()
                    .join("、");
                return Err(format!(
                    "events 订阅项 {} 订阅了未知宿主事件 {}（可用宿主事件：{known}；或插件自定义事件 plugin.<插件 id>.<事件 id>）",
                    event.id, event.event
                ));
            }
            if event.event.chars().count() > MAX_EVENT_KIND_CHARS {
                return Err(format!(
                    "events 订阅项 {} 的事件名不能超过 {MAX_EVENT_KIND_CHARS} 字符",
                    event.id
                ));
            }
            let title = event.title.trim();
            if title.is_empty() || title.chars().count() > 60 || title.chars().any(char::is_control)
            {
                return Err(format!(
                    "events 订阅项 {} 的 title 不能为空、不能含控制字符且不超过 60 字符",
                    event.id
                ));
            }
            let purpose = event.purpose.trim();
            if purpose.is_empty()
                || purpose.chars().count() > 200
                || purpose.chars().any(char::is_control)
            {
                return Err(format!(
                    "events 订阅项 {} 的 purpose 不能为空、不能含控制字符且不超过 200 字符",
                    event.id
                ));
            }
            let Some(action) = self.actions.iter().find(|item| item.id == event.action) else {
                return Err(format!(
                    "events 订阅项 {} 引用了未在 actions 中声明的动作：{}",
                    event.id, event.action
                ));
            };
            if action.side_effect != "read" {
                return Err(format!(
                    "events 订阅项 {} 的动作 {} 必须是只读动作（sideEffect = read）",
                    event.id, event.action
                ));
            }
            if action.confirm {
                return Err(format!(
                    "events 订阅项 {} 的动作 {} 必须 confirm = false（事件投递不能要求人工确认）",
                    event.id, event.action
                ));
            }
            if action
                .binding
                .as_ref()
                .map(|binding| binding.entry.as_str())
                != Some("app")
            {
                return Err(format!(
                    "events 订阅项 {} 的动作 {} 必须绑定 binding.entry = app",
                    event.id, event.action
                ));
            }
        }
        if self.publish_events.len() > MAX_PUBLISHED_EVENTS_PER_PLUGIN {
            return Err(format!(
                "publishEvents 最多声明 {MAX_PUBLISHED_EVENTS_PER_PLUGIN} 项"
            ));
        }
        if !self.publish_events.is_empty() {
            if self.runs != "local" {
                return Err(
                    "远程入口不能声明 publishEvents（插件自定义事件只允许本机插件）".into(),
                );
            }
            if self.main.is_none() {
                return Err("声明 publishEvents 必须声明 main 应用入口".into());
            }
            if !self.needs.contains_key("js-runtime") {
                return Err("声明 publishEvents 必须声明 needs.js-runtime".into());
            }
            if !self.declares_permission("read-local") {
                return Err(
                    "声明 publishEvents 必须声明 read-local 权限（运行应用的最低权限）".into(),
                );
            }
        }
        let mut seen_publish_ids = HashSet::new();
        for published in &self.publish_events {
            if !jobs::is_valid_job_id(&published.id) {
                return Err(format!(
                    "publishEvents.id 只能是小写字母、数字、连字符，1–48 字符，首尾不能是连字符：{}",
                    published.id
                ));
            }
            if !seen_publish_ids.insert(published.id.as_str()) {
                return Err(format!("publishEvents.id 重复：{}", published.id));
            }
            let title = published.title.trim();
            if title.is_empty() || title.chars().count() > 60 || title.chars().any(char::is_control)
            {
                return Err(format!(
                    "publishEvents 事件 {} 的 title 不能为空、不能含控制字符且不超过 60 字符",
                    published.id
                ));
            }
            let purpose = published.purpose.trim();
            if purpose.is_empty()
                || purpose.chars().count() > 200
                || purpose.chars().any(char::is_control)
            {
                return Err(format!(
                    "publishEvents 事件 {} 的 purpose 不能为空、不能含控制字符且不超过 200 字符",
                    published.id
                ));
            }
            if let Some(permission) = &published.permission {
                if !self.permissions.iter().any(|item| &item.id == permission) {
                    return Err(format!(
                        "publishEvents 事件 {} 声明了未在 permissions 中列出的权限：{permission}",
                        published.id
                    ));
                }
            }
            let kind = plugin_event_kind(&self.id, &published.id);
            if kind.chars().count() > MAX_EVENT_KIND_CHARS {
                return Err(format!(
                    "publishEvents 事件 {} 的完整事件名不能超过 {MAX_EVENT_KIND_CHARS} 字符",
                    published.id
                ));
            }
        }
        if self.blocks.len() > MAX_BLOCKS_PER_PLUGIN {
            return Err(format!("blocks 最多声明 {MAX_BLOCKS_PER_PLUGIN} 项"));
        }
        if !self.blocks.is_empty() && self.runs != "local" {
            return Err("远程入口不能声明 blocks（插件自定义块只允许本机插件）".into());
        }
        let mut seen_block_ids = HashSet::new();
        for block in &self.blocks {
            if !is_valid_plugin_block_id(&block.id) {
                return Err(format!(
                    "blocks.id 只能是小写字母、数字、连字符，1–{BLOCK_ID_MAX_CHARS} 字符，首尾不能是连字符：{}",
                    block.id
                ));
            }
            if !seen_block_ids.insert(block.id.as_str()) {
                return Err(format!("blocks.id 重复：{}", block.id));
            }
            let title = block.title.trim();
            if title.is_empty() || title.chars().count() > 60 || title.chars().any(char::is_control)
            {
                return Err(format!(
                    "blocks 块 {} 的 title 不能为空、不能含控制字符且不超过 60 字符",
                    block.id
                ));
            }
            let purpose = block.purpose.trim();
            if purpose.is_empty()
                || purpose.chars().count() > 200
                || purpose.chars().any(char::is_control)
            {
                return Err(format!(
                    "blocks 块 {} 的 purpose 不能为空、不能含控制字符且不超过 200 字符",
                    block.id
                ));
            }
            let key = plugin_block_key(&self.id, &block.id);
            if key.chars().count() > PLUGIN_BLOCK_KEY_MAX_CHARS {
                return Err(format!(
                    "blocks 块 {} 的完整类型 key 不能超过 {PLUGIN_BLOCK_KEY_MAX_CHARS} 字符",
                    block.id
                ));
            }
            if block.fields.is_empty() || block.fields.len() > MAX_BLOCK_FIELDS {
                return Err(format!(
                    "blocks 块 {} 需声明 1–{MAX_BLOCK_FIELDS} 个字段",
                    block.id
                ));
            }
            let mut seen_fields = HashSet::new();
            for field in &block.fields {
                if !is_valid_block_field_name(&field.name) {
                    return Err(format!(
                        "blocks 块 {} 的字段名只能是小写字母、数字、下划线，且以字母开头（最长 32 字符）：{}",
                        block.id, field.name
                    ));
                }
                if !seen_fields.insert(field.name.as_str()) {
                    return Err(format!(
                        "blocks 块 {} 的字段名重复：{}",
                        block.id, field.name
                    ));
                }
                let label = field.label.trim();
                if label.is_empty()
                    || label.chars().count() > 40
                    || label.chars().any(char::is_control)
                {
                    return Err(format!(
                        "blocks 块 {} 字段 {} 的 label 不能为空、不能含控制字符且不超过 40 字符",
                        block.id, field.name
                    ));
                }
                if field.max_chars == 0 || field.max_chars > BLOCK_FIELD_MAX_CHARS {
                    return Err(format!(
                        "blocks 块 {} 字段 {} 的 maxChars 需在 1–{BLOCK_FIELD_MAX_CHARS} 之间",
                        block.id, field.name
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn recommended_tier(&self, permission: &str) -> Option<PermissionTier> {
        recommended_tier(&self.runs, permission)
    }

    pub fn host_version_ok(&self, host_version: &str) -> bool {
        VersionReq::parse(&self.host_version)
            .map(|req| req.allows(host_version))
            .unwrap_or(false)
    }

    pub fn missing_required_needs(&self, caps: &BTreeSet<String>) -> Vec<String> {
        self.needs
            .iter()
            .filter(|(cap, level)| {
                matches!(level, NeedLevel::Required) && !caps.contains(cap.as_str())
            })
            .map(|(cap, _)| cap.clone())
            .collect()
    }

    pub fn optional_missing_needs(&self, caps: &BTreeSet<String>) -> Vec<String> {
        self.needs
            .iter()
            .filter(|(cap, level)| {
                matches!(level, NeedLevel::Optional) && !caps.contains(cap.as_str())
            })
            .map(|(cap, _)| cap.clone())
            .collect()
    }

    pub fn missing_permissions(&self, granted: &BTreeSet<String>) -> Vec<String> {
        self.permissions
            .iter()
            .filter(|p| !granted.contains(&p.id))
            .map(|p| p.id.clone())
            .collect()
    }

    pub fn declares_permission(&self, permission_id: &str) -> bool {
        self.permissions.iter().any(|p| p.id == permission_id)
    }

    pub fn provides_role(&self, role: &str) -> bool {
        self.provides.iter().any(|item| item == role)
    }

    pub fn console_slot(&self) -> Option<&str> {
        self.console.as_ref().map(|section| section.slot.as_str())
    }

    pub fn declares_console_api(&self, api: &str) -> bool {
        self.console_apis.iter().any(|item| item == api)
    }

    pub fn public_page(&self, path: &str) -> Option<&PublicPageSpec> {
        self.public_pages.iter().find(|page| page.path == path)
    }

    pub fn declares_public_pages(&self) -> bool {
        !self.public_pages.is_empty()
    }

    pub fn declares_events(&self) -> bool {
        !self.events.is_empty()
    }

    pub fn published_event(&self, id: &str) -> Option<&PublishEventSpec> {
        self.publish_events.iter().find(|item| item.id == id)
    }

    pub fn declares_publishes(&self) -> bool {
        !self.publish_events.is_empty()
    }

    pub fn published_event_kind(&self, event_id: &str) -> Option<String> {
        self.published_event(event_id)
            .map(|item| plugin_event_kind(&self.id, &item.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn seed_manifest() -> Manifest {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("plugins")
            .join("notes")
            .join("plugin.json");
        Manifest::from_file(&path).expect("seed manifest should be valid")
    }

    #[test]
    fn version_req_matches_simple_ranges() {
        assert!(VersionReq::parse(">=0.1").unwrap().allows("0.1.0"));
        assert!(!VersionReq::parse(">=0.2").unwrap().allows("0.1.9"));
        assert!(VersionReq::parse("^0.1").unwrap().allows("0.1.5"));
        assert!(!VersionReq::parse("^0.1").unwrap().allows("0.2.0"));
        assert!(VersionReq::parse("^1.2").unwrap().allows("1.9.0"));
        assert!(!VersionReq::parse("^1.2").unwrap().allows("2.0.0"));
        assert!(VersionReq::parse("0.1.0").unwrap().allows("0.1.0"));
        assert!(VersionReq::parse("*").unwrap().allows("0.1.0"));
        assert!(VersionReq::parse("~0.1").is_err());
    }

    #[test]
    fn seed_manifest_is_valid() {
        let m = seed_manifest();
        assert_eq!(m.id, "notes");
        assert!(m.host_version_ok("0.1.0"));
        assert!(m.declares_permission("read-local"));
    }

    fn remote_entry_base(seed: &Manifest) -> Manifest {
        let mut m = seed.clone();
        m.runs = "remote-entry".into();
        m.needs.insert("network".into(), NeedLevel::Required);
        m.data.where_ = "remote-owner".into();
        m.data.operator = Some("远程运营者".into());
        m.remote_endpoint = Some("https://remote.example.test/api".into());
        m.permissions.push(Permission {
            id: "network".into(),
            why: "连接远程服务".into(),
        });
        m
    }

    #[test]
    fn remote_entry_cannot_request_export_external() {
        let mut m = remote_entry_base(&seed_manifest());
        m.permissions.push(Permission {
            id: "export-external".into(),
            why: "远程入口不应申请导出到外部位置".into(),
        });
        assert!(m.validate().unwrap_err().contains("硬约束 6"));
        m.permissions.retain(|p| p.id != "export-external");
        assert!(m.validate().is_ok());
    }

    #[test]
    fn remote_entry_requires_network_operator_endpoint_and_remote_data() {
        let base = remote_entry_base(&seed_manifest());
        assert!(base.validate().is_ok());

        let mut no_endpoint = base.clone();
        no_endpoint.remote_endpoint = None;
        assert!(no_endpoint
            .validate()
            .unwrap_err()
            .contains("remoteEndpoint"));

        let mut bad_endpoint = base.clone();
        bad_endpoint.remote_endpoint = Some("ftp://remote.example.test".into());
        assert!(bad_endpoint
            .validate()
            .unwrap_err()
            .contains("remoteEndpoint"));

        let mut no_operator = base.clone();
        no_operator.data.operator = None;
        assert!(no_operator.validate().unwrap_err().contains("operator"));

        let mut no_network_perm = base.clone();
        no_network_perm.permissions.retain(|p| p.id != "network");
        assert!(no_network_perm.validate().unwrap_err().contains("network"));

        let mut no_network_need = base.clone();
        no_network_need.needs.remove("network");
        assert!(no_network_need.validate().unwrap_err().contains("network"));

        let mut local_vault = base.clone();
        local_vault.data.where_ = "local-vault".into();
        assert!(local_vault.validate().unwrap_err().contains("本机柜"));

        let mut cloud_vault = base;
        cloud_vault.data.where_ = "local-vault+cloud-cipher".into();
        assert!(cloud_vault.validate().unwrap_err().contains("本机柜"));
    }

    #[test]
    fn needs_mapping_requires_matching_permission() {
        let mut m = seed_manifest();
        m.permissions.retain(|p| p.id != "write-local-file");
        m.needs.insert("pick-write".into(), NeedLevel::Required);
        let err = m.validate().unwrap_err();
        assert!(err.contains("pick-write") && err.contains("write-local-file"));

        m.permissions.push(Permission {
            id: "write-local-file".into(),
            why: "写本机文件".into(),
        });
        assert!(m.validate().is_ok());
    }

    #[test]
    fn legacy_installed_validation_skips_new_mapping_and_remote_rules() {
        let mut m = seed_manifest();
        m.permissions.retain(|p| p.id != "write-local-file");
        m.needs.insert("pick-write".into(), NeedLevel::Required);
        assert!(m.validate().is_err());
        assert!(m.validate_installed_legacy_compatible().is_ok());

        let mut old_remote = seed_manifest();
        old_remote.runs = "remote-entry".into();
        assert!(old_remote.validate().is_err());
        assert!(old_remote.validate_installed_legacy_compatible().is_ok());
    }

    #[test]
    fn recommended_tiers_follow_local_and_remote_rules() {
        assert_eq!(
            recommended_tier("local", "read-local"),
            Some(PermissionTier::Permanent)
        );
        assert_eq!(
            recommended_tier("local", "network"),
            Some(PermissionTier::Once)
        );
        assert_eq!(
            recommended_tier("local", "export-external"),
            Some(PermissionTier::Once)
        );
        assert_eq!(recommended_tier("remote-entry", "network"), None);
    }

    #[test]
    fn unknown_need_is_rejected() {
        let mut m = seed_manifest();
        m.needs.insert("not-a-real-cap".into(), NeedLevel::Required);
        assert!(m.validate().unwrap_err().contains("未知能力"));
    }

    #[test]
    fn permission_why_is_required() {
        let mut m = seed_manifest();
        m.permissions[0].why = "  ".into();
        assert!(m.validate().unwrap_err().contains("why"));
    }

    #[test]
    fn data_where_product_db_needs_operator() {
        let mut m = seed_manifest();
        m.data.where_ = "product-db".into();
        m.data.operator = None;
        assert!(m.validate().unwrap_err().contains("operator"));
        m.data.operator = Some("HivePost".into());
        assert!(m.validate().is_ok());
    }

    #[test]
    fn panel_cannot_escape_package() {
        let mut m = seed_manifest();
        m.panel = Some("../outside.html".into());
        assert!(m.validate().is_err());
        m.panel = Some("ui/index.html".into());
        assert!(m.validate().is_ok());
    }

    #[test]
    fn unknown_future_field_is_ignored() {
        let mut value = serde_json::to_value(seed_manifest()).unwrap();
        value["futureField"] = serde_json::json!({ "anything": true });
        let parsed: Manifest = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.id, "notes");
    }

    #[test]
    fn fact_log_manifest_declares_console_section_and_readonly_bridge_api() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("plugins")
            .join("fact-log")
            .join("plugin.json");
        let manifest = Manifest::from_file(&path).expect("fact-log manifest should be valid");
        assert_eq!(manifest.id, "fact-log");
        assert_eq!(manifest.runs, "local");
        assert!(manifest.permissions.is_empty());
        assert!(manifest.needs.is_empty());
        assert!(manifest.provides_role("console-section"));
        assert_eq!(manifest.console_slot(), Some("facts"));
        assert!(manifest.declares_console_api("facts.read"));
        assert!(!manifest.declares_permission("__never__"));
        assert_eq!(manifest.console.as_ref().unwrap().title, "事实日志");
    }

    #[test]
    fn user_admin_manifest_declares_users_slot_and_managed_bridge() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("plugins")
            .join("user-admin")
            .join("plugin.json");
        let manifest = Manifest::from_file(&path).expect("user-admin manifest should be valid");
        assert_eq!(manifest.id, "user-admin");
        assert_eq!(manifest.runs, "local");
        assert!(manifest.permissions.is_empty());
        assert!(manifest.needs.is_empty());
        assert!(manifest.provides_role("console-section"));
        assert_eq!(manifest.console_slot(), Some("users"));
        assert_eq!(manifest.console.as_ref().unwrap().title, "用户管理");
        assert!(manifest.declares_console_api("users.read"));
        assert!(manifest.declares_console_api("users.manage"));
    }

    #[test]
    fn console_section_manifest_rules() {
        let mut base = seed_manifest();
        base.provides = vec!["console-section".into()];
        base.panel = Some("ui/index.html".into());
        base.console = Some(ConsoleSectionSpec {
            slot: "facts".into(),
            title: "事实日志".into(),
        });
        base.console_apis = vec!["facts.read".into()];
        assert!(base.validate().is_ok());

        let mut no_console = base.clone();
        no_console.console = None;
        assert!(no_console.validate().unwrap_err().contains("console.slot"));

        let mut bad_slot = base.clone();
        bad_slot.console.as_mut().unwrap().slot = "settings".into();
        assert!(bad_slot.validate().unwrap_err().contains("槽位"));

        let mut users_slot = base.clone();
        users_slot.console.as_mut().unwrap().slot = "users".into();
        users_slot.console_apis = vec!["users.read".into(), "users.manage".into()];
        assert!(users_slot.validate().is_ok());

        let mut bad_title = base.clone();
        bad_title.console.as_mut().unwrap().title = "  ".into();
        assert!(bad_title.validate().unwrap_err().contains("title"));

        let mut no_panel = base.clone();
        no_panel.panel = None;
        assert!(no_panel.validate().unwrap_err().contains("panel"));

        let mut remote = base.clone();
        remote.runs = "remote-entry".into();
        assert!(remote.validate().unwrap_err().contains("local"));

        let mut console_without_role = base.clone();
        console_without_role.provides = vec!["layout-editor".into()];
        assert!(console_without_role
            .validate()
            .unwrap_err()
            .contains("console-section"));

        let mut api_without_role = base.clone();
        api_without_role.provides = vec![];
        api_without_role.console = None;
        assert!(api_without_role
            .validate()
            .unwrap_err()
            .contains("consoleApis"));

        let mut unknown_api = base.clone();
        unknown_api.console_apis = vec!["settings.write".into()];
        assert!(unknown_api
            .validate()
            .unwrap_err()
            .contains("未知控制台接口"));

        let mut dup_api = base;
        dup_api.console_apis = vec!["facts.read".into(), "facts.read".into()];
        assert!(dup_api.validate().unwrap_err().contains("重复"));
    }

    fn job_spec(id: &str, permission: &str) -> BackgroundJobSpec {
        BackgroundJobSpec {
            id: id.into(),
            title: "后台任务".into(),
            purpose: "整理已授权资料".into(),
            permission: permission.into(),
            max_runtime_ms: jobs::DEFAULT_BACKGROUND_JOB_RUNTIME_MS,
            max_runs_per_hour: jobs::DEFAULT_BACKGROUND_JOB_RUNS_PER_HOUR,
            max_output_bytes: jobs::DEFAULT_BACKGROUND_JOB_OUTPUT_BYTES,
        }
    }

    #[test]
    fn new_needs_are_known_and_enforce_permission_mapping() {
        for need in [
            "local-inference",
            "background-jobs",
            "sync-transport",
            "secure-storage",
            "notifications",
        ] {
            assert!(KNOWN_NEEDS.contains(&need), "缺少能力词表：{need}");
        }

        // sync-transport 映射 network。
        let mut m = seed_manifest();
        m.needs.insert("sync-transport".into(), NeedLevel::Optional);
        let err = m.validate().unwrap_err();
        assert!(err.contains("sync-transport") && err.contains("network"));
        m.permissions.push(Permission {
            id: "network".into(),
            why: "经网络同步数据".into(),
        });
        assert!(m.validate().is_ok());

        // secure-storage 只强制读取底线 read-local；不强迫只读插件申请写权限。
        let mut m = seed_manifest();
        m.permissions.retain(|p| p.id != "read-local");
        m.needs.insert("secure-storage".into(), NeedLevel::Optional);
        let err = m.validate().unwrap_err();
        assert!(err.contains("secure-storage") && err.contains("read-local"));
        m.permissions.push(Permission {
            id: "read-local".into(),
            why: "读取宿主安全存储".into(),
        });
        assert!(m.validate().is_ok());

        let mut read_only = seed_manifest();
        read_only.permissions.retain(|p| p.id != "write-local-file");
        read_only
            .needs
            .insert("secure-storage".into(), NeedLevel::Optional);
        assert!(
            read_only.validate().is_ok(),
            "只读使用安全存储不应强制 write-local-file"
        );

        // local-inference / notifications / background-jobs 仅宿主能力门，不新增权限映射。
        for need in ["local-inference", "notifications", "background-jobs"] {
            let mut m = seed_manifest();
            m.needs.insert(need.into(), NeedLevel::Optional);
            assert!(m.validate().is_ok(), "{need} 不应强制额外权限");
        }
    }

    #[test]
    fn background_jobs_manifest_rules() {
        let mut base = seed_manifest();
        base.needs
            .insert("background-jobs".into(), NeedLevel::Required);
        base.background_jobs = vec![job_spec("reindex", "read-local")];
        assert!(base.validate().is_ok());
        assert_eq!(
            base.background_jobs[0].max_runtime_ms,
            jobs::DEFAULT_BACKGROUND_JOB_RUNTIME_MS
        );

        let mut no_need = base.clone();
        no_need.needs.remove("background-jobs");
        assert!(no_need
            .validate()
            .unwrap_err()
            .contains("needs.background-jobs"));

        let mut remote = base.clone();
        remote.runs = "remote-entry".into();
        assert!(remote.validate().unwrap_err().contains("backgroundJobs"));

        let mut undeclared_permission = base.clone();
        undeclared_permission.background_jobs[0].permission = "network".into();
        let err = undeclared_permission.validate().unwrap_err();
        assert!(err.contains("backgroundJobs") && err.contains("permissions"));

        let mut dup = base.clone();
        dup.background_jobs.push(job_spec("reindex", "read-local"));
        assert!(dup.validate().unwrap_err().contains("重复"));

        let mut too_many = base.clone();
        too_many.background_jobs = (0..=jobs::MAX_BACKGROUND_JOBS_PER_PLUGIN)
            .map(|index| job_spec(&format!("job-{index}"), "read-local"))
            .collect();
        assert!(too_many.validate().unwrap_err().contains("最多"));

        let mut bad_runtime = base.clone();
        bad_runtime.background_jobs[0].max_runtime_ms = jobs::MAX_BACKGROUND_JOB_RUNTIME_MS + 1;
        assert!(bad_runtime.validate().unwrap_err().contains("maxRuntimeMs"));

        let mut bad_runs = base.clone();
        bad_runs.background_jobs[0].max_runs_per_hour = 0;
        assert!(bad_runs.validate().unwrap_err().contains("maxRunsPerHour"));

        let mut bad_output = base.clone();
        bad_output.background_jobs[0].max_output_bytes = jobs::MAX_BACKGROUND_JOB_OUTPUT_BYTES + 1;
        assert!(bad_output
            .validate()
            .unwrap_err()
            .contains("maxOutputBytes"));

        let mut bad_title = base.clone();
        bad_title.background_jobs[0].title = "标题\n伪造日志".into();
        assert!(bad_title.validate().unwrap_err().contains("控制字符"));

        let mut bad_id = base.clone();
        bad_id.background_jobs[0].id = "Bad_ID".into();
        assert!(bad_id.validate().unwrap_err().contains("backgroundJobs.id"));

        let parsed = serde_json::from_str::<BackgroundJobSpec>(
            r#"{"id":"x","title":"任务","purpose":"用途","permission":"read-local","hidden":true}"#,
        );
        assert!(parsed.is_err(), "任务声明不能藏未知隐藏字段");
    }

    fn public_page_manifest() -> Manifest {
        let mut m = seed_manifest();
        m.needs.insert("public-entry".into(), NeedLevel::Required);
        m.permissions.push(Permission {
            id: "network".into(),
            why: "把声明的公开只读页经 /p/ 路由对外提供".into(),
        });
        m.actions = vec![ActionSpec {
            id: "public-page".into(),
            title: "公开页".into(),
            purpose: "返回公开只读页的结构化页面文档".into(),
            permission: Some("read-local".into()),
            input: json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "additionalProperties": false
            }),
            output: json!({ "type": "object" }),
            side_effect: "read".into(),
            confirm: false,
            binding: Some(ActionBinding {
                entry: "app".into(),
            }),
        }];
        m.public_pages = vec![PublicPageSpec {
            path: "/p/demo".into(),
            title: "演示公开页".into(),
            action: "public-page".into(),
        }];
        m
    }

    #[test]
    fn public_pages_manifest_rules() {
        let base = public_page_manifest();
        assert!(base.validate().is_ok());
        assert_eq!(base.public_page("/p/demo").unwrap().action, "public-page");
        assert!(base.public_page("/p/missing").is_none());
        assert!(base.declares_public_pages());

        // 路径必须位于 /p/ 命名空间且为规范小写分段。
        for bad_path in [
            "/demo",
            "/p/",
            "/p",
            "/p/Demo",
            "/p/demo/",
            "/p//demo",
            "/p/../demo",
            "/p/a.b",
            "/p/demo?x=1",
        ] {
            let mut m = base.clone();
            m.public_pages[0].path = bad_path.into();
            assert!(m.validate().is_err(), "非法公开路径应被拒绝：{bad_path}");
        }
        let mut bad_double = base.clone();
        bad_double.public_pages.push(PublicPageSpec {
            path: "/p/demo".into(),
            title: "重复".into(),
            action: "public-page".into(),
        });
        assert!(bad_double.validate().unwrap_err().contains("重复"));

        // 需要 public-entry 能力声明（并映射 network 权限）。
        let mut no_need = base.clone();
        no_need.needs.remove("public-entry");
        assert!(no_need
            .validate()
            .unwrap_err()
            .contains("needs.public-entry"));
        let mut no_network = base.clone();
        no_network.permissions.retain(|p| p.id != "network");
        let err = no_network.validate().unwrap_err();
        assert!(
            err.contains("public-entry") && err.contains("network"),
            "{err}"
        );

        // 远程入口、缺少 main / js-runtime 都被拒绝。
        let mut remote_with_network = base.clone();
        remote_with_network.runs = "remote-entry".into();
        remote_with_network
            .needs
            .insert("network".into(), NeedLevel::Required);
        remote_with_network.data.where_ = "remote-owner".into();
        remote_with_network.data.operator = Some("运营者".into());
        remote_with_network.remote_endpoint = Some("https://remote.example.test/api".into());
        assert!(remote_with_network.validate().is_err());
        let mut no_main = base.clone();
        no_main.main = None;
        assert!(no_main.validate().unwrap_err().contains("main"));
        let mut no_js = base.clone();
        no_js.needs.remove("js-runtime");
        assert!(no_js.validate().unwrap_err().contains("js-runtime"));

        // 动作必须是已声明的只读、免确认、app 绑定动作。
        let mut unknown_action = base.clone();
        unknown_action.public_pages[0].action = "nope".into();
        assert!(unknown_action.validate().unwrap_err().contains("actions"));

        let mut write_action = base.clone();
        write_action.actions[0].side_effect = "local-write".into();
        write_action.actions[0].confirm = true;
        assert!(write_action.validate().unwrap_err().contains("sideEffect"));

        let mut confirm_action = base.clone();
        confirm_action.actions[0].confirm = true;
        assert!(confirm_action
            .validate()
            .unwrap_err()
            .contains("confirm = false"));

        let mut unbound = base.clone();
        unbound.actions[0].binding = None;
        assert!(unbound.validate().unwrap_err().contains("binding.entry"));

        // 标题与数量上限。
        let mut bad_title = base.clone();
        bad_title.public_pages[0].title = "  ".into();
        assert!(bad_title.validate().unwrap_err().contains("title"));
        let mut too_many = base.clone();
        too_many.public_pages = (0..=MAX_PUBLIC_PAGES_PER_PLUGIN)
            .map(|index| PublicPageSpec {
                path: format!("/p/page-{index}"),
                title: "页".into(),
                action: "public-page".into(),
            })
            .collect();
        assert!(too_many.validate().unwrap_err().contains("最多"));

        // 严格字段：未知字段拒绝。
        let parsed = serde_json::from_str::<PublicPageSpec>(
            r#"{"path":"/p/demo","title":"页","action":"public-page","hidden":true}"#,
        );
        assert!(parsed.is_err());
        // 未知字段在清单整体解析中也拒绝。
        let mut value = serde_json::to_value(&base).unwrap();
        value["publicPages"][0]["hidden"] = json!(true);
        assert!(serde_json::from_value::<Manifest>(value).is_err());
    }

    #[test]
    fn builtin_public_notice_manifest_declares_public_readonly_page() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("plugins")
            .join("public-notice")
            .join("plugin.json");
        let manifest = Manifest::from_file(&path).expect("public-notice manifest should be valid");
        assert_eq!(manifest.id, "public-notice");
        assert!(manifest.declares_public_pages());
        let page = manifest
            .public_page("/p/notice")
            .expect("public page route");
        assert_eq!(page.action, "render-notice");
        assert!(manifest.needs.contains_key("public-entry"));
        assert!(manifest.declares_permission("network"));
        let action = manifest
            .actions
            .iter()
            .find(|item| item.id == "render-notice")
            .unwrap();
        assert_eq!(action.side_effect, "read");
        assert!(!action.confirm);
    }

    fn event_subscription_manifest() -> Manifest {
        let mut m = public_page_manifest();
        m.public_pages.clear();
        m.needs.remove("public-entry");
        m.permissions.retain(|p| p.id != "network");
        m.actions = vec![ActionSpec {
            id: "on-task".into(),
            title: "任务回执".into(),
            purpose: "处理宿主任务事件并返回摘要".into(),
            permission: Some("read-local".into()),
            input: json!({
                "type": "object",
                "required": ["kind", "atMs", "payload"],
                "properties": {
                    "kind": { "type": "string" },
                    "atMs": { "type": "integer" },
                    "payload": { "type": "object" }
                },
                "additionalProperties": false
            }),
            output: json!({ "type": "object" }),
            side_effect: "read".into(),
            confirm: false,
            binding: Some(ActionBinding {
                entry: "app".into(),
            }),
        }];
        m.events = vec![EventSpec {
            id: "task-ok".into(),
            event: "task.succeeded".into(),
            action: "on-task".into(),
            title: "任务成功回执".into(),
            purpose: "记录任务成功事件".into(),
        }];
        m
    }

    #[test]
    fn event_subscriptions_manifest_rules() {
        let base = event_subscription_manifest();
        assert!(base.validate().is_ok());
        assert!(base.declares_events());
        assert!(host_event_kind_known("task.succeeded"));
        assert!(!host_event_kind_known("plugin.unknown.event"));
        assert_eq!(
            host_event_meta("backup.scheduled.failed"),
            Some(("定时备份失败", "定时备份失败并记录失败状态"))
        );

        // 只能订阅宿主事件白名单。
        let mut unknown_event = base.clone();
        unknown_event.events[0].event = "evil.event".into();
        let err = unknown_event.validate().unwrap_err();
        assert!(
            err.contains("未知宿主事件") && err.contains("task.succeeded"),
            "{err}"
        );

        // id 规则与唯一性、数量上限。
        let long_id = "a".repeat(49);
        for bad_id in ["", "Task-OK", "task_ok", "-task", long_id.as_str()] {
            let mut m = base.clone();
            m.events[0].id = bad_id.into();
            assert!(m.validate().is_err(), "非法订阅 id 应被拒绝：{bad_id}");
        }
        let mut dup = base.clone();
        dup.events.push(EventSpec {
            id: "task-ok".into(),
            event: "task.failed".into(),
            action: "on-task".into(),
            title: "重复".into(),
            purpose: "重复 id".into(),
        });
        assert!(dup.validate().unwrap_err().contains("重复"));
        let mut too_many = base.clone();
        too_many.events = (0..=MAX_EVENTS_PER_PLUGIN)
            .map(|index| EventSpec {
                id: format!("ev-{index}"),
                event: "task.succeeded".into(),
                action: "on-task".into(),
                title: "事件".into(),
                purpose: "用途".into(),
            })
            .collect();
        assert!(too_many.validate().unwrap_err().contains("最多"));

        // 标题/用途校验。
        let mut bad_title = base.clone();
        bad_title.events[0].title = "  ".into();
        assert!(bad_title.validate().unwrap_err().contains("title"));
        let mut bad_purpose = base.clone();
        bad_purpose.events[0].purpose = "x".repeat(201);
        assert!(bad_purpose.validate().unwrap_err().contains("purpose"));

        // 动作必须已声明，且为只读、免确认、app 绑定动作。
        let mut unknown_action = base.clone();
        unknown_action.events[0].action = "nope".into();
        assert!(unknown_action.validate().unwrap_err().contains("actions"));
        let mut write_action = base.clone();
        write_action.actions[0].side_effect = "local-write".into();
        write_action.actions[0].confirm = true;
        assert!(write_action.validate().unwrap_err().contains("sideEffect"));
        let mut confirm_action = base.clone();
        confirm_action.actions[0].confirm = true;
        assert!(confirm_action
            .validate()
            .unwrap_err()
            .contains("confirm = false"));
        let mut unbound = base.clone();
        unbound.actions[0].binding = None;
        assert!(unbound.validate().unwrap_err().contains("binding.entry"));

        // 严格字段：未知字段拒绝。
        let parsed = serde_json::from_str::<EventSpec>(
            r#"{"id":"a","event":"task.succeeded","action":"on-task","title":"t","purpose":"p","hidden":true}"#,
        );
        assert!(parsed.is_err());
        let mut value = serde_json::to_value(&base).unwrap();
        value["events"][0]["hidden"] = json!(true);
        assert!(serde_json::from_value::<Manifest>(value).is_err());
    }

    #[test]
    fn publish_events_manifest_rules() {
        let mut base = event_subscription_manifest();
        base.publish_events = vec![PublishEventSpec {
            id: "order-created".into(),
            title: "订单已创建".into(),
            purpose: "发布订单摘要元信息".into(),
            permission: Some("read-local".into()),
        }];
        assert!(base.validate().is_ok());
        assert!(base.declares_publishes());
        assert_eq!(
            base.published_event("order-created").unwrap().title,
            "订单已创建"
        );
        assert!(base.published_event("missing").is_none());
        assert_eq!(
            base.published_event_kind("order-created").as_deref(),
            Some("plugin.notes.order-created")
        );
        assert_eq!(
            plugin_event_kind("notes", "order-created"),
            "plugin.notes.order-created"
        );
        assert_eq!(
            parse_plugin_event_kind("plugin.notes.order-created"),
            Some(("notes", "order-created"))
        );
        assert!(!is_plugin_event_kind("plugin.notes"));
        assert!(!is_plugin_event_kind("plugin.Bad.order-created"));
        assert!(event_kind_known("task.succeeded"));
        assert!(event_kind_known("plugin.notes.order-created"));
        assert!(!event_kind_known("plugin.notes"));

        // 订阅白名单扩展：可订阅插件自定义事件，但形似而非法的 kind 仍被拒绝。
        let mut subscribed = base.clone();
        subscribed.events[0].event = "plugin.publisher-demo.order-created".into();
        assert!(subscribed.validate().is_ok());
        let mut malformed = base.clone();
        malformed.events[0].event = "plugin.bad".into();
        assert!(malformed.validate().unwrap_err().contains("未知宿主事件"));

        // id 规则与唯一性、数量上限。
        let long_id = "a".repeat(49);
        for bad_id in [
            "",
            "Order-Created",
            "order_created",
            "-order",
            long_id.as_str(),
        ] {
            let mut m = base.clone();
            m.publish_events[0].id = bad_id.into();
            assert!(m.validate().is_err(), "非法发布事件 id 应被拒绝：{bad_id}");
        }
        let mut dup = base.clone();
        dup.publish_events.push(PublishEventSpec {
            id: "order-created".into(),
            title: "重复".into(),
            purpose: "重复 id".into(),
            permission: None,
        });
        assert!(dup.validate().unwrap_err().contains("重复"));
        let mut too_many = base.clone();
        too_many.publish_events = (0..=MAX_PUBLISHED_EVENTS_PER_PLUGIN)
            .map(|index| PublishEventSpec {
                id: format!("ev-{index}"),
                title: "事件".into(),
                purpose: "用途".into(),
                permission: None,
            })
            .collect();
        assert!(too_many.validate().unwrap_err().contains("最多"));

        // 标题/用途/权限校验。
        let mut bad_title = base.clone();
        bad_title.publish_events[0].title = "  ".into();
        assert!(bad_title.validate().unwrap_err().contains("title"));
        let mut bad_purpose = base.clone();
        bad_purpose.publish_events[0].purpose = "x".repeat(201);
        assert!(bad_purpose.validate().unwrap_err().contains("purpose"));
        let mut undeclared_permission = base.clone();
        undeclared_permission.publish_events[0].permission = Some("network".into());
        assert!(undeclared_permission
            .validate()
            .unwrap_err()
            .contains("permissions"));

        // 仅本机应用插件可声明发布事件。
        let mut no_main = base.clone();
        no_main.main = None;
        assert!(no_main.validate().unwrap_err().contains("main"));
        let mut no_js = base.clone();
        no_js.needs.remove("js-runtime");
        assert!(no_js.validate().unwrap_err().contains("js-runtime"));
        let mut no_read = base.clone();
        no_read.permissions.retain(|item| item.id != "read-local");
        let err = no_read.validate().unwrap_err();
        assert!(err.contains("read-local"), "{err}");

        // 严格字段：未知字段拒绝。
        let parsed = serde_json::from_str::<PublishEventSpec>(
            r#"{"id":"order-created","title":"t","purpose":"p","hidden":true}"#,
        );
        assert!(parsed.is_err());
        let mut value = serde_json::to_value(&base).unwrap();
        value["publishEvents"][0]["hidden"] = json!(true);
        assert!(serde_json::from_value::<Manifest>(value).is_err());
    }

    #[test]
    fn plugin_block_declarations_validate_strictly() {
        let mut base = seed_manifest();
        base.blocks.push(PluginBlockSpec {
            id: "callout".into(),
            title: "提示框".into(),
            purpose: "在页面文档中展示带标题的提示信息".into(),
            fields: vec![
                PluginBlockFieldSpec {
                    name: "title".into(),
                    label: "标题".into(),
                    required: true,
                    max_chars: 80,
                    multiline: false,
                },
                PluginBlockFieldSpec {
                    name: "text".into(),
                    label: "正文".into(),
                    required: false,
                    max_chars: 400,
                    multiline: true,
                },
            ],
        });
        assert!(base.validate().is_ok());
        assert_eq!(plugin_block_key("notes", "callout"), "plugin/notes/callout");
        assert!(is_valid_plugin_block_id("callout-2"));
        assert!(!is_valid_plugin_block_id("-callout"));
        assert!(is_valid_block_field_name("body_text"));
        assert!(!is_valid_block_field_name("Body"));

        let mut too_many = base.clone();
        too_many.blocks = (0..=MAX_BLOCKS_PER_PLUGIN)
            .map(|index| PluginBlockSpec {
                id: format!("block-{index}"),
                title: "块".into(),
                purpose: "用途".into(),
                fields: vec![PluginBlockFieldSpec {
                    name: "text".into(),
                    label: "正文".into(),
                    required: false,
                    max_chars: 400,
                    multiline: false,
                }],
            })
            .collect();
        assert!(too_many.validate().unwrap_err().contains("最多"));

        let mut remote = base.clone();
        remote.runs = "remote-entry".into();
        remote.needs.insert("network".into(), NeedLevel::Required);
        remote.data.where_ = "remote-owner".into();
        remote.data.operator = Some("远程运营者".into());
        remote.remote_endpoint = Some("https://remote.example.test/api".into());
        remote.permissions.push(Permission {
            id: "network".into(),
            why: "连接远程服务".into(),
        });
        assert!(remote.validate().unwrap_err().contains("远程入口"));

        let mut dup = base.clone();
        dup.blocks.push(base.blocks[0].clone());
        assert!(dup.validate().unwrap_err().contains("重复"));
        let mut bad_id = base.clone();
        bad_id.blocks[0].id = "Bad_Id".into();
        assert!(bad_id.validate().unwrap_err().contains("blocks.id"));
        let mut bad_title = base.clone();
        bad_title.blocks[0].title = "  ".into();
        assert!(bad_title.validate().unwrap_err().contains("title"));
        let mut bad_purpose = base.clone();
        bad_purpose.blocks[0].purpose = "x".repeat(201);
        assert!(bad_purpose.validate().unwrap_err().contains("purpose"));
        let mut empty_fields = base.clone();
        empty_fields.blocks[0].fields.clear();
        assert!(empty_fields.validate().unwrap_err().contains("字段"));
        let mut bad_field = base.clone();
        bad_field.blocks[0].fields[0].name = "Title".into();
        assert!(bad_field.validate().unwrap_err().contains("字段名"));
        let mut dup_field = base.clone();
        dup_field.blocks[0].fields[1].name = "title".into();
        assert!(dup_field.validate().unwrap_err().contains("字段名重复"));
        let mut bad_label = base.clone();
        bad_label.blocks[0].fields[0].label = "x".repeat(41);
        assert!(bad_label.validate().unwrap_err().contains("label"));
        let mut bad_max = base.clone();
        bad_max.blocks[0].fields[0].max_chars = 0;
        assert!(bad_max.validate().unwrap_err().contains("maxChars"));

        assert!(serde_json::from_str::<PluginBlockSpec>(
            r#"{"id":"callout","title":"t","purpose":"p","fields":[],"hidden":true}"#
        )
        .is_err());
        let mut value = serde_json::to_value(&base).unwrap();
        value["blocks"][0]["hidden"] = json!(true);
        assert!(serde_json::from_value::<Manifest>(value).is_err());
    }

    #[test]
    fn builtin_task_receipt_manifest_declares_event_subscriptions() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("plugins")
            .join("task-receipt")
            .join("plugin.json");
        let manifest = Manifest::from_file(&path).expect("task-receipt manifest should be valid");
        assert_eq!(manifest.id, "task-receipt");
        assert!(manifest.declares_events());
        let events: Vec<&str> = manifest
            .events
            .iter()
            .map(|event| event.event.as_str())
            .collect();
        assert_eq!(events, vec!["task.succeeded", "task.failed"]);
        assert!(manifest
            .events
            .iter()
            .all(|event| event.action == "record-task-event"));
        let action = manifest
            .actions
            .iter()
            .find(|item| item.id == "record-task-event")
            .unwrap();
        assert_eq!(action.side_effect, "read");
        assert!(!action.confirm);
    }
}
