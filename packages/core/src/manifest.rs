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
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
