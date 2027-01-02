//! 路由绑定表（后置配置）：一台后端、多个主机 / 路径入口绑定不同业务面与前端。
//!
//! - 数据源唯一：站点目录 `config/routes.json`（安装后由运维创建或由控制台写入；升级不触碰），
//!   未配置时使用内置默认绑定（纯路径模型，与历史行为一致）；`HIVEPOST_BASE_DOMAIN` 退化为
//!   「一键展开 `space.<base>` / `studio.<base>` 两条绑定」的便捷写法（与 `routes.json` 互斥）。
//! - 每个绑定 = `(host, pathPrefix)` 挂载点 → 业务面 `surface`（+ 预留 `frontend`）；
//!   host 为 `*` 表示任意经基础 Host 守卫放行的主机，精确主机必须在绑定表中出现才可访问。
//! - 解析是纯函数 [`RoutingTable::resolve`]：在路由匹配之前执行，输出内部路径改写
//!   （挂载前缀 → 业务面原生基路径）、规范跳转（非 canonical 绑定 / 未归属路径回主域名）或拒绝
//!   （未绑定主机、未开放接口、只读业务面上的写请求）。
//! - 规范地址生成 [`RoutingTable::canonical_url`] / [`RoutingTable::local_location`] 供
//!   `canonical`、RSS、站点地图、旧 handle 跳转等统一调用，不再在各处硬编码 URL 形态。
//! - 热加载：[`RoutingStore`] 在每次请求检查文件指纹；新内容校验通过即整体原子替换，
//!   非法内容保留上一份有效表（启动期非法则 fail-closed 拒绝启动）。

use axum::http::{header, HeaderMap, Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

/// 规范站点主机环境变量（`example.com` 或 `localhost:4318`；与 `config/routes.json` 互斥）。
pub const BASE_DOMAIN_ENV: &str = "HIVEPOST_BASE_DOMAIN";
/// `space.<base>` 与 `studio.<base>` 前缀（仅 `HIVEPOST_BASE_DOMAIN` 展开时使用）。
pub const SPACE_LABEL: &str = "space";
pub const STUDIO_LABEL: &str = "studio";

const MAX_HOST_LEN: usize = 253;
const MAX_PATH_PREFIX_LEN: usize = 64;
const MIN_HANDLE_LEN: usize = 3;
const MAX_HANDLE_LEN: usize = 32;

/// `space.<base>` 顶层单段保留名：与主域名既有路由同名的路径一律回主域名，不当作 handle 解析。
const RESERVED_SEGMENTS: &[&str] = &[
    "account",
    "api",
    "apps",
    "assets",
    "c",
    "console",
    "favicon",
    "feed",
    "login",
    "logout",
    "mcp",
    "media",
    "metrics",
    "p",
    "readyz",
    "robots",
    "sitemap",
    "space",
    "studio",
    "workspace",
    "healthz",
];

/// 租户子域保留 label（`{handle}.<base>` 不能用这些名字）：系统/业务既有子域、接口前缀、
/// 常见 DNS/邮件基础设施与保留公开 handle。完整列表以代码为准。
pub const RESERVED_TENANT_LABELS: &[&str] = &[
    "about",
    "account",
    "accounts",
    "admin",
    "agent",
    "api",
    "app",
    "apps",
    "assets",
    "auth",
    "c",
    "cdn",
    "console",
    "dns",
    "favicon",
    "feed",
    "healthz",
    "help",
    "home",
    "imap",
    "index",
    "install",
    "login",
    "logout",
    "mail",
    "mcp",
    "media",
    "metrics",
    "ns",
    "ns1",
    "ns2",
    "null",
    "p",
    "privacy",
    "readyz",
    "robots",
    "root",
    "security",
    "setup",
    "sitemap",
    "smtp",
    "space",
    "static",
    "status",
    "studio",
    "support",
    "system",
    "terms",
    "undefined",
    "webmail",
    "workspace",
    "workspaces",
    "www",
];

/// 业务面（后端能力与权限边界）；`frontend` 预留自定义前端包，本切片只支持各业务面默认前端。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Surface {
    PublicSite,
    Space,
    Studio,
    Account,
    Workspace,
    Console,
}

impl Surface {
    pub const ALL: [Surface; 6] = [
        Surface::PublicSite,
        Surface::Space,
        Surface::Studio,
        Surface::Account,
        Surface::Workspace,
        Surface::Console,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "public-site" => Some(Surface::PublicSite),
            "space" => Some(Surface::Space),
            "studio" => Some(Surface::Studio),
            "account" => Some(Surface::Account),
            "workspace" => Some(Surface::Workspace),
            "console" => Some(Surface::Console),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Surface::PublicSite => "public-site",
            Surface::Space => "space",
            Surface::Studio => "studio",
            Surface::Account => "account",
            Surface::Workspace => "workspace",
            Surface::Console => "console",
        }
    }

    /// 业务面在路由器中的原生路径基（内部路由与处理函数使用的路径前缀）。
    pub fn native_base(&self) -> &'static str {
        match self {
            Surface::PublicSite => "/",
            Surface::Space => "/space",
            Surface::Studio => "/studio",
            Surface::Account => "/account",
            Surface::Workspace => "/workspace",
            Surface::Console => "/console",
        }
    }

    /// 默认前端标识（`frontend` 字段当前只接受该值）。
    pub fn default_frontend(&self) -> &'static str {
        match self {
            Surface::PublicSite => "theme",
            Surface::Space => "public",
            Surface::Studio => "studio",
            Surface::Account => "account",
            Surface::Workspace => "workspace",
            Surface::Console => "console",
        }
    }

    /// 只读业务面（公开空间：仅 GET/HEAD，不接受写请求）。
    pub fn read_only(&self) -> bool {
        matches!(self, Surface::Space)
    }

    /// 原生路径是否属于该业务面的「别名直通」（`/studio`、`/console/*`、`/account`、`/workspace`）。
    fn owns_native_alias(&self, path: &str) -> bool {
        match self {
            Surface::PublicSite => true,
            Surface::Space => false,
            Surface::Studio => path == "/studio" || path == "/studio/",
            Surface::Account => path == "/account" || path == "/account/",
            Surface::Workspace => path == "/workspace" || path == "/workspace/",
            Surface::Console => path == "/console" || path.starts_with("/console/"),
        }
    }

    /// 相对路径（不含前导 `/`）是否归该业务面所有。
    fn owns_relative(&self, rel: &str) -> bool {
        match self {
            Surface::PublicSite => true,
            Surface::Space => space_rel(rel),
            Surface::Console => rel.starts_with("plugin/"),
            Surface::Studio | Surface::Account | Surface::Workspace => false,
        }
    }

    /// 业务面自有接口（仅精确主机绑定受限时按此判断；主域名 / `*` 主机保持既有全量路由）。
    fn owns_api(&self, path: &str) -> bool {
        match self {
            Surface::PublicSite => {
                path.starts_with("/api/auth/")
                    || path.starts_with("/api/external/")
                    || path.starts_with("/api/integrations/")
                    || path.starts_with("/api/agent-bridge/")
                    || matches!(path, "/mcp" | "/metrics")
            }
            Surface::Space => false,
            Surface::Studio => {
                path.starts_with("/api/studio/")
                    || matches!(path, "/api/auth/me" | "/api/auth/logout")
            }
            Surface::Account => {
                path.starts_with("/api/account/")
                    || matches!(
                        path,
                        "/api/auth/me"
                            | "/api/auth/password"
                            | "/api/auth/totp/setup"
                            | "/api/auth/totp/confirm"
                            | "/api/auth/totp/disable"
                            | "/api/auth/logout"
                    )
            }
            Surface::Workspace => {
                path == "/api/agent"
                    || path.starts_with("/api/agent/")
                    || path == "/api/workspaces"
                    || path.starts_with("/api/workspaces/")
                    || path.starts_with("/api/account/")
                    || path == "/api/invitations"
                    || path.starts_with("/api/invitations/")
                    || matches!(path, "/api/auth/me" | "/api/auth/logout")
            }
            Surface::Console => {
                path.starts_with("/api/console/")
                    || path.starts_with("/api/platform/admin/")
                    || path == "/api/themes"
                    || path.starts_with("/api/themes/")
                    || path == "/api/apps"
                    || path.starts_with("/api/apps/")
                    || matches!(path, "/api/auth/me" | "/api/auth/logout")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum HostSpec {
    /// `*`：任意经基础 Host 守卫放行的主机（默认路径模型与主域名路径绑定）。
    Any,
    /// 精确主机（含可选端口，小写）。
    Exact(String),
    /// 通配主机（`*.domain[:port]`，`base_authority` 为去掉 `*.` 的主机[:端口]）：
    /// 仅用于租户只读空间主机，子域 label 即公开 handle。
    Wildcard {
        base_authority: String,
        base_host: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionScope {
    /// 默认：会话 Cookie 主机绑定（不设 `Domain`）。
    HostOnly,
    /// 显式共享到规范主域名：会话 Cookie 追加 `Domain=<主域名>`（父域下所有子域共享登录态）。
    SharedParent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    id: String,
    host: HostSpec,
    path_prefix: String,
    surface: Surface,
    canonical: bool,
    session_scope: SessionScope,
    /// 自定义域绑定的租户公开 handle（仅精确主机 + `space` 只读面 + 根挂载）；通配主机留空由子域推导。
    handle: Option<String>,
}

impl Binding {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn surface(&self) -> Surface {
        self.surface
    }

    pub fn canonical(&self) -> bool {
        self.canonical
    }

    /// 精确主机（`None` 表示 `*` 或通配主机）。
    pub fn host(&self) -> Option<&str> {
        match &self.host {
            HostSpec::Exact(value) => Some(value),
            HostSpec::Any | HostSpec::Wildcard { .. } => None,
        }
    }

    /// 自定义域绑定的租户 handle（仅精确主机绑定显式配置时存在）。
    pub fn handle(&self) -> Option<&str> {
        self.handle.as_deref()
    }

    pub fn path_prefix(&self) -> &str {
        &self.path_prefix
    }

    /// 租户主机绑定（通配 `*.base` 或显式 `handle` 的自定义域）：不计入站点级每业务面 canonical 计数。
    fn is_tenant(&self) -> bool {
        matches!(self.host, HostSpec::Wildcard { .. }) || self.handle.is_some()
    }
}

/// 当前生效绑定表的来源（控制台「路由与域名」只读视图展示，并据此决定能否写回 `routes.json`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingSource {
    /// 未配置 `routes.json` 且未启用环境变量：内置纯路径默认表。
    BuiltinDefault,
    /// `HIVEPOST_BASE_DOMAIN` 展开的内置表（与 `routes.json` 互斥，控制台只读）。
    BaseDomainEnv,
    /// 站点 `config/routes.json`（运维或控制台写入）。
    RoutesFile,
}

impl RoutingSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            RoutingSource::BuiltinDefault => "builtin-default",
            RoutingSource::BaseDomainEnv => "base-domain-env",
            RoutingSource::RoutesFile => "routes-file",
        }
    }
}

/// 绑定表对外只读/编辑视图（结构化字段，序列化为 `routes.json` 同形 JSON）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingView {
    pub id: String,
    pub host: String,
    pub path_prefix: String,
    pub surface: String,
    pub canonical: bool,
    pub session_scope: String,
    /// 自定义域绑定的租户公开 handle（普通绑定省略该字段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
}

/// 整张绑定表的对外视图（顶层 `schema`/`primaryHost`/`aliasRedirect` + `bindings[]`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingTableView {
    pub schema: u32,
    pub primary_host: Option<String>,
    pub alias_redirect: String,
    pub bindings: Vec<BindingView>,
}

/// 主机分发决策。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostAction {
    /// 继续进入宿主路由；`rewritten_path` 为内部改写后的路径（不含查询串，查询串原样保留）。
    Continue { rewritten_path: Option<String> },
    /// 规范跳转：`302` 需配 `Cache-Control: no-store`，`301` 允许浏览器缓存。
    Redirect {
        location: String,
        status: StatusCode,
    },
    /// 拒绝：JSON `{code,error}`。
    Reject {
        status: StatusCode,
        code: &'static str,
        message: &'static str,
    },
}

/// 主机间登录交接目标主机判定结果（纯路由判断，不触碰数据库）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffTarget {
    /// 规范主域名或非租户精确主机绑定（`nextPath` 沿用既有登录 next 白名单）。
    Host(String),
    /// 租户主机（通配 `{handle}.<base>` 派生或自定义域精确主机）：`handle` 需由调用方校验为
    /// 某启用账号的当前公开 handle，且 `nextPath` 仅接受 `/`（或缺省）。
    Tenant { host: String, handle: String },
}

impl HandoffTarget {
    /// 规范化后的目标主机 authority（含可选端口，小写）。
    pub fn host(&self) -> &str {
        match self {
            HandoffTarget::Host(host) => host,
            HandoffTarget::Tenant { host, .. } => host,
        }
    }

    /// 租户目标用于后续校验的 handle；非租户目标为 `None`。
    pub fn tenant_handle(&self) -> Option<&str> {
        match self {
            HandoffTarget::Host(_) => None,
            HandoffTarget::Tenant { handle, .. } => Some(handle),
        }
    }
}

/// 已校验、归一化的路由绑定表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingTable {
    bindings: Vec<Binding>,
    primary_authority: Option<String>,
    cookie_domain: Option<String>,
    alias_status: StatusCode,
}

impl RoutingTable {
    /// 内置默认绑定（纯路径模型）：任意基础允许主机上 `/`、`/space`、`/studio`、`/account`、
    /// `/workspace`、`/console` 各自原生挂载，全部 canonical，主机绑定 Cookie。
    pub fn built_in_defaults() -> Self {
        Self {
            bindings: default_path_bindings(SessionScope::HostOnly),
            primary_authority: None,
            cookie_domain: None,
            alias_status: StatusCode::FOUND,
        }
    }

    /// `HIVEPOST_BASE_DOMAIN` 便捷展开：主域名路径绑定（`space`/`studio` 路径转为非 canonical
    /// 跳转）＋ `space.<base>`、`studio.<base>` 两条精确主机 canonical 绑定，会话共享父域。
    pub fn from_base_domain(raw: &str) -> Result<Self, String> {
        let (base_authority, base_host) =
            parse_host_authority(raw).map_err(|e| format!("{BASE_DOMAIN_ENV} 不合法：{e}"))?;
        let port_suffix = base_authority
            .strip_prefix(&base_host)
            .unwrap_or("")
            .to_string();
        let space_authority = format!("{SPACE_LABEL}.{base_host}{port_suffix}");
        let studio_authority = format!("{STUDIO_LABEL}.{base_host}{port_suffix}");
        let scope = SessionScope::SharedParent;
        let mut bindings = Vec::new();
        for (id, prefix, surface, canonical) in [
            ("base-public-site", "/", Surface::PublicSite, true),
            ("base-space-path", "/space", Surface::Space, false),
            ("base-studio-path", "/studio", Surface::Studio, false),
            ("base-account-path", "/account", Surface::Account, true),
            (
                "base-workspace-path",
                "/workspace",
                Surface::Workspace,
                true,
            ),
            ("base-console-path", "/console", Surface::Console, true),
        ] {
            bindings.push(Binding {
                id: id.to_string(),
                host: HostSpec::Any,
                path_prefix: prefix.to_string(),
                surface,
                canonical,
                session_scope: scope,
                handle: None,
            });
        }
        for (id, host, surface) in [
            ("space-host", space_authority, Surface::Space),
            ("studio-host", studio_authority, Surface::Studio),
        ] {
            bindings.push(Binding {
                id: id.to_string(),
                host: HostSpec::Exact(host),
                path_prefix: "/".to_string(),
                surface,
                canonical: true,
                session_scope: scope,
                handle: None,
            });
        }
        // 租户子域通配：`{handle}.<base>` 映射到该 handle 的只读公开空间。
        bindings.push(Binding {
            id: "tenant-space-host".to_string(),
            host: HostSpec::Wildcard {
                base_authority: base_authority.clone(),
                base_host: base_host.clone(),
            },
            path_prefix: "/".to_string(),
            surface: Surface::Space,
            canonical: true,
            session_scope: scope,
            handle: None,
        });
        Ok(Self {
            bindings,
            primary_authority: Some(base_authority),
            cookie_domain: Some(base_host),
            alias_status: StatusCode::FOUND,
        })
    }

    /// 解析并校验 `config/routes.json` 文本。
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let file: RoutesFile = serde_json::from_str(raw)
            .map_err(|e| format!("不是合法 JSON 或包含未知字段/类型不符：{e}"))?;
        file.into_table()
    }

    /// 生效的规范主域名（显式 `primaryHost` 或 `public-site` 精确 canonical 主机）。
    pub fn primary_authority(&self) -> Option<&str> {
        self.primary_authority.as_deref()
    }

    /// 绑定表对外视图（控制台只读视图、编辑草稿与规范化写回共用）。
    pub fn to_view(&self) -> RoutingTableView {
        RoutingTableView {
            schema: 1,
            primary_host: self.primary_authority.clone(),
            alias_redirect: if self.alias_status == StatusCode::MOVED_PERMANENTLY {
                "permanent".to_string()
            } else {
                "temporary".to_string()
            },
            bindings: self
                .bindings
                .iter()
                .map(|binding| BindingView {
                    id: binding.id.clone(),
                    host: host_label(&binding.host),
                    path_prefix: binding.path_prefix.clone(),
                    surface: binding.surface.as_str().to_string(),
                    canonical: binding.canonical,
                    session_scope: match binding.session_scope {
                        SessionScope::HostOnly => "host-only".to_string(),
                        SessionScope::SharedParent => "shared-parent".to_string(),
                    },
                    handle: binding.handle.clone(),
                })
                .collect(),
        }
    }

    /// 规范化 `routes.json` 文本（控制台保存时写回）。
    pub fn to_json_text(&self) -> Result<String, String> {
        serde_json::to_string_pretty(&self.to_view())
            .map_err(|e| format!("序列化路由绑定表失败：{e}"))
    }

    /// 与下一张表比较出的危险变更（控制台保存前要求二次确认）：
    /// - `canonical-removed`：某业务面原 canonical 绑定被删除、降级或更换挂载点/主机；
    /// - `primary-host`：生效的规范主域名变化；
    /// - `shared-parent`：新增或把既有绑定改为 `sessionScope: shared-parent`。
    pub fn dangerous_changes(&self, next: &RoutingTable) -> Vec<&'static str> {
        let mut dangers = Vec::new();
        let canonical_changed = Surface::ALL.iter().any(|surface| {
            match (
                self.canonical_binding(*surface),
                next.canonical_binding(*surface),
            ) {
                (Some(old), Some(new)) => {
                    old.id != new.id || old.host != new.host || old.path_prefix != new.path_prefix
                }
                (Some(_), None) => true,
                (None, _) => false,
            }
        });
        if canonical_changed {
            dangers.push("canonical-removed");
        }
        if self.primary_authority != next.primary_authority {
            dangers.push("primary-host");
        }
        let shared_parent_newly_enabled = next.bindings.iter().any(|binding| {
            binding.session_scope == SessionScope::SharedParent
                && !self.bindings.iter().any(|old| {
                    old.id == binding.id
                        && old.host == binding.host
                        && old.path_prefix == binding.path_prefix
                        && old.session_scope == SessionScope::SharedParent
                })
        });
        if shared_parent_newly_enabled {
            dangers.push("shared-parent");
        }
        // 租户主机绑定（通配 `*.base` 或自定义域 `handle`）的新增/移除/修改：影响租户入口与自定义域归属。
        if self.tenant_signature() != next.tenant_signature() {
            dangers.push("tenant-domain");
        }
        dangers
    }

    fn tenant_signature(&self) -> Vec<(String, String, String, String, String)> {
        let mut signature: Vec<_> = self
            .bindings
            .iter()
            .filter(|binding| binding.is_tenant())
            .map(|binding| {
                (
                    binding.id.clone(),
                    host_label(&binding.host),
                    binding.path_prefix.clone(),
                    binding.surface.as_str().to_string(),
                    binding.handle.clone().unwrap_or_default(),
                )
            })
            .collect();
        signature.sort();
        signature
    }

    /// 精确主机（含 `primaryHost`）与通配租户主机（合法 DNS label）集合；Host/Origin 守卫据此放行。
    pub fn allows_host(&self, host_lower: &str) -> bool {
        self.primary_authority.as_deref() == Some(host_lower)
            || self
                .bindings
                .iter()
                .any(|b| matches!(&b.host, HostSpec::Exact(value) if value == host_lower))
            || self.bindings.iter().any(|b| {
                matches!(&b.host, HostSpec::Wildcard { .. })
                    && wildcard_label(&b.host, host_lower).is_some()
            })
    }

    /// 会话 Cookie 的 `Domain=` 作用域（仅当存在 `sessionScope: shared-parent` 时启用）。
    pub fn cookie_domain(&self) -> Option<&str> {
        self.cookie_domain.as_deref()
    }

    /// 主机间登录交接的目标主机校验与规范化（大小写/非法字符/协议/路径/IP 字面量拒绝）：
    /// 目标是当前生效绑定表的精确主机绑定、规范主域名，或通配租户派生的 `{handle}.<base>[:端口]`
    /// （与 `resolve` 的通配匹配口径一致，保留 `handle` 供调用方做当前公开 handle 的 DB 校验）；
    /// 其它主机（含保留字/非法 label 子域）一律拒绝。此函数为同步纯内存判断，不查询数据库。
    pub fn handoff_target(&self, raw: &str) -> Result<HandoffTarget, String> {
        let (authority, _) = parse_host_authority(raw)?;
        let exact = self
            .bindings
            .iter()
            .any(|b| matches!(&b.host, HostSpec::Exact(value) if value == &authority));
        if self.primary_authority.as_deref() == Some(authority.as_str()) || exact {
            if let Some((_, handle)) = self.tenant_binding_for_host(&authority) {
                return Ok(HandoffTarget::Tenant {
                    host: authority,
                    handle,
                });
            }
            return Ok(HandoffTarget::Host(authority));
        }
        if let Some((_, handle)) = self.tenant_binding_for_host(&authority) {
            return Ok(HandoffTarget::Tenant {
                host: authority,
                handle,
            });
        }
        Err("目标主机未在当前路由绑定表中绑定".to_string())
    }

    /// 自定义域申请 host 是否与当前绑定表冲突：等于或位于规范主域名之下、等于任何现有精确主机绑定
    ///（去端口比较）、或等于/位于通配租户 base 之下。纯内存判断，不查库。
    pub fn domain_request_host_conflicts(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(primary_host) = self
            .primary_authority
            .as_deref()
            .and_then(|authority| parse_host_authority(authority).ok())
            .map(|(_, host)| host)
        {
            if host == primary_host || host.ends_with(&format!(".{primary_host}")) {
                return true;
            }
        }
        for binding in &self.bindings {
            match &binding.host {
                HostSpec::Exact(exact) => {
                    let exact_host = exact.split(':').next().unwrap_or(exact);
                    if exact_host == host {
                        return true;
                    }
                }
                HostSpec::Wildcard { base_authority, .. } => {
                    let base_host = base_authority.split(':').next().unwrap_or(base_authority);
                    if host == base_host || host.ends_with(&format!(".{base_host}")) {
                        return true;
                    }
                }
                HostSpec::Any => {}
            }
        }
        false
    }

    /// 主域名登录页跨源表单提交（`POST /_handoff`）允许的 `form-action` 来源：
    /// 仅绑定表中的租户主机（自定义域精确主机与通配 `*.base`），供登录页 CSP 精确放行。
    pub fn tenant_form_action_sources(&self, scheme: &str) -> Vec<String> {
        let mut sources = BTreeSet::new();
        for binding in &self.bindings {
            if let Some(_handle) = &binding.handle {
                if let HostSpec::Exact(host) = &binding.host {
                    sources.insert(format!("{scheme}://{host}"));
                }
            }
            if let HostSpec::Wildcard { base_authority, .. } = &binding.host {
                sources.insert(format!("{scheme}://*.{base_authority}"));
            }
        }
        sources.into_iter().collect()
    }

    /// 在给定 CSP 文本基础上把租户主机来源追加到 `form-action 'self'`（无租户绑定时原样返回）。
    pub fn with_tenant_form_action(&self, base_csp: &str, scheme: &str) -> String {
        let sources = self.tenant_form_action_sources(scheme);
        if sources.is_empty() {
            return base_csp.to_string();
        }
        base_csp.replace(
            "form-action 'self'",
            &format!("form-action 'self' {}", sources.join(" ")),
        )
    }

    /// 租户自定义域精确绑定摘要 `(binding_id, host, handle)`（纯内存，与控制台/健康检查共用）：
    /// 仅精确主机 + 显式 `handle` 的绑定；通配绑定不含固定 handle。
    pub fn tenant_custom_domains(&self) -> Vec<(String, String, String)> {
        self.bindings
            .iter()
            .filter_map(|binding| match (&binding.host, &binding.handle) {
                (HostSpec::Exact(host), Some(handle)) => Some((
                    binding.id.clone(),
                    host.clone(),
                    handle.to_ascii_lowercase(),
                )),
                _ => None,
            })
            .collect()
    }

    /// 通配租户绑定摘要 `(binding_id, base_authority)`（`*.base[:端口]` 的 `base_authority`，纯内存）。
    pub fn tenant_wildcard_bases(&self) -> Vec<(String, String)> {
        self.bindings
            .iter()
            .filter_map(|binding| match &binding.host {
                HostSpec::Wildcard { base_authority, .. } => {
                    Some((binding.id.clone(), base_authority.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// 请求主机是否被精确绑定或通配租户绑定命中（受限主机：只提供其绑定业务面或租户只读空间）。
    pub fn is_secondary_host(&self, host_header: Option<&str>) -> bool {
        let Some(host) = host_header.map(|value| value.trim().to_ascii_lowercase()) else {
            return false;
        };
        self.bindings.iter().any(|b| match &b.host {
            HostSpec::Exact(value) => value == &host,
            HostSpec::Wildcard { .. } => wildcard_label(&b.host, &host).is_some(),
            HostSpec::Any => false,
        })
    }

    /// 主机命中的租户绑定与租户 handle（通配主机从子域 label 推导，自定义域取绑定显式 handle）。
    fn tenant_binding_for_host(&self, host_lower: &str) -> Option<(&Binding, String)> {
        let exact: Vec<&Binding> = self
            .bindings
            .iter()
            .filter(|b| matches!(&b.host, HostSpec::Exact(value) if value == host_lower))
            .collect();
        if !exact.is_empty() {
            return exact.into_iter().find_map(|binding| {
                binding
                    .handle
                    .clone()
                    .map(|handle| (binding, handle.to_ascii_lowercase()))
            });
        }
        self.bindings.iter().find_map(|binding| {
            if !matches!(binding.host, HostSpec::Wildcard { .. }) {
                return None;
            }
            let label = wildcard_label(&binding.host, host_lower)?;
            let lower = label.to_ascii_lowercase();
            valid_tenant_label(&lower).then_some((binding, lower))
        })
    }

    fn host_matches_tenant_binding(&self, host_lower: &str) -> bool {
        let exact: Vec<&Binding> = self
            .bindings
            .iter()
            .filter(|b| matches!(&b.host, HostSpec::Exact(value) if value == host_lower))
            .collect();
        if !exact.is_empty() {
            return exact.iter().any(|binding| binding.handle.is_some());
        }
        self.bindings.iter().any(|b| {
            matches!(b.host, HostSpec::Wildcard { .. })
                && wildcard_label(&b.host, host_lower).is_some()
        })
    }

    /// 当前请求主机是租户主机（通配子域或其上配置的合法自定义域）。
    pub fn is_tenant_host(&self, host_header: Option<&str>) -> bool {
        let Some(host) = host_header.map(|value| value.trim().to_ascii_lowercase()) else {
            return false;
        };
        self.tenant_binding_for_host(&host).is_some()
    }

    /// 请求主机的租户 handle（非租户主机 / 保留字 / 非法 handle 返回 `None`）。
    pub fn tenant_handle_for_host(&self, host_header: Option<&str>) -> Option<String> {
        let host = host_header?.trim().to_ascii_lowercase();
        self.tenant_binding_for_host(&host)
            .map(|(_, handle)| handle)
    }

    /// 某 handle 的租户规范入口（自定义域优先于通配子域；无租户映射返回 `None` 回退旧 `space` 绑定）。
    fn tenant_space_url(&self, scheme: &str, handle: &str, feed: bool) -> Option<String> {
        let lower = handle.to_ascii_lowercase();
        let suffix = if feed { "/feed.xml" } else { "/" };
        if let Some(binding) = self
            .bindings
            .iter()
            .find(|b| b.handle.as_deref() == Some(lower.as_str()))
        {
            if let HostSpec::Exact(host) = &binding.host {
                return Some(format!("{scheme}://{host}{suffix}"));
            }
        }
        if valid_tenant_label(&lower) {
            if let Some(binding) = self
                .bindings
                .iter()
                .find(|b| matches!(b.host, HostSpec::Wildcard { .. }))
            {
                if let HostSpec::Wildcard { base_authority, .. } = &binding.host {
                    return Some(format!("{scheme}://{lower}.{base_authority}{suffix}"));
                }
            }
        }
        None
    }

    /// 旧 handle 跳转目标：租户主机规范入口（或旧 `space` 绑定语义；租户主机上不回相对路径）。
    pub fn space_redirect_url(
        &self,
        scheme: &str,
        request_host: Option<&str>,
        handle: &str,
        feed: bool,
    ) -> String {
        let native = if feed {
            format!("/space/{handle}/feed.xml")
        } else {
            format!("/space/{handle}")
        };
        if let Some(url) = self.tenant_space_url(scheme, handle, feed) {
            return url;
        }
        if self.is_tenant_host(request_host)
            || request_host
                .map(|host| host.trim().to_ascii_lowercase())
                .is_some_and(|host| self.host_matches_tenant_binding(&host))
        {
            return self.canonical_url(scheme, request_host, Surface::Space, &native);
        }
        self.local_location(scheme, request_host, Surface::Space, &native)
    }

    /// 规范主域名来源（如 `http://example.com`）；无 `primaryHost` 且无精确绑定时退回请求主机。
    pub fn primary_origin(&self, scheme: &str, request_host: Option<&str>) -> Option<String> {
        if let Some(primary) = self.primary_authority.as_deref() {
            return Some(format!("{scheme}://{primary}"));
        }
        request_host.map(|host| format!("{scheme}://{}", host.trim().to_ascii_lowercase()))
    }

    /// 某业务面规范入口的来源（`scheme://host`，不含路径）；无 canonical 绑定时为 `None`。
    pub fn canonical_origin(
        &self,
        scheme: &str,
        request_host: Option<&str>,
        surface: Surface,
    ) -> Option<String> {
        let binding = self.canonical_binding(surface)?;
        match &binding.host {
            HostSpec::Exact(host) => Some(format!("{scheme}://{host}")),
            HostSpec::Wildcard { base_authority, .. } => {
                Some(format!("{scheme}://{base_authority}"))
            }
            HostSpec::Any => self.primary_origin(scheme, request_host),
        }
    }

    /// 某业务面原生路径（含可选查询串）的规范绝对地址（canonical / RSS / 站点地图用）。
    pub fn canonical_url(
        &self,
        scheme: &str,
        request_host: Option<&str>,
        surface: Surface,
        native_path_and_query: &str,
    ) -> String {
        let (path, query) = split_query(native_path_and_query);
        if surface == Surface::Space {
            if let Some((handle, feed)) = parse_space_native_path(path) {
                if let Some(url) = self.tenant_space_url(scheme, handle, feed) {
                    return format!("{url}{query}");
                }
            }
        }
        let Some(binding) = self.canonical_binding(surface) else {
            return format!("{path}{query}");
        };
        let external = external_path(binding, path);
        match self.canonical_origin(scheme, request_host, surface) {
            Some(origin) => format!("{origin}{external}{query}"),
            None => format!("{external}{query}"),
        }
    }

    /// 当前主机上某业务面原生路径的对外地址：当前主机有该业务面的 canonical 绑定时返回站内相对
    /// 路径（旧 handle 跳转留在当前主机），否则退回规范绝对地址。
    pub fn local_location(
        &self,
        scheme: &str,
        request_host: Option<&str>,
        surface: Surface,
        native_path: &str,
    ) -> String {
        let host = request_host.map(|value| value.trim().to_ascii_lowercase());
        if surface == Surface::Space
            && host
                .as_deref()
                .is_some_and(|value| self.host_matches_tenant_binding(value))
        {
            if let Some((handle, feed)) = parse_space_native_path(native_path) {
                if self.tenant_handle_for_host(host.as_deref()) == Some(handle.to_ascii_lowercase())
                {
                    return if feed {
                        "/feed.xml".to_string()
                    } else {
                        "/".to_string()
                    };
                }
                return self.space_redirect_url(scheme, host.as_deref(), handle, feed);
            }
        }
        let bindings = self.host_bindings(host.as_deref());
        if let Some(binding) = bindings
            .iter()
            .find(|b| b.surface == surface && b.canonical && !b.is_tenant())
        {
            return external_path(binding, native_path);
        }
        self.canonical_url(scheme, request_host, surface, native_path)
    }

    /// 主机分发决策（`scheme` 为 `http` / `https`，由调用方按 `cookie_secure` 给出）。
    pub fn resolve(
        &self,
        scheme: &str,
        host_header: Option<&str>,
        method: &Method,
        path_and_query: &str,
    ) -> HostAction {
        let (path, query_suffix) = split_query(path_and_query);
        let host = host_header.map(|value| value.trim().to_ascii_lowercase());
        let host_bindings = self.host_bindings(host.as_deref());
        if host_bindings.is_empty() {
            return HostAction::Reject {
                status: StatusCode::NOT_FOUND,
                code: "http.not-found",
                message: "该主机未配置路由绑定",
            };
        }
        let secondary = host
            .as_deref()
            .is_some_and(|value| self.is_secondary_host(Some(value)));
        let tenant_match = host
            .as_deref()
            .and_then(|value| self.tenant_binding_for_host(value));
        let tenant_host = host
            .as_deref()
            .is_some_and(|value| self.host_matches_tenant_binding(value));
        let read_only = matches!(*method, Method::GET | Method::HEAD);
        // 租户主机一次性登录交接落地路径（页面表单 POST，非 /api/*）：只在有效租户主机受理
        // （`POST /_handoff` 直通到页面处理器）；其它主机一律 404，租户主机上其它方法 405。
        // 不改动 `/api/*` 归属与其它页面路径分发。
        if path == "/_handoff" {
            if tenant_match.is_none() {
                return HostAction::Reject {
                    status: StatusCode::NOT_FOUND,
                    code: "http.not-found",
                    message: "未找到页面",
                };
            }
            if *method == Method::POST {
                return HostAction::Continue {
                    rewritten_path: None,
                };
            }
            return HostAction::Reject {
                status: StatusCode::METHOD_NOT_ALLOWED,
                code: "http.method-not-allowed",
                message: "该路径仅接受 POST 表单提交",
            };
        }
        // 主机间登录交接的显式最小路径（仅两条精确 API 路径的 POST）：所有绑定主机都开放，
        // 作为主机级认证设施不归属某个业务面，也不放宽其它 `/api/*`；别名主机（无 canonical 绑定）仍拒绝写入。
        if is_handoff_api_path(path) && *method == Method::POST {
            if secondary && !host_bindings.iter().any(|b| b.canonical) {
                return HostAction::Reject {
                    status: StatusCode::METHOD_NOT_ALLOWED,
                    code: "http.method-not-allowed",
                    message: "该主机不是规范入口，不接受写请求",
                };
            }
            return HostAction::Continue {
                rewritten_path: None,
            };
        }
        // 只读业务面主机（如公开空间子域名）上的任何写请求直接拒绝。
        if secondary && !read_only && host_bindings.iter().all(|b| b.surface.read_only()) {
            return HostAction::Reject {
                status: StatusCode::METHOD_NOT_ALLOWED,
                code: "http.method-not-allowed",
                message: "该主机上的业务面仅支持只读访问",
            };
        }
        // 共享资源面：公开样式表与媒体对象（主机无关，直通）。
        if path.starts_with("/assets/") || path.starts_with("/media/") {
            return HostAction::Continue {
                rewritten_path: None,
            };
        }
        // 接口按业务面归属：精确主机只开放其绑定业务面的接口；主域名 / `*` 主机保持既有全量路由。
        if is_api_path(path) {
            if !secondary {
                return HostAction::Continue {
                    rewritten_path: None,
                };
            }
            let owned = host_bindings.iter().any(|b| b.surface.owns_api(path));
            if owned {
                // 写接口只能落在该主机上的 canonical 绑定；纯别名主机（如 `www` → 主域名）拒绝写入。
                if !read_only
                    && !host_bindings
                        .iter()
                        .any(|b| b.canonical && b.surface.owns_api(path))
                {
                    return HostAction::Reject {
                        status: StatusCode::METHOD_NOT_ALLOWED,
                        code: "http.method-not-allowed",
                        message: "该主机不是规范入口，不接受写请求",
                    };
                }
                return HostAction::Continue {
                    rewritten_path: None,
                };
            }
            return HostAction::Reject {
                status: StatusCode::NOT_FOUND,
                code: "http.not-found",
                message: "该主机未提供此接口",
            };
        }
        // 规范主域名上若某业务面已绑定到独立的精确主机，则其原生页面路径直接跳到那个规范主机入口
        //（例如 `example.test/studio` → `studio.example.test/`、`example.test/console` → `admin.example.test/`）。
        let primary_host = !secondary || host.as_deref() == self.primary_authority.as_deref();
        if primary_host {
            // 主域名上的空间只读路径若已有租户规范入口（自定义域优先于 `{handle}.<base>`），直接跳到租户主机。
            if read_only {
                if let Some((handle, feed)) = parse_space_native_path(path) {
                    if let Some(url) = self.tenant_space_url(scheme, handle, feed) {
                        return HostAction::Redirect {
                            location: format!("{url}{query_suffix}"),
                            status: self.alias_status,
                        };
                    }
                }
            }
            if let Some(action) = self.redirect_native_surface_path(
                scheme,
                host.as_deref(),
                &host_bindings,
                path,
                &query_suffix,
            ) {
                return action;
            }
        }
        // 租户主机（通配 `{handle}.<base>` 或自定义域）：只提供该 handle 的只读空间根入口与作者 feed，
        // 其余只读路径回主域名同路径、写请求 405、接口 404；保留字/非法 handle 一律 404。
        if tenant_host {
            let Some((_, handle)) = tenant_match else {
                return HostAction::Reject {
                    status: StatusCode::NOT_FOUND,
                    code: "http.not-found",
                    message: "该主机未绑定有效的租户空间",
                };
            };
            if path == "/" {
                return HostAction::Continue {
                    rewritten_path: Some(format!("/space/{handle}")),
                };
            }
            if path == "/feed.xml" {
                return HostAction::Continue {
                    rewritten_path: Some(format!("/space/{handle}/feed.xml")),
                };
            }
            if !read_only {
                return HostAction::Reject {
                    status: StatusCode::METHOD_NOT_ALLOWED,
                    code: "http.method-not-allowed",
                    message: "该主机上的租户空间仅支持只读访问",
                };
            }
            return self.redirect_to_primary(scheme, host.as_deref(), path, &query_suffix);
        }
        // 页面路径：在主机可用绑定里取最长挂载前缀命中者。
        let mut best: Option<(&Binding, String)> = None;
        for binding in &host_bindings {
            if let Some(native) = match_binding(binding, path) {
                let longer = best.as_ref().is_none_or(|(current, _)| {
                    binding.path_prefix.len() > current.path_prefix.len()
                });
                if longer {
                    best = Some((binding, native));
                }
            }
        }
        let Some((binding, native)) = best else {
            if !secondary {
                return HostAction::Continue {
                    rewritten_path: None,
                };
            }
            if !read_only {
                return HostAction::Reject {
                    status: StatusCode::METHOD_NOT_ALLOWED,
                    code: "http.method-not-allowed",
                    message: "该主机上的业务面不接受此写请求",
                };
            }
            return self.redirect_to_primary(scheme, host.as_deref(), path, &query_suffix);
        };
        if !binding.canonical {
            // 写请求不跟随 302 改写成 GET：主域名 / `*` 主机保持既有透传；精确主机上的非规范入口拒绝写入。
            if !read_only {
                if secondary {
                    return HostAction::Reject {
                        status: StatusCode::METHOD_NOT_ALLOWED,
                        code: "http.method-not-allowed",
                        message: "该主机不是规范入口，不接受写请求",
                    };
                }
                return HostAction::Continue {
                    rewritten_path: (native != path).then_some(native),
                };
            }
            let Some(target) = self.canonical_binding(binding.surface) else {
                return HostAction::Reject {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    code: "routing.config",
                    message: "业务面缺少规范绑定",
                };
            };
            return self.redirect_to_binding(
                scheme,
                host.as_deref(),
                target,
                &native,
                &query_suffix,
            );
        }
        // 公开空间主机的根路径（`/`）不渲染空空间，回主域名首页。
        if binding.surface == Surface::Space && native == binding.surface.native_base() && secondary
        {
            return self.redirect_to_primary(scheme, host.as_deref(), "/", &query_suffix);
        }
        if native == path {
            HostAction::Continue {
                rewritten_path: None,
            }
        } else {
            HostAction::Continue {
                rewritten_path: Some(native),
            }
        }
    }

    fn canonical_binding(&self, surface: Surface) -> Option<&Binding> {
        self.bindings
            .iter()
            .find(|binding| binding.surface == surface && binding.canonical && !binding.is_tenant())
    }

    /// 主域名（`*` 绑定）上，某业务面的原生页面路径在该宿主没有绑定、且该业务面在另一台精确主机上有
    /// 规范绑定时，直接跳转到规范主机入口。
    fn redirect_native_surface_path(
        &self,
        scheme: &str,
        request_host: Option<&str>,
        host_bindings: &[&Binding],
        path: &str,
        query_suffix: &str,
    ) -> Option<HostAction> {
        let bound = |surface: Surface| host_bindings.iter().any(|b| b.surface == surface);
        for surface in [
            Surface::Studio,
            Surface::Account,
            Surface::Workspace,
            Surface::Console,
        ] {
            if surface.owns_native_alias(path) && !bound(surface) {
                let canonical = self.canonical_binding(surface)?;
                if matches!(canonical.host, HostSpec::Exact(_)) {
                    return Some(self.redirect_to_binding(
                        scheme,
                        request_host,
                        canonical,
                        path,
                        query_suffix,
                    ));
                }
            }
        }
        if let Some(rest) = path.strip_prefix("/space/") {
            if space_rel(rest) && !bound(Surface::Space) {
                let canonical = self.canonical_binding(Surface::Space)?;
                if matches!(canonical.host, HostSpec::Exact(_)) {
                    return Some(self.redirect_to_binding(
                        scheme,
                        request_host,
                        canonical,
                        path,
                        query_suffix,
                    ));
                }
            }
        }
        None
    }

    fn host_bindings(&self, host_lower: Option<&str>) -> Vec<&Binding> {
        if let Some(host) = host_lower {
            let exact: Vec<&Binding> = self
                .bindings
                .iter()
                .filter(|b| matches!(&b.host, HostSpec::Exact(value) if value == host))
                .collect();
            if !exact.is_empty() {
                return exact;
            }
            let wildcard: Vec<&Binding> = self
                .bindings
                .iter()
                .filter(|b| {
                    matches!(b.host, HostSpec::Wildcard { .. })
                        && wildcard_label(&b.host, host).is_some()
                })
                .collect();
            if !wildcard.is_empty() {
                return wildcard;
            }
        }
        self.bindings
            .iter()
            .filter(|b| matches!(b.host, HostSpec::Any))
            .collect()
    }

    fn redirect_to_primary(
        &self,
        scheme: &str,
        request_host: Option<&str>,
        path: &str,
        query_suffix: &str,
    ) -> HostAction {
        let origin = self
            .primary_origin(scheme, request_host)
            .unwrap_or_default();
        HostAction::Redirect {
            location: format!("{origin}{path}{query_suffix}"),
            status: self.alias_status,
        }
    }

    fn redirect_to_binding(
        &self,
        scheme: &str,
        request_host: Option<&str>,
        target: &Binding,
        native: &str,
        query_suffix: &str,
    ) -> HostAction {
        let origin = match &target.host {
            HostSpec::Exact(host) => format!("{scheme}://{host}"),
            HostSpec::Wildcard { base_authority, .. } => {
                format!("{scheme}://{base_authority}")
            }
            HostSpec::Any => self
                .primary_origin(scheme, request_host)
                .unwrap_or_default(),
        };
        let external = external_path(target, native);
        HostAction::Redirect {
            location: format!("{origin}{external}{query_suffix}"),
            status: self.alias_status,
        }
    }
}

fn default_path_bindings(scope: SessionScope) -> Vec<Binding> {
    [
        (Surface::PublicSite, "/"),
        (Surface::Space, "/space"),
        (Surface::Studio, "/studio"),
        (Surface::Account, "/account"),
        (Surface::Workspace, "/workspace"),
        (Surface::Console, "/console"),
    ]
    .into_iter()
    .map(|(surface, prefix)| Binding {
        id: format!("default-{}", surface.as_str()),
        host: HostSpec::Any,
        path_prefix: prefix.to_string(),
        surface,
        canonical: true,
        session_scope: scope,
        handle: None,
    })
    .collect()
}

/// 通配主机匹配：`host_lower` 必须形如 `label.<base_authority>`（单段合法 DNS label，含保留字），
/// 返回该 label 切片；不含点号或多级子域不匹配。
fn wildcard_label<'a>(host: &HostSpec, host_lower: &'a str) -> Option<&'a str> {
    let HostSpec::Wildcard { base_authority, .. } = host else {
        return None;
    };
    let suffix = format!(".{base_authority}");
    let label = host_lower.strip_suffix(&suffix)?;
    if !valid_dns_label(label) {
        return None;
    }
    Some(label)
}

fn valid_dns_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let bytes = label.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

fn is_reserved_tenant_label(label: &str) -> bool {
    RESERVED_TENANT_LABELS.contains(&label)
}

/// 租户子域 label 规则：3–32 位小写 DNS label（字母/数字/连字符、首尾字母数字），且不是保留字。
fn valid_tenant_label(label: &str) -> bool {
    (MIN_HANDLE_LEN..=MAX_HANDLE_LEN).contains(&label.len())
        && valid_dns_label(label)
        && !is_reserved_tenant_label(label)
}

/// 公开只读判定：handle 是否可作为租户子域/自定义域映射的当前公开 handle
///（3–32 位小写 DNS label、非保留字，与通配租户 label 同口径）。
pub fn valid_tenant_handle(handle: &str) -> bool {
    valid_tenant_label(handle)
}

/// 租户自定义域申请 host 规范化与格式校验（fail-closed）：
/// 纯主机名（ASCII，小写化后保存）：至少两个 label、总长 ≤ 253、每 label 1–63 位 `[a-z0-9-]`
/// 且不以 `-` 开头/结尾；拒绝协议、路径、端口、空白/控制字符、`*`、尾点/空 label、IP 字面量
///（v4 无字母/全数字、v6 含冒号）、单 label（如 `localhost`）与下划线等非 DNS label 字符。
pub fn normalize_domain_request_host(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_HOST_LEN {
        return Err("域名长度需在 1–253 个字符之间".to_string());
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err("域名不能包含空白或控制字符".to_string());
    }
    if raw.contains("://")
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('@')
        || raw.contains('*')
        || raw.contains(':')
    {
        return Err("只接受纯主机名（不含协议、端口、路径、通配符或凭据）".to_string());
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') {
        return Err("域名不能以点号开头或结尾".to_string());
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err("域名至少需要两个 label（如 shop.example.com）".to_string());
    }
    let mut has_alpha = false;
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("域名 label 长度不合法".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("域名 label 不能以连字符开头或结尾".to_string());
        }
        for byte in label.bytes() {
            if byte.is_ascii_lowercase() {
                has_alpha = true;
            } else if !byte.is_ascii_digit() && byte != b'-' {
                return Err("域名只允许 ASCII 字母、数字、连字符与点号".to_string());
            }
        }
    }
    if !has_alpha {
        return Err("域名不能是 IP 地址字面量".to_string());
    }
    Ok(lower)
}

/// 自定义域绑定的 handle 校验：3–32 位小写公开 handle（字母/数字/`-`/`_`，首尾字母数字），非保留字。
fn normalize_custom_handle(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    let len = lower.len();
    if !(MIN_HANDLE_LEN..=MAX_HANDLE_LEN).contains(&len) {
        return Err("handle 需为 3–32 位小写字母、数字、- 或 _".to_string());
    }
    let bytes = lower.as_bytes();
    if !bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(*byte, b'-' | b'_')
    }) || !bytes[0].is_ascii_alphanumeric()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
    {
        return Err("handle 只能包含小写字母、数字、- 或 _，且以字母或数字开头结尾".to_string());
    }
    if RESERVED_TENANT_LABELS.contains(&lower.as_str())
        || RESERVED_SEGMENTS.contains(&lower.as_str())
    {
        return Err(format!("handle「{lower}」是保留名，不能绑定自定义域"));
    }
    Ok(lower)
}

/// 原生空间路径 `/space/{handle}` 或 `/space/{handle}/feed.xml` → `(handle, is_feed)`。
fn parse_space_native_path(path: &str) -> Option<(&str, bool)> {
    let rest = path.strip_prefix("/space/")?;
    if rest.is_empty() {
        return None;
    }
    match rest.split_once('/') {
        None => Some((rest, false)),
        Some((handle, "feed.xml")) if !handle.is_empty() => Some((handle, true)),
        _ => None,
    }
}

fn split_query(path_and_query: &str) -> (&str, String) {
    match path_and_query.split_once('?') {
        Some((path, query)) => (path, format!("?{query}")),
        None => (path_and_query, String::new()),
    }
}

fn is_api_path(path: &str) -> bool {
    path.starts_with("/api/") || matches!(path, "/mcp" | "/metrics")
}

/// 主机间登录交接的显式最小 API 路径（全绑定主机开放，不归属业务面的 `owns_api`）。
pub(crate) fn is_handoff_api_path(path: &str) -> bool {
    matches!(path, "/api/auth/handoff" | "/api/auth/handoff/exchange")
}

/// 绑定 `(host, pathPrefix) -> surface` 是否命中外部路径 `x`；命中时返回内部原生路径。
fn match_binding(binding: &Binding, x: &str) -> Option<String> {
    let native_base = binding.surface.native_base();
    let prefix = binding.path_prefix.as_str();
    // 原生路径别名直通（如 `studio.<base>/studio`、`/console/plugin/*`）。
    if binding.surface.owns_native_alias(x) && (prefix == "/" || prefix == native_base) {
        if binding.surface == Surface::PublicSite && prefix == "/" {
            return Some(x.to_string());
        }
        if matches!(
            binding.surface,
            Surface::Studio | Surface::Account | Surface::Workspace | Surface::Console
        ) && x == native_base
        {
            return Some(native_base.to_string());
        }
        if binding.surface == Surface::Console && x.starts_with("/console/") {
            return Some(x.to_string());
        }
    }
    // 挂载点本身（如 `/`、`/space`、`/studio`、自定义前缀 `/admin`）。
    if x == prefix {
        // 公开空间按路径挂载时（`*` 主机上的 `/space`）不把空根当作入口（保持既有 404 行为）；
        // 空间主机（`/` 挂载）的根在 resolve 中转回主域名首页。
        if binding.surface == Surface::Space && prefix != "/" {
            return None;
        }
        return Some(native_base.to_string());
    }
    if prefix == "/" {
        let rel = x.strip_prefix('/')?;
        if rel.is_empty() {
            return None;
        }
        return binding
            .surface
            .owns_relative(rel)
            .then(|| join_native(&binding.surface, rel));
    }
    let rel = x.strip_prefix(prefix)?.strip_prefix('/')?;
    if rel.is_empty() {
        return None;
    }
    binding
        .surface
        .owns_relative(rel)
        .then(|| join_native(&binding.surface, rel))
}

fn join_native(surface: &Surface, rel: &str) -> String {
    let base = surface.native_base();
    if base == "/" {
        format!("/{rel}")
    } else {
        format!("{base}/{rel}")
    }
}

/// 原生路径 → 绑定入口的外部路径（挂载前缀替换业务面原生基路径）。
fn external_path(binding: &Binding, native_path: &str) -> String {
    let base = binding.surface.native_base();
    let rel = if base == "/" {
        native_path.strip_prefix('/').unwrap_or("")
    } else if native_path == base {
        ""
    } else {
        native_path
            .strip_prefix(base)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or_else(|| native_path.trim_start_matches('/'))
    };
    let prefix = binding.path_prefix.as_str();
    if prefix == "/" {
        if rel.is_empty() {
            "/".to_string()
        } else {
            format!("/{rel}")
        }
    } else if rel.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}/{rel}")
    }
}

fn space_rel(rel: &str) -> bool {
    match rel.split_once('/') {
        Some((handle, "feed.xml")) => valid_handle(handle),
        Some(_) => false,
        None => valid_handle(rel),
    }
}

/// 合法公开 handle 形态（3–32 位 ASCII 字母/数字/`-`/`_`，大小写不敏感，且非保留名）。
fn valid_handle(segment: &str) -> bool {
    let len = segment.len();
    if !(MIN_HANDLE_LEN..=MAX_HANDLE_LEN).contains(&len) {
        return false;
    }
    if !segment
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return false;
    }
    let lower = segment.to_ascii_lowercase();
    !RESERVED_SEGMENTS.contains(&lower.as_str())
}

/// 校验并归一化 `host[:port]`（仅主机名与可选端口，拒绝协议/路径/凭据/IP 字面量/IPv6）。
/// 返回 `(authority, host_without_port)`。
fn parse_host_authority(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.is_empty() {
        return Err("主机不能为空".to_string());
    }
    if lower.len() > MAX_HOST_LEN + 6 {
        return Err("主机过长".to_string());
    }
    if lower
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("主机不能包含空白或控制字符".to_string());
    }
    if lower.contains("://")
        || lower.contains('/')
        || lower.contains('\\')
        || lower.contains('?')
        || lower.contains('#')
        || lower.contains('@')
    {
        return Err("只接受主机名（可带 :端口），不能包含协议、路径或凭据".to_string());
    }
    let (host_part, port_suffix) = match lower.rsplit_once(':') {
        Some((host, port_text)) => {
            if host.is_empty() || host.contains(':') {
                return Err("不支持 IPv6 地址".to_string());
            }
            let port: u16 = port_text
                .parse()
                .map_err(|_| "端口必须是 1–65535 的整数".to_string())?;
            if port == 0 {
                return Err("端口不能为 0".to_string());
            }
            (host.to_string(), format!(":{port}"))
        }
        None => (lower.clone(), String::new()),
    };
    validate_hostname(&host_part)?;
    Ok((format!("{host_part}{port_suffix}"), host_part))
}

/// 主机名校验：ASCII 标签（1–63、字母数字与连字符、不以连字符开头结尾）、至少含一个字母（拒绝 IP 字面量）。
fn validate_hostname(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err("主机名长度不合法".to_string());
    }
    let mut has_alpha = false;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("主机名标签长度不合法".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("主机名标签不能以连字符开头或结尾".to_string());
        }
        for byte in label.bytes() {
            if byte.is_ascii_alphabetic() {
                has_alpha = true;
            } else if !byte.is_ascii_digit() && byte != b'-' {
                return Err("主机名只允许 ASCII 字母、数字、连字符与点号".to_string());
            }
        }
    }
    if !has_alpha {
        return Err("主机名不能是 IP 地址字面量".to_string());
    }
    Ok(())
}

fn validate_path_prefix(raw: &str) -> Result<String, String> {
    let prefix = raw.trim();
    if prefix.is_empty() || !prefix.starts_with('/') {
        return Err(format!("pathPrefix「{raw}」必须是以 / 开头的路径"));
    }
    if prefix.len() > MAX_PATH_PREFIX_LEN {
        return Err(format!("pathPrefix「{raw}」过长"));
    }
    if prefix == "/" {
        return Ok(prefix.to_string());
    }
    if prefix.ends_with('/') || prefix.contains("//") {
        return Err(format!(
            "pathPrefix「{raw}」不能以 / 结尾或包含连续斜杠（根路径请写 /）"
        ));
    }
    for segment in prefix.split('/').skip(1) {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        {
            return Err(format!(
                "pathPrefix「{raw}」含非法路径段（只允许 ASCII 字母、数字与 - _ . ~）"
            ));
        }
    }
    for reserved in ["/api", "/assets", "/media"] {
        if prefix == reserved || prefix.starts_with(&format!("{reserved}/")) {
            return Err(format!(
                "pathPrefix「{raw}」与保留前缀 {reserved} 冲突（接口/静态资源/媒体主机无关）"
            ));
        }
    }
    Ok(prefix.to_string())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RoutesFile {
    #[serde(default)]
    schema: Option<u32>,
    #[serde(default)]
    primary_host: Option<String>,
    #[serde(default)]
    alias_redirect: Option<String>,
    bindings: Vec<BindingFile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BindingFile {
    id: String,
    host: String,
    #[serde(default = "default_path_prefix")]
    path_prefix: String,
    surface: String,
    #[serde(default = "default_true")]
    canonical: bool,
    #[serde(default)]
    frontend: Option<String>,
    #[serde(default)]
    session_scope: Option<String>,
    /// 自定义域绑定的租户公开 handle（仅精确主机 + `space` 只读面 + 根挂载）。
    #[serde(default)]
    handle: Option<String>,
}

fn default_path_prefix() -> String {
    "/".to_string()
}

fn default_true() -> bool {
    true
}

impl RoutesFile {
    fn into_table(self) -> Result<RoutingTable, String> {
        if let Some(schema) = self.schema {
            if schema != 1 {
                return Err(format!("schema 只支持 1，收到 {schema}"));
            }
        }
        let alias_status = match self.alias_redirect.as_deref().unwrap_or("temporary") {
            "temporary" => StatusCode::FOUND,
            "permanent" => StatusCode::MOVED_PERMANENTLY,
            other => {
                return Err(format!(
                    "aliasRedirect 只能是 temporary 或 permanent，收到「{other}」"
                ))
            }
        };
        let primary_host_field = match self.primary_host.as_deref() {
            Some(raw) => {
                let (authority, _) =
                    parse_host_authority(raw).map_err(|e| format!("primaryHost 不合法：{e}"))?;
                Some(authority)
            }
            None => None,
        };
        if self.bindings.is_empty() {
            return Err("bindings 不能为空".to_string());
        }
        let mut bindings = Vec::with_capacity(self.bindings.len());
        let mut seen_ids = BTreeSet::new();
        let mut seen_mounts = BTreeSet::new();
        for raw in self.bindings {
            let id = raw.id.trim().to_string();
            if id.is_empty() || id.len() > 64 {
                return Err("绑定 id 长度需在 1–64 之间".to_string());
            }
            if !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(format!("绑定 id「{id}」只允许 ASCII 字母、数字、- 与 _"));
            }
            if !seen_ids.insert(id.clone()) {
                return Err(format!("绑定 id「{id}」重复"));
            }
            let host_raw = raw.host.trim();
            let host = if host_raw == "*" {
                HostSpec::Any
            } else if let Some(rest) = host_raw.strip_prefix("*.") {
                let (base_authority, base_host) = parse_host_authority(rest)
                    .map_err(|e| format!("绑定「{id}」的通配主机「{host_raw}」不合法：{e}"))?;
                HostSpec::Wildcard {
                    base_authority,
                    base_host,
                }
            } else if host_raw.starts_with('*') {
                return Err(format!(
                    "绑定「{id}」的主机「{host_raw}」不合法：通配主机只能写 *.domain[:端口]"
                ));
            } else {
                let (authority, _) = parse_host_authority(host_raw)
                    .map_err(|e| format!("绑定「{id}」的主机「{host_raw}」不合法：{e}"))?;
                HostSpec::Exact(authority)
            };
            let handle = match raw.handle.as_deref() {
                Some(raw_handle) => Some(
                    normalize_custom_handle(raw_handle)
                        .map_err(|e| format!("绑定「{id}」：{e}"))?,
                ),
                None => None,
            };
            let path_prefix =
                validate_path_prefix(&raw.path_prefix).map_err(|e| format!("绑定「{id}」：{e}"))?;
            let surface = Surface::parse(&raw.surface).ok_or_else(|| {
                format!(
                    "绑定「{id}」的业务面「{}」未知（支持 public-site / space / studio / account / workspace / console）",
                    raw.surface
                )
            })?;
            if let Some(frontend) = raw.frontend.as_deref() {
                if frontend != surface.default_frontend() {
                    return Err(format!(
                        "绑定「{id}」：业务面 {} 暂不支持自定义前端「{frontend}」（当前只支持默认前端 {}）",
                        surface.as_str(),
                        surface.default_frontend()
                    ));
                }
            }
            let session_scope = match raw.session_scope.as_deref().unwrap_or("host-only") {
                "host-only" => SessionScope::HostOnly,
                "shared-parent" => SessionScope::SharedParent,
                other => {
                    return Err(format!(
                        "绑定「{id}」的 sessionScope「{other}」非法（host-only / shared-parent）"
                    ))
                }
            };
            if matches!(host, HostSpec::Wildcard { .. }) {
                if surface != Surface::Space || path_prefix != "/" || !raw.canonical {
                    return Err(format!(
                        "绑定「{id}」的通配主机只能绑定 surface=space、pathPrefix=/、canonical=true（租户只读空间）"
                    ));
                }
                if handle.is_some() {
                    return Err(format!(
                        "绑定「{id}」的通配主机不能声明 handle（租户 handle 由子域 label 推导）"
                    ));
                }
            }
            if handle.is_some()
                && (!matches!(host, HostSpec::Exact(_))
                    || surface != Surface::Space
                    || path_prefix != "/"
                    || !raw.canonical)
            {
                return Err(format!(
                    "绑定「{id}」的自定义域（handle）只能用于精确主机 + surface=space + pathPrefix=/ + canonical=true"
                ));
            }
            if !seen_mounts.insert((host.clone(), path_prefix.clone())) {
                return Err(format!(
                    "绑定「{id}」的挂载点（host={} pathPrefix={path_prefix}）与其它绑定重复",
                    host_label(&host)
                ));
            }
            bindings.push(Binding {
                id,
                host,
                path_prefix,
                surface,
                canonical: raw.canonical,
                session_scope,
                handle,
            });
        }
        if bindings
            .iter()
            .filter(|b| matches!(b.host, HostSpec::Wildcard { .. }))
            .count()
            > 1
        {
            return Err("当前每张绑定表最多支持一条通配主机绑定（*.domain）".to_string());
        }
        let mut custom_handles = BTreeSet::new();
        for binding in &bindings {
            if let Some(handle) = &binding.handle {
                if !custom_handles.insert(handle.clone()) {
                    return Err(format!(
                        "绑定「{}」的自定义域 handle「{handle}」重复（每个 handle 只允许一个自定义域）",
                        binding.id
                    ));
                }
                if let HostSpec::Exact(host) = &binding.host {
                    let same_host = bindings
                        .iter()
                        .filter(|b| matches!(&b.host, HostSpec::Exact(value) if value == host))
                        .count();
                    if same_host != 1 {
                        return Err(format!(
                            "绑定「{}」的自定义域主机 {host} 不能与其它绑定共享主机",
                            binding.id
                        ));
                    }
                }
            }
        }
        // 每个业务面需要且只能有一个站点级 canonical 绑定（租户主机映射不计入；规范地址与跳转目标依赖它）。
        for surface in Surface::ALL {
            let count = bindings
                .iter()
                .filter(|b| b.surface == surface && b.canonical && !b.is_tenant())
                .count();
            if count != 1 {
                return Err(format!(
                    "业务面 {} 需要且只能有一个 canonical 绑定（当前 {count} 个）",
                    surface.as_str()
                ));
            }
        }
        let primary_from_bindings = bindings
            .iter()
            .find(|b| b.surface == Surface::PublicSite && b.canonical)
            .and_then(|b| match &b.host {
                HostSpec::Exact(host) => Some(host.clone()),
                HostSpec::Any | HostSpec::Wildcard { .. } => None,
            });
        let primary_authority = primary_host_field.or(primary_from_bindings);
        let has_exact = bindings
            .iter()
            .any(|b| matches!(b.host, HostSpec::Exact(_)));
        let has_tenant = bindings.iter().any(Binding::is_tenant);
        if (has_exact || has_tenant) && primary_authority.is_none() {
            return Err(
                "存在精确主机或租户主机绑定时必须声明规范主域名（primaryHost 或 public-site 的精确主机绑定）"
                    .to_string(),
            );
        }
        if let Some(primary) = primary_authority.as_deref() {
            let (_, primary_host) = parse_host_authority(primary)?;
            let primary_port = primary
                .strip_prefix(&primary_host)
                .unwrap_or("")
                .to_string();
            for binding in &bindings {
                if let HostSpec::Wildcard {
                    base_authority,
                    base_host,
                } = &binding.host
                {
                    let base_port = base_authority.strip_prefix(base_host).unwrap_or("");
                    if base_port != primary_port {
                        return Err(format!(
                            "绑定「{}」的通配主机 {base_authority} 端口须与规范主域名一致",
                            binding.id
                        ));
                    }
                    if base_host != &primary_host
                        && !base_host.ends_with(&format!(".{primary_host}"))
                    {
                        return Err(format!(
                            "绑定「{}」的通配主机 {base_authority} 必须在规范主域名 {primary_host} 之下",
                            binding.id
                        ));
                    }
                }
                if binding.handle.is_some() {
                    if let HostSpec::Exact(host) = &binding.host {
                        if host == primary {
                            return Err(format!(
                                "绑定「{}」的自定义域主机 {host} 不能与规范主域名相同",
                                binding.id
                            ));
                        }
                        let (_, host_only) = parse_host_authority(host)?;
                        if let Some(label) = host_only.strip_suffix(&format!(".{primary_host}")) {
                            if !label.contains('.') && is_reserved_tenant_label(label) {
                                return Err(format!(
                                    "绑定「{}」的自定义域主机 {host} 与保留子域名 {label} 冲突",
                                    binding.id
                                ));
                            }
                        }
                    }
                }
            }
        }
        let shared_parent = bindings
            .iter()
            .any(|b| b.session_scope == SessionScope::SharedParent);
        let cookie_domain = if shared_parent {
            let primary = primary_authority.as_deref().ok_or_else(|| {
                "sessionScope=shared-parent 需要规范主域名（primaryHost 或 public-site 的精确主机绑定）"
                    .to_string()
            })?;
            let (_, primary_host) = parse_host_authority(primary)?;
            for binding in &bindings {
                if let HostSpec::Exact(host) = &binding.host {
                    let (_, host_only) = parse_host_authority(host)?;
                    if host_only != primary_host
                        && !host_only.ends_with(&format!(".{primary_host}"))
                    {
                        return Err(format!(
                            "绑定「{}」的主机 {host} 不在规范主域名 {primary_host} 之下，sessionScope=shared-parent 无法共享会话",
                            binding.id
                        ));
                    }
                }
            }
            Some(primary_host)
        } else {
            None
        };
        Ok(RoutingTable {
            bindings,
            primary_authority,
            cookie_domain,
            alias_status,
        })
    }
}

fn host_label(host: &HostSpec) -> String {
    match host {
        HostSpec::Any => "*".to_string(),
        HostSpec::Exact(value) => value.clone(),
        HostSpec::Wildcard { base_authority, .. } => format!("*.{base_authority}"),
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileFingerprint {
    modified: Option<SystemTime>,
    len: u64,
}

fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    let metadata = fs::metadata(path).ok()?;
    Some(FileFingerprint {
        modified: metadata.modified().ok(),
        len: metadata.len(),
    })
}

struct CachedRouting {
    fingerprint: Option<FileFingerprint>,
    table: Arc<RoutingTable>,
    last_error: Option<String>,
}

/// 绑定表存储：持有 `config/routes.json` 路径并在每次请求检查指纹实现热加载
/// （新内容校验通过即整体替换；非法内容保留上一份有效表）。
pub struct RoutingStore {
    path: Option<PathBuf>,
    env_default: Arc<RoutingTable>,
    /// 启动时是否启用了 `HIVEPOST_BASE_DOMAIN`（与 `routes.json` 互斥；控制台只读）。
    env_locked: bool,
    cached: RwLock<CachedRouting>,
}

impl RoutingStore {
    /// 启动装配：读取 `HIVEPOST_BASE_DOMAIN` 生成兜底默认表，并在 `routes_path` 存在时加载它
    /// （两者同时配置视为配置歧义，fail-closed）。`routes_path` 的文件非法也在启动期报错。
    pub fn open(routes_path: PathBuf) -> Result<Arc<Self>, String> {
        let (env_table, env_used) = match std::env::var(BASE_DOMAIN_ENV) {
            Ok(raw) if raw.trim().is_empty() => (RoutingTable::built_in_defaults(), false),
            Ok(raw) => (
                RoutingTable::from_base_domain(&raw)
                    .map_err(|e| format!("路由配置错误（routing.config）：{e}"))?,
                true,
            ),
            Err(std::env::VarError::NotPresent) => (RoutingTable::built_in_defaults(), false),
            Err(_) => {
                return Err(format!(
                    "路由配置错误（routing.config）：{BASE_DOMAIN_ENV} 不是合法 Unicode"
                ))
            }
        };
        let env_default = Arc::new(env_table);
        let (table, fingerprint) = if routes_path.exists() {
            if env_used {
                return Err(format!(
                    "路由配置错误（routing.config）：同时配置了 {BASE_DOMAIN_ENV} 与 {}，请只保留其一（推荐 routes.json）",
                    routes_path.display()
                ));
            }
            let raw = fs::read_to_string(&routes_path).map_err(|e| {
                format!(
                    "路由配置错误（routing.config）：读取 {} 失败：{e}",
                    routes_path.display()
                )
            })?;
            let table = RoutingTable::from_json(&raw).map_err(|e| {
                format!(
                    "路由配置错误（routing.config）：{}：{e}",
                    routes_path.display()
                )
            })?;
            (Arc::new(table), file_fingerprint(&routes_path))
        } else {
            (env_default.clone(), None)
        };
        Ok(Arc::new(Self {
            path: Some(routes_path),
            env_default,
            env_locked: env_used,
            cached: RwLock::new(CachedRouting {
                fingerprint,
                table,
                last_error: None,
            }),
        }))
    }

    /// 进程内默认表（无文件监听，供测试与运维进程使用）：纯路径模型，主机绑定 Cookie。
    pub fn in_memory_default() -> Arc<Self> {
        let table = Arc::new(RoutingTable::built_in_defaults());
        Arc::new(Self {
            path: None,
            env_default: table.clone(),
            env_locked: false,
            cached: RwLock::new(CachedRouting {
                fingerprint: None,
                table,
                last_error: None,
            }),
        })
    }

    /// 当前生效表来源。
    pub fn source(&self) -> RoutingSource {
        if self
            .path
            .as_deref()
            .is_some_and(|path| fs::metadata(path).is_ok())
        {
            RoutingSource::RoutesFile
        } else if self.env_locked {
            RoutingSource::BaseDomainEnv
        } else {
            RoutingSource::BuiltinDefault
        }
    }

    /// 是否由 `HIVEPOST_BASE_DOMAIN` 锁定（与 `routes.json` 互斥，控制台不可写回文件）。
    pub fn env_locked(&self) -> bool {
        self.env_locked
    }

    /// 控制台保存：先写临时文件（Unix 0600）再原子替换 `config/routes.json`，并立即生效
    /// （同步更新缓存，避免同长度/同时间粒度的指纹碰撞导致读到旧表）。
    pub fn write_table(&self, table: &RoutingTable, raw: &str) -> Result<(), String> {
        if self.env_locked {
            return Err(format!(
                "已配置环境变量 {BASE_DOMAIN_ENV}，与 config/routes.json 互斥；请先移除该环境变量"
            ));
        }
        let Some(path) = self.path.as_deref() else {
            return Err("当前路由存储不支持写入文件".to_string());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建路由配置目录失败：{e}"))?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, raw.as_bytes()).map_err(|e| format!("写入路由配置临时文件失败：{e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path).map_err(|e| format!("替换路由配置文件失败：{e}"))?;
        let fingerprint = file_fingerprint(path);
        let mut guard = self
            .cached
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        guard.table = Arc::new(table.clone());
        guard.fingerprint = fingerprint;
        guard.last_error = None;
        Ok(())
    }

    /// 控制台恢复内置默认：删除 `config/routes.json`（若存在）并立即回退默认/环境展开表。
    pub fn reset_to_default(&self) -> Result<(), String> {
        if self.env_locked {
            return Err(format!(
                "已配置环境变量 {BASE_DOMAIN_ENV}，与 config/routes.json 互斥；请先移除该环境变量"
            ));
        }
        let Some(path) = self.path.as_deref() else {
            return Err("当前路由存储不支持删除文件".to_string());
        };
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("删除路由配置文件失败：{err}")),
        }
        let mut guard = self
            .cached
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        guard.table = self.env_default.clone();
        guard.fingerprint = None;
        guard.last_error = None;
        Ok(())
    }

    /// 当前生效的绑定表（文件变化时按指纹热加载；非法更新保留上一份有效表）。
    pub fn current(&self) -> Arc<RoutingTable> {
        let Some(path) = self.path.as_deref() else {
            return self
                .cached
                .read()
                .map(|guard| guard.table.clone())
                .unwrap_or_else(|poison| poison.into_inner().table.clone());
        };
        let fingerprint = file_fingerprint(path);
        {
            let guard = self
                .cached
                .read()
                .unwrap_or_else(|poison| poison.into_inner());
            if guard.fingerprint == fingerprint {
                return guard.table.clone();
            }
        }
        let mut guard = self
            .cached
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        if guard.fingerprint == fingerprint {
            return guard.table.clone();
        }
        let outcome = match &fingerprint {
            None => Ok(self.env_default.clone()),
            Some(_) => fs::read_to_string(path)
                .map_err(|e| format!("读取失败：{e}"))
                .and_then(|raw| {
                    RoutingTable::from_json(&raw)
                        .map(Arc::new)
                        .map_err(|e| format!("校验失败：{e}"))
                }),
        };
        match outcome {
            Ok(table) => {
                guard.table = table;
                guard.last_error = None;
            }
            Err(error) => {
                if guard.last_error.as_deref() != Some(error.as_str()) {
                    eprintln!(
                        "路由配置热加载失败（{}），已保留上一份有效配置：{error}",
                        path.display()
                    );
                }
                guard.last_error = Some(error);
            }
        }
        guard.fingerprint = fingerprint;
        guard.table.clone()
    }

    /// 最近一次热加载失败的错误（成功或尚未失败时为 `None`）。
    pub fn last_error(&self) -> Option<String> {
        self.cached
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .last_error
            .clone()
    }
}

/// 从请求头取 `Host` 并做与 `request_origin` 一致的最小净化（小写、去空白；拒绝明显非法字符）。
pub fn request_host_lower(headers: &HeaderMap) -> Option<String> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())?
        .trim();
    if host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '\\'))
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_domain_table() -> RoutingTable {
        RoutingTable::from_base_domain("example.com:4318").unwrap()
    }

    fn table_from(json: &str) -> RoutingTable {
        RoutingTable::from_json(json).unwrap()
    }

    fn redirect(location: &str) -> HostAction {
        HostAction::Redirect {
            location: location.to_string(),
            status: StatusCode::FOUND,
        }
    }

    fn rewrite(path: &str) -> HostAction {
        HostAction::Continue {
            rewritten_path: Some(path.to_string()),
        }
    }

    fn pass() -> HostAction {
        HostAction::Continue {
            rewritten_path: None,
        }
    }

    fn reject(status: StatusCode, code: &str) -> impl Fn(HostAction) -> bool {
        let code = code.to_string();
        move |action| {
            matches!(
                action,
                HostAction::Reject { status: s, code: c, .. } if s == status && c == code.as_str()
            )
        }
    }

    #[test]
    fn built_in_defaults_keep_path_model_untouched() {
        let table = RoutingTable::built_in_defaults();
        assert_eq!(table.cookie_domain(), None);
        for (method, path) in [
            (Method::GET, "/"),
            (Method::GET, "/space/alice"),
            (Method::GET, "/space/alice/feed.xml"),
            (Method::GET, "/space"),
            (Method::GET, "/space/"),
            (Method::GET, "/space/login"),
            (Method::GET, "/studio"),
            (Method::GET, "/c/post/hello"),
            (Method::POST, "/studio"),
            (Method::POST, "/space/alice"),
            (Method::GET, "/workspace"),
            (Method::GET, "/account"),
            (Method::GET, "/console"),
            (Method::GET, "/api/console/overview"),
            (Method::GET, "/api/auth/me"),
        ] {
            assert_eq!(
                table.resolve("http", Some("127.0.0.1:4318"), &method, path),
                pass(),
                "{method} {path}"
            );
        }
        // 规范地址与旧 handle 本地跳转保持既有纯路径形态。
        assert_eq!(
            table.canonical_url(
                "http",
                Some("127.0.0.1:4318"),
                Surface::Space,
                "/space/alice"
            ),
            "http://127.0.0.1:4318/space/alice"
        );
        assert_eq!(
            table.canonical_url(
                "http",
                Some("127.0.0.1:4318"),
                Surface::Space,
                "/space/alice/feed.xml"
            ),
            "http://127.0.0.1:4318/space/alice/feed.xml"
        );
        assert_eq!(
            table.canonical_url("http", Some("127.0.0.1:4318"), Surface::PublicSite, "/"),
            "http://127.0.0.1:4318/"
        );
        assert_eq!(
            table.local_location("http", Some("127.0.0.1:4318"), Surface::Space, "/space/new"),
            "/space/new"
        );
        assert!(!table.allows_host("other.test"));
    }

    #[test]
    fn base_domain_expands_to_space_and_studio_hosts() {
        let table = base_domain_table();
        assert_eq!(table.cookie_domain(), Some("example.com"));
        assert!(table.allows_host("space.example.com:4318"));
        assert!(table.allows_host("studio.example.com:4318"));
        assert!(table.allows_host("alice.example.com:4318"));
        assert!(table.allows_host("example.com:4318"));
        assert!(!table.allows_host("space.example.com"));
        assert!(!table.allows_host("a.b.example.com:4318"));

        // 主域名规范跳转：空间路径按租户子域规范入口直跳（302 no-store 由 web 层按 FOUND 生成）。
        assert_eq!(
            table.resolve(
                "https",
                Some("example.com:4318"),
                &Method::GET,
                "/space/alice"
            ),
            redirect("https://alice.example.com:4318/")
        );
        assert_eq!(
            table.resolve(
                "https",
                Some("example.com:4318"),
                &Method::GET,
                "/space/alice?page=2"
            ),
            redirect("https://alice.example.com:4318/?page=2")
        );
        assert_eq!(
            table.resolve(
                "http",
                Some("example.com:4318"),
                &Method::HEAD,
                "/space/alice/feed.xml"
            ),
            redirect("http://alice.example.com:4318/feed.xml")
        );
        assert_eq!(
            table.resolve("https", Some("example.com:4318"), &Method::GET, "/studio"),
            redirect("https://studio.example.com:4318/")
        );
        assert_eq!(
            table.resolve(
                "https",
                Some("example.com:4318"),
                &Method::GET,
                "/studio?x=1"
            ),
            redirect("https://studio.example.com:4318/?x=1")
        );
        // 未映射路径保持既有语义：`/space` 404、`/space/login` 404、非 GET 不改写。
        for (method, path) in [
            (Method::GET, "/"),
            (Method::GET, "/space"),
            (Method::GET, "/space/"),
            (Method::GET, "/space/login"),
            (Method::GET, "/space/alice/extra"),
            (Method::GET, "/space/alice/feed.xml/x"),
            (Method::GET, "/studio/"),
            (Method::GET, "/c/post/hello"),
            (Method::GET, "/login"),
            (Method::POST, "/studio"),
            (Method::POST, "/space/alice"),
            (Method::POST, "/api/studio/content/entries"),
        ] {
            assert_eq!(
                table.resolve("https", Some("example.com:4318"), &method, path),
                pass(),
                "{method} {path}"
            );
        }

        // 规范地址：租户空间与作者订阅源在 `{handle}.<base>` 租户主机，站点与内容在主域名。
        assert_eq!(
            table.canonical_url(
                "http",
                Some("example.com:4318"),
                Surface::Space,
                "/space/alice"
            ),
            "http://alice.example.com:4318/"
        );
        assert_eq!(
            table.canonical_url(
                "http",
                Some("127.0.0.1:4318"),
                Surface::Space,
                "/space/alice/feed.xml"
            ),
            "http://alice.example.com:4318/feed.xml"
        );
        assert_eq!(
            table.canonical_url(
                "http",
                Some("127.0.0.1:4318"),
                Surface::PublicSite,
                "/c/post/x"
            ),
            "http://example.com:4318/c/post/x"
        );
        assert_eq!(
            table.canonical_url("http", Some("example.com:4318"), Surface::Studio, "/studio"),
            "http://studio.example.com:4318/"
        );
        // 旧 handle 跳转：空间主机 → 相对路径；主域名 / 租户主机 → 租户规范入口。
        assert_eq!(
            table.local_location(
                "http",
                Some("space.example.com:4318"),
                Surface::Space,
                "/space/new"
            ),
            "/new"
        );
        assert_eq!(
            table.local_location(
                "http",
                Some("example.com:4318"),
                Surface::Space,
                "/space/new"
            ),
            "http://new.example.com:4318/"
        );
        assert_eq!(
            table.space_redirect_url("http", Some("alice.example.com:4318"), "new", false),
            "http://new.example.com:4318/"
        );
    }

    #[test]
    fn space_host_is_read_only_and_redirects_everything_else() {
        let table = base_domain_table();
        let space = Some("space.example.com:4318");
        assert_eq!(
            table.resolve("http", space, &Method::GET, "/alice"),
            rewrite("/space/alice")
        );
        assert_eq!(
            table.resolve("http", space, &Method::GET, "/alice/feed.xml"),
            rewrite("/space/alice/feed.xml")
        );
        assert_eq!(
            table.resolve("http", space, &Method::GET, "/Alice-01"),
            rewrite("/space/Alice-01")
        );
        assert_eq!(
            table.resolve("http", space, &Method::GET, "/assets/public.abc.css"),
            pass()
        );
        assert_eq!(
            table.resolve("http", space, &Method::GET, "/media/deadbeef"),
            pass()
        );
        // 其余 GET/HEAD 回主域名同路径（保留查询串）。
        for path in [
            "/",
            "/space/alice",
            "/c/post/hello",
            "/login",
            "/studio",
            "/assets",
            "/ab",
            "/alice/other",
            "/alice.bob",
            "/%61lice",
        ] {
            assert_eq!(
                table.resolve("http", space, &Method::HEAD, path),
                redirect(&format!("http://example.com:4318{path}")),
                "{path}"
            );
        }
        assert_eq!(
            table.resolve("http", space, &Method::GET, "/login/feed.xml"),
            redirect("http://example.com:4318/login/feed.xml")
        );
        // 写请求一律 405。
        for (method, path) in [
            (Method::POST, "/alice"),
            (Method::POST, "/api/auth/login"),
            (Method::DELETE, "/assets/public.abc.css"),
            (Method::PUT, "/media/deadbeef"),
        ] {
            assert!(
                reject(StatusCode::METHOD_NOT_ALLOWED, "http.method-not-allowed")(
                    table.resolve("http", space, &method, path)
                ),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn studio_host_serves_page_assets_and_studio_api_only() {
        let table = base_domain_table();
        let studio = Some("studio.example.com:4318");
        assert_eq!(
            table.resolve("https", studio, &Method::GET, "/"),
            rewrite("/studio")
        );
        assert_eq!(
            table.resolve("https", studio, &Method::GET, "/studio"),
            pass()
        );
        assert_eq!(
            table.resolve("https", studio, &Method::GET, "/assets/studio.abc.js"),
            pass()
        );
        assert_eq!(
            table.resolve("https", studio, &Method::GET, "/media/deadbeef"),
            pass()
        );
        for (method, path) in [
            (Method::GET, "/api/studio/content"),
            (Method::POST, "/api/studio/content/entries"),
            (Method::POST, "/api/studio/content/entries/x/status"),
            (Method::POST, "/api/studio/content/preview"),
            (Method::POST, "/api/studio/content/media/upload"),
            (Method::GET, "/api/auth/me"),
            (Method::POST, "/api/auth/logout"),
        ] {
            assert_eq!(
                table.resolve("https", studio, &method, path),
                pass(),
                "{method} {path}"
            );
        }
        for path in [
            "/api/console/agent",
            "/api/console/content",
            "/api/agent",
            "/api/auth/login",
            "/api/auth/password",
            "/api/platform/admin/accounts",
            "/api/studio",
        ] {
            assert!(
                reject(StatusCode::NOT_FOUND, "http.not-found")(table.resolve(
                    "https",
                    studio,
                    &Method::GET,
                    path
                )),
                "{path}"
            );
        }
        for path in [
            "/workspace",
            "/account",
            "/console",
            "/c/post/hello",
            "/login",
            "/api",
        ] {
            assert_eq!(
                table.resolve("https", studio, &Method::HEAD, path),
                redirect(&format!("https://example.com:4318{path}")),
                "{path}"
            );
        }
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            assert!(
                reject(StatusCode::METHOD_NOT_ALLOWED, "http.method-not-allowed")(table.resolve(
                    "https",
                    studio,
                    &method,
                    "/workspace"
                )),
                "{method} /workspace"
            );
        }
    }

    const EXACT_BINDINGS_JSON: &str = r#"{
      "schema": 1,
      "primaryHost": "example.test",
      "bindings": [
        { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site", "sessionScope": "shared-parent" },
        { "id": "space", "host": "space.example.test", "pathPrefix": "/", "surface": "space", "sessionScope": "shared-parent" },
        { "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio", "sessionScope": "shared-parent" },
        { "id": "console", "host": "admin.example.test", "pathPrefix": "/", "surface": "console", "sessionScope": "shared-parent" },
        { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account", "sessionScope": "shared-parent" },
        { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace", "sessionScope": "shared-parent" }
      ]
    }"#;

    #[test]
    fn binding_table_binds_multiple_hosts_to_surfaces() {
        let table = table_from(EXACT_BINDINGS_JSON);
        assert_eq!(table.cookie_domain(), Some("example.test"));
        assert_eq!(table.bindings.len(), 6);
        // 精确主机集合 + primaryHost 允许；其它主机不允许。
        assert!(table.allows_host("example.test"));
        assert!(table.allows_host("space.example.test"));
        assert!(table.allows_host("admin.example.test"));
        assert!(!table.allows_host("evil.test"));
        // 未绑定主机（即使基础守卫放行的回环主机）在精确绑定模式下没有入口。
        assert!(reject(StatusCode::NOT_FOUND, "http.not-found")(
            table.resolve("http", Some("127.0.0.1:4318"), &Method::GET, "/")
        ));

        // 主域名：公开站点直通；`/space/{handle}`、`/studio` 302 到各自业务面的精确主机入口。
        assert_eq!(
            table.resolve("http", Some("example.test"), &Method::GET, "/"),
            pass()
        );
        assert_eq!(
            table.resolve("http", Some("example.test"), &Method::GET, "/c/post/hello"),
            pass()
        );
        assert_eq!(
            table.resolve("http", Some("example.test"), &Method::GET, "/space/alice"),
            redirect("http://space.example.test/alice")
        );
        assert_eq!(
            table.resolve(
                "http",
                Some("example.test"),
                &Method::GET,
                "/space/alice/feed.xml"
            ),
            redirect("http://space.example.test/alice/feed.xml")
        );
        assert_eq!(
            table.resolve("http", Some("example.test"), &Method::GET, "/studio"),
            redirect("http://studio.example.test/")
        );

        // 管理主机：`/` → `/console`，控制台接口可用，其它业务接口 404，其余页面回主域名。
        let admin = Some("admin.example.test");
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/"),
            rewrite("/console")
        );
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/console"),
            pass()
        );
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/console/plugin/demo"),
            pass()
        );
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/api/console/overview"),
            pass()
        );
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/api/platform/admin/plugins"),
            pass()
        );
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/api/themes/active"),
            pass()
        );
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/api/auth/me"),
            pass()
        );
        assert!(reject(StatusCode::NOT_FOUND, "http.not-found")(
            table.resolve("http", admin, &Method::GET, "/api/studio/content")
        ));
        assert!(reject(StatusCode::NOT_FOUND, "http.not-found")(
            table.resolve("http", admin, &Method::GET, "/api/agent")
        ));
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/workspace"),
            redirect("http://example.test/workspace")
        );
        assert_eq!(
            table.resolve("http", admin, &Method::POST, "/workspace"),
            HostAction::Reject {
                status: StatusCode::METHOD_NOT_ALLOWED,
                code: "http.method-not-allowed",
                message: "该主机上的业务面不接受此写请求",
            }
        );

        // 主域名上的路径绑定仍可命中（account / workspace 前缀）。
        assert_eq!(
            table.resolve("http", Some("example.test"), &Method::GET, "/account"),
            pass()
        );
        assert_eq!(
            table.resolve("http", Some("example.test"), &Method::GET, "/workspace"),
            pass()
        );

        // 规范地址按绑定计算。
        assert_eq!(
            table.canonical_url("http", Some("example.test"), Surface::Space, "/space/alice"),
            "http://space.example.test/alice"
        );
        assert_eq!(
            table.canonical_url("http", Some("example.test"), Surface::Studio, "/studio"),
            "http://studio.example.test/"
        );
        // 挂载前缀 `/` 替换原生基路径 `/console`：`/console/plugin/demo` ↔ `/plugin/demo`
        //（精确主机上两种写法都接受，`/console/plugin/*` 为原生别名）。
        assert_eq!(
            table.canonical_url(
                "http",
                Some("example.test"),
                Surface::Console,
                "/console/plugin/demo"
            ),
            "http://admin.example.test/plugin/demo"
        );
        assert_eq!(
            table.resolve("http", admin, &Method::GET, "/plugin/demo"),
            rewrite("/console/plugin/demo")
        );
        assert_eq!(
            table.canonical_url(
                "http",
                Some("example.test"),
                Surface::PublicSite,
                "/c/post/x"
            ),
            "http://example.test/c/post/x"
        );
        assert_eq!(
            table.local_location(
                "http",
                Some("space.example.test"),
                Surface::Space,
                "/space/new"
            ),
            "/new"
        );
    }

    #[test]
    fn alias_bindings_and_permanent_redirects() {
        let table = table_from(
            r#"{
              "aliasRedirect": "permanent",
              "bindings": [
                { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
                { "id": "site-www", "host": "www.example.test", "pathPrefix": "/", "surface": "public-site", "canonical": false },
                { "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" },
                { "id": "studio", "host": "example.test", "pathPrefix": "/studio", "surface": "studio" },
                { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
                { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
                { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }
              ]
            }"#,
        );
        assert_eq!(table.cookie_domain(), None);
        // www 别名主机 → 301 到主域名同路径（保留查询串）。
        assert_eq!(
            table.resolve(
                "https",
                Some("www.example.test"),
                &Method::GET,
                "/c/post/x?a=1"
            ),
            HostAction::Redirect {
                location: "https://example.test/c/post/x?a=1".to_string(),
                status: StatusCode::MOVED_PERMANENTLY,
            }
        );
        // 路径模型（无子域名）下 `/space/{handle}` 直通。
        assert_eq!(
            table.resolve("https", Some("example.test"), &Method::GET, "/space/alice"),
            pass()
        );
        assert_eq!(
            table.canonical_url(
                "https",
                Some("example.test"),
                Surface::Space,
                "/space/alice"
            ),
            "https://example.test/space/alice"
        );
    }

    #[test]
    fn path_prefix_mounts_rewrite_to_native_surface_paths() {
        let table = table_from(
            r#"{
              "bindings": [
                { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
                { "id": "space", "host": "example.test", "pathPrefix": "/u", "surface": "space" },
                { "id": "studio", "host": "example.test", "pathPrefix": "/studio", "surface": "studio" },
                { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
                { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
                { "id": "console", "host": "example.test", "pathPrefix": "/admin", "surface": "console" }
              ]
            }"#,
        );
        // `/u/alice` → `/space/alice`；`/admin` → `/console`；`/admin/plugin/x` 前缀改写。
        assert_eq!(
            table.resolve("https", Some("example.test"), &Method::GET, "/u/alice"),
            rewrite("/space/alice")
        );
        assert_eq!(
            table.resolve(
                "https",
                Some("example.test"),
                &Method::GET,
                "/u/alice/feed.xml"
            ),
            rewrite("/space/alice/feed.xml")
        );
        assert_eq!(
            table.resolve("https", Some("example.test"), &Method::GET, "/admin"),
            rewrite("/console")
        );
        assert_eq!(
            table.resolve(
                "https",
                Some("example.test"),
                &Method::GET,
                "/admin/plugin/x"
            ),
            rewrite("/console/plugin/x")
        );
        // `/studio` 原生别名命中 studio 绑定（不是改写）。
        assert_eq!(
            table.resolve("https", Some("example.test"), &Method::GET, "/studio"),
            pass()
        );
        assert_eq!(
            table.canonical_url(
                "https",
                Some("example.test"),
                Surface::Space,
                "/space/alice"
            ),
            "https://example.test/u/alice"
        );
        assert_eq!(
            table.canonical_url(
                "https",
                Some("example.test"),
                Surface::Console,
                "/console/plugin/x"
            ),
            "https://example.test/admin/plugin/x"
        );
        assert_eq!(
            table.local_location("https", Some("example.test"), Surface::Space, "/space/new"),
            "/u/new"
        );
    }

    #[test]
    fn exact_host_without_shared_parent_uses_host_only_with_handoff() {
        // host-only 跨主机登录由一次性 handoff code 完成（不依赖 shared-parent），
        // 需要登录态的业务面可以绑定到独立精确主机而无需共享父域 Cookie。
        let raw = r#"{
          "primaryHost": "example.test",
          "bindings": [
            { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
            { "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio" },
            { "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" },
            { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
            { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
            { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }
          ]
        }"#;
        let table = table_from(raw);
        assert_eq!(table.cookie_domain(), None);
        let studio = Some("studio.example.test");
        assert_eq!(
            table.resolve("https", studio, &Method::GET, "/"),
            rewrite("/studio")
        );
        assert_eq!(
            table.resolve("https", studio, &Method::GET, "/api/auth/me"),
            pass()
        );
        assert_eq!(
            table.resolve("https", studio, &Method::GET, "/api/studio/content"),
            pass()
        );
        // 仅显式开放两条 handoff 路径，其它未归属接口仍 404；别名主机仍拒绝写。
        assert_eq!(
            table.resolve("https", studio, &Method::POST, "/api/auth/handoff"),
            pass()
        );
        assert_eq!(
            table.resolve("https", studio, &Method::POST, "/api/auth/handoff/exchange"),
            pass()
        );
        assert!(reject(StatusCode::NOT_FOUND, "http.not-found")(
            table.resolve("https", studio, &Method::GET, "/api/auth/login")
        ));
        assert!(reject(StatusCode::NOT_FOUND, "http.not-found")(
            table.resolve("https", studio, &Method::GET, "/api/auth/handoff")
        ));
        assert!(reject(StatusCode::NOT_FOUND, "http.not-found")(
            table.resolve("https", studio, &Method::GET, "/api/console/overview")
        ));
        // 目标主机校验：精确绑定与规范主域名可作目标；未绑定/协议/IP 拒绝。
        assert_eq!(
            table.handoff_target("Studio.Example.Test"),
            Ok(HandoffTarget::Host("studio.example.test".to_string()))
        );
        assert_eq!(
            table.handoff_target("EXAMPLE.TEST"),
            Ok(HandoffTarget::Host("example.test".to_string()))
        );
        assert!(table.handoff_target("other.test").is_err());
        assert!(table.handoff_target("https://studio.example.test").is_err());
        assert!(table.handoff_target("127.0.0.1").is_err());

        // 只把只读空间业务面放到独立主机时，host-only 会话同样可用（无需共享父域）。
        let ok = r#"{
          "bindings": [
            { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
            { "id": "space", "host": "space.example.test", "pathPrefix": "/", "surface": "space" },
            { "id": "studio", "host": "example.test", "pathPrefix": "/studio", "surface": "studio" },
            { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
            { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
            { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }
          ]
        }"#;
        let table = table_from(ok);
        assert_eq!(table.cookie_domain(), None);
        assert_eq!(
            table.resolve("https", Some("space.example.test"), &Method::GET, "/alice"),
            rewrite("/space/alice")
        );
        // 只读空间主机也显式开放 handoff 最小路径的 POST；别名主机仍拒绝写入。
        assert_eq!(
            table.resolve(
                "https",
                Some("space.example.test"),
                &Method::POST,
                "/api/auth/handoff/exchange"
            ),
            pass()
        );
        assert!(reject(
            StatusCode::METHOD_NOT_ALLOWED,
            "http.method-not-allowed"
        )(table.resolve(
            "https",
            Some("space.example.test"),
            &Method::POST,
            "/api/auth/login"
        )));
        let alias = table_from(
            r#"{
              "primaryHost": "example.test",
              "bindings": [
                { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
                { "id": "alias", "host": "www.example.test", "pathPrefix": "/", "surface": "public-site", "canonical": false },
                { "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" },
                { "id": "studio", "host": "example.test", "pathPrefix": "/studio", "surface": "studio" },
                { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
                { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
                { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }
              ]
            }"#,
        );
        assert!(reject(
            StatusCode::METHOD_NOT_ALLOWED,
            "http.method-not-allowed"
        )(alias.resolve(
            "https",
            Some("www.example.test"),
            &Method::POST,
            "/api/auth/handoff"
        )));
    }

    #[test]
    fn tenant_wildcard_and_custom_domain_routing_and_canonical_urls() {
        let raw = r#"{
          "schema": 1,
          "primaryHost": "example.test",
          "bindings": [
            { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
            { "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" },
            { "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio" },
            { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
            { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
            { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" },
            { "id": "tenants", "host": "*.example.test", "pathPrefix": "/", "surface": "space" },
            { "id": "alice-custom", "host": "alice.example.org", "pathPrefix": "/", "surface": "space", "handle": "Alice" }
          ]
        }"#;
        let table = table_from(raw);
        assert_eq!(table.cookie_domain(), None);
        assert!(table.allows_host("alice.example.test"));
        assert!(table.allows_host("www.example.test"));
        assert!(table.allows_host("alice.example.org"));
        assert!(!table.allows_host("evil.org"));
        assert!(!table.allows_host("a.b.example.test"));
        assert!(table.is_tenant_host(Some("alice.example.test")));
        assert!(table.is_tenant_host(Some("alice.example.org")));
        assert!(!table.is_tenant_host(Some("studio.example.test")));
        assert_eq!(
            table
                .tenant_handle_for_host(Some("Alice.Example.Test"))
                .as_deref(),
            Some("alice")
        );
        assert_eq!(
            table
                .tenant_handle_for_host(Some("alice.example.org"))
                .as_deref(),
            Some("alice")
        );
        assert_eq!(table.tenant_handle_for_host(Some("www.example.test")), None);

        // 通配租户主机：根与作者 feed 改写为只读空间；其余只读路径回主域名；写 405；接口 404。
        let tenant = Some("bob.example.test");
        assert_eq!(
            table.resolve("http", tenant, &Method::GET, "/"),
            rewrite("/space/bob")
        );
        assert_eq!(
            table.resolve("http", tenant, &Method::HEAD, "/feed.xml"),
            rewrite("/space/bob/feed.xml")
        );
        assert_eq!(
            table.resolve("http", tenant, &Method::GET, "/space/bob"),
            redirect("http://example.test/space/bob")
        );
        assert_eq!(
            table.resolve("http", tenant, &Method::GET, "/c/post/hello?a=1"),
            redirect("http://example.test/c/post/hello?a=1")
        );
        assert!(reject(
            StatusCode::METHOD_NOT_ALLOWED,
            "http.method-not-allowed"
        )(table.resolve("http", tenant, &Method::POST, "/")));
        assert!(reject(StatusCode::NOT_FOUND, "http.not-found")(
            table.resolve("http", tenant, &Method::GET, "/api/studio/content")
        ));
        assert!(reject(StatusCode::NOT_FOUND, "http.not-found")(
            table.resolve("http", tenant, &Method::GET, "/api/auth/me")
        ));
        // 显式最小交接路径仍在所有绑定主机可用。
        assert_eq!(
            table.resolve("http", tenant, &Method::POST, "/api/auth/handoff"),
            pass()
        );
        assert_eq!(
            table.resolve("http", tenant, &Method::GET, "/assets/app.css"),
            pass()
        );
        assert_eq!(
            table.resolve("http", tenant, &Method::GET, "/media/deadbeef"),
            pass()
        );
        // 切片 ④：租户登录交接目标（通配派生与自定义域）与 `/_handoff` 落地路径。
        assert_eq!(
            table.handoff_target("Bob.Example.Test"),
            Ok(HandoffTarget::Tenant {
                host: "bob.example.test".to_string(),
                handle: "bob".to_string(),
            })
        );
        assert_eq!(
            table.handoff_target("alice.example.org"),
            Ok(HandoffTarget::Tenant {
                host: "alice.example.org".to_string(),
                handle: "alice".to_string(),
            })
        );
        for rejected in [
            "www.example.test",
            "admin.example.test",
            "ab.example.test",
            "a.b.example.test",
            "evil.org",
            "https://bob.example.test",
            "bob.example.test/x",
            "127.0.0.1",
        ] {
            assert!(table.handoff_target(rejected).is_err(), "{rejected}");
        }
        assert_eq!(
            table.tenant_form_action_sources("http"),
            vec![
                "http://*.example.test".to_string(),
                "http://alice.example.org".to_string()
            ]
        );
        // 切片 ⑤：自定义域申请 host 规范化/冲突判定与租户 handle 判定。
        assert_eq!(
            normalize_domain_request_host("SHOP.Example.COM"),
            Ok("shop.example.com".to_string())
        );
        assert_eq!(
            normalize_domain_request_host("shop.example.com"),
            Ok("shop.example.com".to_string())
        );
        for invalid in [
            "https://shop.example.com",
            "shop.example.com:443",
            "shop.example.com/path",
            "*.example.com",
            "127.0.0.1",
            "localhost",
            "single",
            "-bad.example.com",
            "bad-.example.com",
            "bad_shop.example.com",
            "shop.example.com.",
            "shop..example.com",
            "123.456",
            "",
        ] {
            assert!(normalize_domain_request_host(invalid).is_err(), "{invalid}");
        }
        assert!(table.domain_request_host_conflicts("example.test"));
        assert!(table.domain_request_host_conflicts("www.example.test"));
        assert!(table.domain_request_host_conflicts("studio.example.test"));
        assert!(table.domain_request_host_conflicts("bob.example.test"));
        assert!(table.domain_request_host_conflicts("alice.example.org"));
        assert!(!table.domain_request_host_conflicts("shop.example.org"));
        assert!(valid_tenant_handle("alice"));
        assert!(!valid_tenant_handle("alice_x"));
        assert!(!valid_tenant_handle("www"));
        assert!(!valid_tenant_handle("ab"));
        assert_eq!(
            table.with_tenant_form_action(
                "default-src 'self'; script-src 'self'; form-action 'self'",
                "http"
            ),
            "default-src 'self'; script-src 'self'; form-action 'self' http://*.example.test http://alice.example.org"
        );
        assert_eq!(
            RoutingTable::built_in_defaults().with_tenant_form_action("form-action 'self'", "http"),
            "form-action 'self'"
        );
        assert_eq!(
            table.resolve("http", tenant, &Method::POST, "/_handoff"),
            pass()
        );
        assert_eq!(
            table.resolve(
                "http",
                Some("alice.example.org"),
                &Method::POST,
                "/_handoff"
            ),
            pass()
        );
        for host in [tenant, Some("alice.example.org")] {
            assert!(reject(
                StatusCode::METHOD_NOT_ALLOWED,
                "http.method-not-allowed"
            )(table.resolve(
                "http",
                host,
                &Method::GET,
                "/_handoff"
            )));
        }
        for host in [
            "example.test",
            "studio.example.test",
            "www.example.test",
            "ab.example.test",
        ] {
            assert!(
                reject(StatusCode::NOT_FOUND, "http.not-found")(table.resolve(
                    "http",
                    Some(host),
                    &Method::POST,
                    "/_handoff"
                )),
                "{host}"
            );
        }
        // 保留字 / 非法 handle 子域拒绝 404（不当作租户空间，也不回退 * 全量路由）。
        for blocked in ["www.example.test", "admin.example.test", "ab.example.test"] {
            assert!(
                reject(StatusCode::NOT_FOUND, "http.not-found")(table.resolve(
                    "http",
                    Some(blocked),
                    &Method::GET,
                    "/"
                )),
                "{blocked}"
            );
        }
        // 精确主机绑定优先于通配：studio 仍是 studio 面，不当作租户。
        assert_eq!(
            table.resolve("http", Some("studio.example.test"), &Method::GET, "/"),
            rewrite("/studio")
        );
        assert_eq!(
            table.resolve(
                "http",
                Some("studio.example.test"),
                &Method::GET,
                "/api/auth/me"
            ),
            pass()
        );

        // 自定义域主机：同一租户只读语义，精确主机绑定。
        let custom = Some("alice.example.org");
        assert_eq!(
            table.resolve("http", custom, &Method::GET, "/"),
            rewrite("/space/alice")
        );
        assert_eq!(
            table.resolve("http", custom, &Method::GET, "/feed.xml"),
            rewrite("/space/alice/feed.xml")
        );
        assert!(reject(
            StatusCode::METHOD_NOT_ALLOWED,
            "http.method-not-allowed"
        )(table.resolve("http", custom, &Method::POST, "/")));
        assert_eq!(
            table.resolve("http", custom, &Method::GET, "/login"),
            redirect("http://example.test/login")
        );

        // 主域名空间路径直达租户规范入口（自定义域优先于通配子域）。
        assert_eq!(
            table.resolve("http", Some("example.test"), &Method::GET, "/space/alice"),
            redirect("http://alice.example.org/")
        );
        assert_eq!(
            table.resolve(
                "http",
                Some("example.test"),
                &Method::GET,
                "/space/alice/feed.xml"
            ),
            redirect("http://alice.example.org/feed.xml")
        );
        assert_eq!(
            table.resolve("http", Some("example.test"), &Method::GET, "/space/bob"),
            redirect("http://bob.example.test/")
        );

        // 规范地址：自定义域优先，其次 `{handle}.<base>`，站点内容仍在主域名。
        assert_eq!(
            table.canonical_url(
                "https",
                Some("example.test"),
                Surface::Space,
                "/space/alice"
            ),
            "https://alice.example.org/"
        );
        assert_eq!(
            table.canonical_url(
                "https",
                Some("example.test"),
                Surface::Space,
                "/space/bob/feed.xml"
            ),
            "https://bob.example.test/feed.xml"
        );
        assert_eq!(
            table.canonical_url(
                "https",
                Some("example.test"),
                Surface::PublicSite,
                "/c/post/hello"
            ),
            "https://example.test/c/post/hello"
        );
        // 旧 handle 跳转：租户主机与旧主机都指向当前 handle 的租户规范入口。
        assert_eq!(
            table.space_redirect_url("http", Some("old.example.test"), "bob", false),
            "http://bob.example.test/"
        );
        assert_eq!(
            table.space_redirect_url("http", Some("old.example.test"), "alice", true),
            "http://alice.example.org/feed.xml"
        );

        // 危险变更：新增/移除租户主机或自定义域映射都需要二次确认。
        let without_tenant = r#"{
          "primaryHost": "example.test",
          "bindings": [
            { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
            { "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" },
            { "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio" },
            { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
            { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
            { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }
          ]
        }"#;
        let plain = table_from(without_tenant);
        let added = plain.dangerous_changes(&table);
        assert!(added.contains(&"tenant-domain"), "{added:?}");
        let removed = table.dangerous_changes(&plain);
        assert!(removed.contains(&"tenant-domain"), "{removed:?}");
    }

    #[test]
    fn tenant_binding_config_validation_fails_closed() {
        let base_prefix = r#"
          { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
          { "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" },
          { "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio" },
          { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
          { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
          { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }
        "#;
        let invalid_tables = [
            // 通配主机只能绑定只读 space 面、根挂载、canonical=true，且不能声明 handle。
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"t","host":"*.example.test","pathPrefix":"/","surface":"studio" }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"t","host":"*.example.test","pathPrefix":"/t","surface":"space" }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"t","host":"*.example.test","pathPrefix":"/","surface":"space","canonical":false }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"t","host":"*.example.test","pathPrefix":"/","surface":"space","handle":"alice" }} ] }}"#
            ),
            // 通配 base 必须在规范主域名之下且端口一致。
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"t","host":"*.other.test","pathPrefix":"/","surface":"space" }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"t","host":"*.example.test:4318","pathPrefix":"/","surface":"space" }} ] }}"#
            ),
            // 每张表最多一条通配绑定。
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"t1","host":"*.example.test","pathPrefix":"/","surface":"space" }}, {{ "id":"t2","host":"*.sites.example.test","pathPrefix":"/","surface":"space" }} ] }}"#
            ),
            // 自定义域：handle 格式/保留字/重复、不能与主域名相同、不能与其它绑定共享主机、不能非 canonical。
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"c","host":"alice.example.org","pathPrefix":"/","surface":"space","handle":"ab" }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"c","host":"alice.example.org","pathPrefix":"/","surface":"space","handle":"Admin" }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"c1","host":"a.example.org","pathPrefix":"/","surface":"space","handle":"alice" }}, {{ "id":"c2","host":"b.example.org","pathPrefix":"/","surface":"space","handle":"alice" }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"c","host":"example.test","pathPrefix":"/","surface":"space","handle":"alice" }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"c","host":"studio.example.test","pathPrefix":"/","surface":"space","handle":"alice" }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"c","host":"alice.example.org","pathPrefix":"/","surface":"space","handle":"alice","canonical":false }} ] }}"#
            ),
            format!(
                r#"{{ "primaryHost":"example.test","bindings":[ {base_prefix}, {{ "id":"c","host":"www.example.test","pathPrefix":"/","surface":"space","handle":"alice" }} ] }}"#
            ),
        ];
        for raw in invalid_tables {
            assert!(
                RoutingTable::from_json(&raw).is_err(),
                "应拒绝非法租户/自定义域配置：{raw}"
            );
        }
    }

    #[test]
    fn invalid_route_configs_fail_closed() {
        let base_bindings = r#"
          { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
          { "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" },
          { "id": "studio", "host": "example.test", "pathPrefix": "/studio", "surface": "studio" },
          { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
          { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
          { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }
        "#;
        let ok = format!(r#"{{ "bindings": [ {base_bindings} ] }}"#);
        assert!(RoutingTable::from_json(&ok).is_ok());

        // 未知字段 / 非法 JSON / 空绑定。
        assert!(RoutingTable::from_json("{not json").is_err());
        assert!(RoutingTable::from_json(r#"{"bindings":[],"extra":1}"#).is_err());
        assert!(RoutingTable::from_json(r#"{"bindings":[]}"#).is_err());
        // schema 不支持。
        assert!(RoutingTable::from_json(&format!(
            r#"{{"schema":2,"bindings":[ {base_bindings} ]}}"#
        ))
        .is_err());
        // 业务面未知 / 前端不支持 / 缺少业务面 / 重复 canonical / 重复挂载点 / 重复 id。
        assert!(RoutingTable::from_json(&format!(
            r#"{{ "bindings": [ {base_bindings}, {{ "id":"pay","host":"example.test","pathPrefix":"/pay","surface":"app:checkout" }} ] }}"#
        ))
        .is_err());
        assert!(RoutingTable::from_json(&format!(
            r#"{{ "bindings": [ {base_bindings}, {{ "id":"x","host":"example.test","pathPrefix":"/x","surface":"space","frontend":"custom" }} ] }}"#
        ))
        .is_err());
        assert!(RoutingTable::from_json(
            r#"{"bindings":[{"id":"only","host":"example.test","pathPrefix":"/","surface":"public-site"}]}"#
        )
        .is_err());
        assert!(RoutingTable::from_json(&format!(
            r#"{{ "bindings": [ {base_bindings}, {{ "id":"dup-canon","host":"example.test","pathPrefix":"/x","surface":"space","canonical":true }} ] }}"#
        ))
        .is_err());
        assert!(RoutingTable::from_json(&format!(
            r#"{{ "bindings": [ {base_bindings}, {{ "id":"dup-mount","host":"example.test","pathPrefix":"/space","surface":"space","canonical":false }} ] }}"#
        ))
        .is_err());
        // 主机：协议前缀 / 路径 / IP / 通配符不支持。
        for bad_host in [
            "https://example.test",
            "example.test/x",
            "127.0.0.1",
            "*.example.test",
        ] {
            let raw = ok.replace("example.test", bad_host);
            assert!(
                RoutingTable::from_json(&raw).is_err(),
                "应拒绝主机 {bad_host}"
            );
        }
        // 路径前缀：非法字符 / 尾斜杠 / 保留前缀。
        for bad_prefix in [
            "//", "api", "/api", "/assets", "/media", "/space/", "/a//b", "/a b",
        ] {
            let raw = ok.replace(
                "\"pathPrefix\": \"/space\"",
                &format!("\"pathPrefix\": \"{bad_prefix}\""),
            );
            assert!(
                RoutingTable::from_json(&raw).is_err(),
                "应拒绝 pathPrefix {bad_prefix}"
            );
        }
        // aliasRedirect 非法值。
        assert!(RoutingTable::from_json(&format!(
            r#"{{ "aliasRedirect":"always","bindings":[ {base_bindings} ]}}"#
        ))
        .is_err());
        // 有精确主机绑定但没有规范主域名。
        assert!(RoutingTable::from_json(&format!(
            r#"{{ "bindings": [ {base_bindings}, {{ "id":"s","host":"space.example.test","pathPrefix":"/","surface":"space" }}, {{ "id":"st","host":"studio.example.test","pathPrefix":"/","surface":"studio" }} ] }}"#
        ))
        .is_err());
        // shared-parent 主机不在主域名之下。
        assert!(RoutingTable::from_json(&format!(
            r#"{{ "primaryHost":"example.test","bindings":[ {base_bindings}, {{ "id":"other","host":"other.test","pathPrefix":"/","surface":"space","sessionScope":"shared-parent" }} ] }}"#
        ))
        .is_err());
    }

    #[test]
    fn base_domain_parse_rejects_invalid_values() {
        for bad in [
            "",
            "https://example.com",
            "example.com/path",
            "user@example.com",
            "example.com:0",
            "example.com:99999",
            "example.com:abc",
            "127.0.0.1",
            "127.0.0.1:4318",
            "[::1]:4318",
            "::1",
            "bad..example.com",
            ".example.com",
            "example.com.",
            "-bad.example.com",
            "exa mple.com",
            "exa_mple.com",
        ] {
            assert!(
                RoutingTable::from_base_domain(bad).is_err(),
                "应拒绝非法主域名：{bad:?}"
            );
        }
        let table = RoutingTable::from_base_domain("  Example.COM:4318 ").unwrap();
        assert_eq!(table.cookie_domain(), Some("example.com"));
        assert_eq!(
            table.canonical_url("http", None, Surface::Space, "/space/alice"),
            "http://alice.example.com:4318/"
        );
    }

    #[test]
    fn view_roundtrips_and_preserves_dispatch_semantics() {
        let table = table_from(EXACT_BINDINGS_JSON);
        let view = table.to_view();
        assert_eq!(view.schema, 1);
        assert_eq!(view.primary_host.as_deref(), Some("example.test"));
        assert_eq!(view.alias_redirect, "temporary");
        assert_eq!(view.bindings.len(), 6);
        let text = table.to_json_text().unwrap();
        let parsed = RoutingTable::from_json(&text).unwrap();
        assert_eq!(parsed.to_view(), view);
        assert_eq!(parsed.cookie_domain(), table.cookie_domain());
        for (method, host, path) in [
            (Method::GET, "example.test", "/space/alice"),
            (Method::GET, "admin.example.test", "/"),
            (Method::POST, "space.example.test", "/alice"),
            (Method::GET, "www.example.test", "/"),
        ] {
            assert_eq!(
                parsed.resolve("http", Some(host), &method, path),
                table.resolve("http", Some(host), &method, path),
                "{method} {host}{path}"
            );
        }
        // 默认内置表导出后可重新解析且仍为纯路径直通。
        let defaults = RoutingTable::built_in_defaults();
        let defaults_view = defaults.to_view();
        assert_eq!(defaults_view.primary_host, None);
        assert_eq!(defaults_view.bindings.len(), 6);
        let reparsed = RoutingTable::from_json(&defaults.to_json_text().unwrap()).unwrap();
        assert_eq!(
            reparsed.resolve("http", Some("127.0.0.1:4318"), &Method::GET, "/workspace"),
            pass()
        );
    }

    #[test]
    fn dangerous_changes_flag_canonical_primary_and_shared_parent() {
        let table = table_from(EXACT_BINDINGS_JSON);
        // 除显式字段顺序/别名外的等价改写不是危险变更。
        let mut view = table.to_view();
        view.alias_redirect = "permanent".to_string();
        let same = RoutingTable::from_json(&serde_json::to_string(&view).unwrap()).unwrap();
        assert!(table.dangerous_changes(&same).is_empty());

        // 更换某业务面 canonical 绑定的主机。
        let mut moved = table.to_view();
        for binding in &mut moved.bindings {
            if binding.id == "console" {
                binding.host = "console.example.test".to_string();
            }
        }
        let moved = RoutingTable::from_json(&serde_json::to_string(&moved).unwrap()).unwrap();
        let dangers = table.dangerous_changes(&moved);
        assert!(dangers.contains(&"canonical-removed"), "{dangers:?}");
        // 主域名变化（所有精确主机仍在新的主域名之下）。
        let mut primary = table.to_view();
        primary.primary_host = Some("other.test".to_string());
        for binding in &mut primary.bindings {
            binding.host = binding.host.replace("example.test", "other.test");
        }
        let primary = RoutingTable::from_json(&serde_json::to_string(&primary).unwrap()).unwrap();
        let dangers = table.dangerous_changes(&primary);
        assert!(dangers.contains(&"primary-host"), "{dangers:?}");

        // 开启 shared-parent（默认表 host-only → 精确主机 + shared-parent）。
        let defaults = RoutingTable::built_in_defaults();
        let dangers = defaults.dangerous_changes(&table);
        assert!(dangers.contains(&"shared-parent"), "{dangers:?}");
        assert!(dangers.contains(&"primary-host"), "{dangers:?}");
        assert!(dangers.contains(&"canonical-removed"), "{dangers:?}");
        // 反向关闭 shared-parent 不属于开启危险。
        let back = table.dangerous_changes(&defaults);
        assert!(!back.contains(&"shared-parent"), "{back:?}");
    }

    #[test]
    fn store_writes_and_resets_routes_file_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config").join("routes.json");
        let store = RoutingStore::open(path.clone()).unwrap();
        assert_eq!(store.source(), RoutingSource::BuiltinDefault);
        assert!(!store.env_locked());
        let table = table_from(EXACT_BINDINGS_JSON);
        let raw = table.to_json_text().unwrap();
        store.write_table(&table, &raw).unwrap();
        assert!(path.exists());
        assert_eq!(store.source(), RoutingSource::RoutesFile);
        assert_eq!(
            store.current().canonical_url(
                "http",
                Some("example.test"),
                Surface::Space,
                "/space/alice"
            ),
            "http://space.example.test/alice"
        );
        assert!(store.last_error().is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        store.reset_to_default().unwrap();
        assert!(!path.exists());
        assert_eq!(store.source(), RoutingSource::BuiltinDefault);
        assert_eq!(
            store
                .current()
                .resolve("http", Some("127.0.0.1:4318"), &Method::GET, "/workspace"),
            pass()
        );
    }

    #[test]
    fn tenant_binding_summaries_match_tenant_scope() {
        let table = table_from(
            r#"{
              "schema": 1,
              "primaryHost": "example.test",
              "bindings": [
                { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
                { "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" },
                { "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio" },
                { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
                { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
                { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" },
                { "id": "tenants", "host": "*.example.test", "pathPrefix": "/", "surface": "space" },
                { "id": "shop", "host": "shop.example.org", "pathPrefix": "/", "surface": "space", "handle": "Alice" }
              ]
            }"#,
        );
        assert_eq!(
            table.tenant_custom_domains(),
            vec![(
                "shop".to_string(),
                "shop.example.org".to_string(),
                "alice".to_string()
            )]
        );
        assert_eq!(
            table.tenant_wildcard_bases(),
            vec![("tenants".to_string(), "example.test".to_string())]
        );
        let plain = RoutingTable::built_in_defaults();
        assert!(plain.tenant_custom_domains().is_empty());
        assert!(plain.tenant_wildcard_bases().is_empty());
    }
}
