//! 子域名路由（`space.<base>` 公开个人空间 / `studio.<base>` 创作台）：
//! - 配置来自 `HIVEPOST_BASE_DOMAIN`（规范站点主机，可带端口；未设置即关闭，行为与纯路径路由一致）；
//! - 三个主机角色：`Apex`（规范站点主域名，承载公开首页/内容/控制台等既有路径）、
//!   `Space`（`space.<base>`，个人公开空间的规范主机：`/{handle}` 与 `/{handle}/feed.xml`）、
//!   `Studio`（`studio.<base>`，创作台规范主机：`/` 即创作台页面）；
//! - 分发决策是纯函数（`dispatch`），由 `web::security_guard` 在 Host/Origin 守卫之后执行：
//!   前缀改写（内部等价路径）、302 跳转（主域名与子域名之间的规范跳转，统一 no-store 防粘性缓存）
//!   或直接拒绝（子域名只读/不提供的接口），未识别或非法配置在启动期 fail-closed。

use axum::http::{header, HeaderMap, Method, StatusCode};

/// 规范站点主机环境变量（`example.com` 或 `localhost:4318`；留空/未设置 = 关闭子域名路由）。
pub const BASE_DOMAIN_ENV: &str = "HIVEPOST_BASE_DOMAIN";
/// 公开个人空间子域名前缀（`space.<base>`）。
pub const SPACE_LABEL: &str = "space";
/// 创作台子域名前缀（`studio.<base>`）。
pub const STUDIO_LABEL: &str = "studio";

const MAX_HOST_LEN: usize = 253;
const MIN_HANDLE_LEN: usize = 3;
const MAX_HANDLE_LEN: usize = 32;

/// `space.<base>` 顶层单段保留名：与主域名既有路由同名的路径一律回主域名，不当作 handle 解析。
const SPACE_HOST_RESERVED_SEGMENTS: &[&str] = &[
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

/// `studio.<base>` 上直接提供的 `/api/*` 接口（其余接口只属于主域名，返回 404）。
const STUDIO_HOST_API_EXACT: &[&str] = &["/api/auth/me", "/api/auth/logout"];
const STUDIO_HOST_API_PREFIX: &str = "/api/studio/";

/// 主子域名配置（已校验归一化：主机小写、无协议/路径/凭据、非 IP 字面量）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubdomainConfig {
    base_authority: String,
    base_host: String,
    space_authority: String,
    studio_authority: String,
}

/// 请求主机角色。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    Apex,
    Space,
    Studio,
}

/// 主机分发决策。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostAction {
    /// 继续进入宿主路由；`rewritten_path` 为内部改写后的路径（不含查询串，查询串原样保留）。
    Continue { rewritten_path: Option<String> },
    /// 302 跳转到规范地址（绝对地址或站内路径），响应 `Cache-Control: no-store`。
    Redirect { location: String },
    /// 拒绝：JSON `{code,error}`。
    Reject {
        status: StatusCode,
        code: &'static str,
        message: &'static str,
    },
}

impl SubdomainConfig {
    /// 读取 `HIVEPOST_BASE_DOMAIN`：未设置或空串返回 `Ok(None)`（关闭）；非法值返回错误信息。
    pub fn from_env() -> Result<Option<Self>, String> {
        match std::env::var(BASE_DOMAIN_ENV) {
            Ok(raw) => Self::parse(&raw),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(format!("{BASE_DOMAIN_ENV} 不是合法 Unicode")),
        }
    }

    /// 解析与校验规范站点主机（`example.com` 或 `example.com:4318`）。
    pub fn parse(raw: &str) -> Result<Option<Self>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.len() > MAX_HOST_LEN + 6 {
            return Err("站点主域名过长".to_string());
        }
        if trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err("站点主域名不能包含空白或控制字符".to_string());
        }
        if trimmed.contains("://")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('@')
        {
            return Err(
                "站点主域名只接受主机名（可带 :端口），不能包含协议、路径或凭据".to_string(),
            );
        }
        let (host_raw, port) = match trimmed.rsplit_once(':') {
            Some((host, port_text)) => {
                if host.is_empty() || host.contains(':') {
                    return Err("站点主域名不支持 IPv6 地址".to_string());
                }
                let port: u16 = port_text
                    .parse()
                    .map_err(|_| "站点主域名端口必须是 1–65535 的整数".to_string())?;
                if port == 0 {
                    return Err("站点主域名端口不能为 0".to_string());
                }
                (host, Some(port))
            }
            None => (trimmed, None),
        };
        let base_host = host_raw.to_ascii_lowercase();
        validate_hostname(&base_host)?;
        let port_suffix = port.map(|value| format!(":{value}")).unwrap_or_default();
        let base_authority = format!("{base_host}{port_suffix}");
        let space_authority = format!("{SPACE_LABEL}.{base_authority}");
        let studio_authority = format!("{STUDIO_LABEL}.{base_authority}");
        Ok(Some(Self {
            base_authority,
            base_host,
            space_authority,
            studio_authority,
        }))
    }

    /// 规范主域名（含端口，如 `example.com` / `localhost:4318`）。
    pub fn base_authority(&self) -> &str {
        &self.base_authority
    }

    /// 规范主域名（不含端口）；同时用作会话 Cookie 的 `Domain=`。
    pub fn cookie_domain(&self) -> &str {
        &self.base_host
    }

    pub fn space_authority(&self) -> &str {
        &self.space_authority
    }

    pub fn studio_authority(&self) -> &str {
        &self.studio_authority
    }

    /// Host 守卫需要额外放行的派生主机（`space.<base>` 与 `studio.<base>`）。
    pub fn allowed_hosts(&self) -> [String; 2] {
        [self.space_authority.clone(), self.studio_authority.clone()]
    }

    /// 按 `Host` 请求头识别主机角色（大小写不敏感；未知主机按主域名处理，Host 守卫已先拒绝非法主机）。
    pub fn classify_host(&self, host_header: Option<&str>) -> HostKind {
        let Some(host) = host_header else {
            return HostKind::Apex;
        };
        let normalized = host.trim().to_ascii_lowercase();
        if normalized == self.space_authority {
            HostKind::Space
        } else if normalized == self.studio_authority {
            HostKind::Studio
        } else {
            HostKind::Apex
        }
    }

    /// 当前请求是否落在公开个人空间子域名上。
    pub fn is_space_host(&self, headers: &HeaderMap) -> bool {
        self.classify_host(
            headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok()),
        ) == HostKind::Space
    }

    /// 主机分发决策（`scheme` 由调用方按 `cookie_secure` 给出 `http` / `https`）。
    pub fn dispatch(
        &self,
        scheme: &str,
        host_header: Option<&str>,
        method: &Method,
        path_and_query: &str,
    ) -> HostAction {
        let (path, query) = match path_and_query.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (path_and_query, None),
        };
        let query_suffix = query.map(|value| format!("?{value}")).unwrap_or_default();
        let read_only = matches!(*method, Method::GET | Method::HEAD);
        match self.classify_host(host_header) {
            HostKind::Apex => self.dispatch_apex(scheme, path, &query_suffix, read_only),
            HostKind::Space => self.dispatch_space(scheme, path, &query_suffix, read_only),
            HostKind::Studio => self.dispatch_studio(scheme, path, &query_suffix, read_only),
        }
    }

    fn apex_origin(&self, scheme: &str) -> String {
        format!("{scheme}://{}", self.base_authority)
    }

    /// 主域名：`/space/{handle}` 与 `/space/{handle}/feed.xml` 302 到 `space.<base>`；
    /// `/studio`（GET/HEAD）302 到 `studio.<base>/`；其余路径保持既有语义。
    fn dispatch_apex(
        &self,
        scheme: &str,
        path: &str,
        query_suffix: &str,
        read_only: bool,
    ) -> HostAction {
        if read_only {
            if let Some(rest) = path.strip_prefix("/space/") {
                if is_handle_segment(rest).is_some() {
                    return HostAction::Redirect {
                        location: format!(
                            "{scheme}://{}/{rest}{query_suffix}",
                            self.space_authority
                        ),
                    };
                }
                if let Some((handle, "feed.xml")) = rest.split_once('/') {
                    if is_handle_segment(handle).is_some() {
                        return HostAction::Redirect {
                            location: format!(
                                "{scheme}://{}/{handle}/feed.xml{query_suffix}",
                                self.space_authority
                            ),
                        };
                    }
                }
                return HostAction::Continue {
                    rewritten_path: None,
                };
            }
            if path == "/studio" {
                return HostAction::Redirect {
                    location: format!("{scheme}://{}/{query_suffix}", self.studio_authority),
                };
            }
        }
        HostAction::Continue {
            rewritten_path: None,
        }
    }

    /// 公开空间子域名：只读；`/{handle}` → `/space/{handle}`、`/{handle}/feed.xml` →
    /// `/space/{handle}/feed.xml`；`/assets/*`、`/media/*` 直接服务（页面样式与头像/图片）；
    /// 其余 GET/HEAD 302 回主域名同路径；写请求 405。
    fn dispatch_space(
        &self,
        scheme: &str,
        path: &str,
        query_suffix: &str,
        read_only: bool,
    ) -> HostAction {
        if !read_only {
            return HostAction::Reject {
                status: StatusCode::METHOD_NOT_ALLOWED,
                code: "http.method-not-allowed",
                message: "公开个人空间子域名仅支持只读访问",
            };
        }
        if path.starts_with("/assets/") || path.starts_with("/media/") {
            return HostAction::Continue {
                rewritten_path: None,
            };
        }
        if path == "/" {
            return HostAction::Redirect {
                location: format!("{}/{query_suffix}", self.apex_origin(scheme)),
            };
        }
        let rest = path.strip_prefix('/').unwrap_or(path);
        if let Some(segment) = is_handle_segment(rest) {
            if !is_reserved_space_segment(segment) {
                return HostAction::Continue {
                    rewritten_path: Some(format!("/space/{segment}")),
                };
            }
        }
        if let Some((handle, "feed.xml")) = rest.split_once('/') {
            if is_handle_segment(handle).is_some() && !is_reserved_space_segment(handle) {
                return HostAction::Continue {
                    rewritten_path: Some(format!("/space/{handle}/feed.xml")),
                };
            }
        }
        HostAction::Redirect {
            location: format!("{}{path}{query_suffix}", self.apex_origin(scheme)),
        }
    }

    /// 创作台子域名：`/`（与 `/studio`）内部改写为 `/studio` 页面；`/assets/*`、`/media/*`
    /// 直接服务；`/api/studio/*`、`/api/auth/me`、`/api/auth/logout` 直接服务；其余 `/api/*`
    /// 404；其余 GET/HEAD 302 回主域名同路径；其余写请求 405。
    fn dispatch_studio(
        &self,
        scheme: &str,
        path: &str,
        query_suffix: &str,
        read_only: bool,
    ) -> HostAction {
        if path.starts_with("/api/") {
            if path.starts_with(STUDIO_HOST_API_PREFIX) || STUDIO_HOST_API_EXACT.contains(&path) {
                return HostAction::Continue {
                    rewritten_path: None,
                };
            }
            return HostAction::Reject {
                status: StatusCode::NOT_FOUND,
                code: "http.not-found",
                message: "创作台子域名不提供该接口",
            };
        }
        if !read_only {
            return HostAction::Reject {
                status: StatusCode::METHOD_NOT_ALLOWED,
                code: "http.method-not-allowed",
                message: "创作台子域名只接受页面与创作接口请求",
            };
        }
        if path == "/" || path == "/studio" {
            return HostAction::Continue {
                rewritten_path: Some("/studio".to_string()),
            };
        }
        if path.starts_with("/assets/") || path.starts_with("/media/") {
            return HostAction::Continue {
                rewritten_path: None,
            };
        }
        HostAction::Redirect {
            location: format!("{}{path}{query_suffix}", self.apex_origin(scheme)),
        }
    }
}

/// 主机名校验：ASCII 标签（1–63、字母数字与连字符、不以连字符开头结尾）、至少含一个字母（拒绝 IP 字面量）。
fn validate_hostname(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err("站点主域名长度不合法".to_string());
    }
    let mut has_alpha = false;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("站点主域名标签长度不合法".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("站点主域名标签不能以连字符开头或结尾".to_string());
        }
        for byte in label.bytes() {
            if byte.is_ascii_alphabetic() {
                has_alpha = true;
            } else if !byte.is_ascii_digit() && byte != b'-' {
                return Err("站点主域名只允许 ASCII 字母、数字、连字符与点号".to_string());
            }
        }
    }
    if !has_alpha {
        return Err("站点主域名不能是 IP 地址字面量".to_string());
    }
    Ok(())
}

/// 形如公开 handle 的单段路径（3–32 位 ASCII 字母/数字/连字符/下划线；大小写不敏感，解析交给内容层）。
fn is_handle_segment(segment: &str) -> Option<&str> {
    let len = segment.len();
    if !(MIN_HANDLE_LEN..=MAX_HANDLE_LEN).contains(&len) {
        return None;
    }
    if !segment
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return None;
    }
    Some(segment)
}

fn is_reserved_space_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    SPACE_HOST_RESERVED_SEGMENTS.contains(&lower.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(raw: &str) -> SubdomainConfig {
        SubdomainConfig::parse(raw)
            .unwrap()
            .unwrap_or_else(|| panic!("应解析出配置：{raw}"))
    }

    #[test]
    fn parse_normalizes_and_derives_authorities() {
        let parsed = config("  Example.COM:4318 ");
        assert_eq!(parsed.base_authority(), "example.com:4318");
        assert_eq!(parsed.cookie_domain(), "example.com");
        assert_eq!(parsed.space_authority(), "space.example.com:4318");
        assert_eq!(parsed.studio_authority(), "studio.example.com:4318");
        assert_eq!(
            parsed.allowed_hosts(),
            [
                "space.example.com:4318".to_string(),
                "studio.example.com:4318".to_string()
            ]
        );

        let plain = config("example.com");
        assert_eq!(plain.base_authority(), "example.com");
        assert_eq!(plain.space_authority(), "space.example.com");
        assert_eq!(plain.studio_authority(), "studio.example.com");
        assert_eq!(plain.cookie_domain(), "example.com");

        assert_eq!(SubdomainConfig::parse("").unwrap(), None);
        assert_eq!(SubdomainConfig::parse("   ").unwrap(), None);
    }

    #[test]
    fn parse_rejects_invalid_inputs() {
        for bad in [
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
            "exa\nmple.com",
            "exa_mple.com",
        ] {
            assert!(
                SubdomainConfig::parse(bad).is_err(),
                "应拒绝非法主域名：{bad:?}"
            );
        }
    }

    #[test]
    fn classify_host_matches_exact_authorities() {
        let cfg = config("example.com:4318");
        assert_eq!(
            cfg.classify_host(Some("space.example.com:4318")),
            HostKind::Space
        );
        assert_eq!(
            cfg.classify_host(Some("STUDIO.Example.com:4318")),
            HostKind::Studio
        );
        assert_eq!(cfg.classify_host(Some("example.com:4318")), HostKind::Apex);
        assert_eq!(cfg.classify_host(Some("127.0.0.1:4318")), HostKind::Apex);
        assert_eq!(cfg.classify_host(None), HostKind::Apex);
        // 前缀相似但不相等的主机不得被当作子域名。
        assert_eq!(
            cfg.classify_host(Some("space.example.com.evil.test:4318")),
            HostKind::Apex
        );
        assert_eq!(
            cfg.classify_host(Some("studio.example.com")),
            HostKind::Apex
        );
    }

    fn redirect(location: &str) -> HostAction {
        HostAction::Redirect {
            location: location.to_string(),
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

    #[test]
    fn apex_redirects_space_and_studio_paths_to_subdomains() {
        let cfg = config("example.com");
        assert_eq!(
            cfg.dispatch("https", Some("example.com"), &Method::GET, "/space/alice"),
            redirect("https://space.example.com/alice")
        );
        assert_eq!(
            cfg.dispatch(
                "https",
                Some("example.com"),
                &Method::GET,
                "/space/alice?page=2"
            ),
            redirect("https://space.example.com/alice?page=2")
        );
        assert_eq!(
            cfg.dispatch(
                "http",
                Some("example.com"),
                &Method::HEAD,
                "/space/alice/feed.xml"
            ),
            redirect("http://space.example.com/alice/feed.xml")
        );
        assert_eq!(
            cfg.dispatch("https", Some("example.com"), &Method::GET, "/studio"),
            redirect("https://studio.example.com/")
        );
        assert_eq!(
            cfg.dispatch("https", Some("example.com"), &Method::GET, "/studio?x=1"),
            redirect("https://studio.example.com/?x=1")
        );
        // 其余路径与非 GET/HEAD 保持既有语义。
        for (method, path) in [
            (Method::GET, "/"),
            (Method::GET, "/space"),
            (Method::GET, "/space/"),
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
                cfg.dispatch("https", Some("example.com"), &method, path),
                pass(),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn space_host_rewrites_handles_and_redirects_everything_else() {
        let cfg = config("example.com:4318");
        let space = Some("space.example.com:4318");
        assert_eq!(
            cfg.dispatch("http", space, &Method::GET, "/alice"),
            rewrite("/space/alice")
        );
        assert_eq!(
            cfg.dispatch("http", space, &Method::GET, "/alice/feed.xml"),
            rewrite("/space/alice/feed.xml")
        );
        assert_eq!(
            cfg.dispatch("http", space, &Method::GET, "/Alice-01"),
            rewrite("/space/Alice-01")
        );
        // 静态资产与媒体直接服务。
        assert_eq!(
            cfg.dispatch("http", space, &Method::GET, "/assets/public.abc.css"),
            pass()
        );
        assert_eq!(
            cfg.dispatch("http", space, &Method::GET, "/media/deadbeef"),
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
                cfg.dispatch("http", space, &Method::HEAD, path),
                redirect(&format!("http://example.com:4318{path}")),
                "{path}"
            );
        }
        // 保留名不当作 handle（login / studio / space / admin 等）。
        assert_eq!(
            cfg.dispatch("http", space, &Method::GET, "/login"),
            redirect("http://example.com:4318/login")
        );
        assert_eq!(
            cfg.dispatch("http", space, &Method::GET, "/login/feed.xml"),
            redirect("http://example.com:4318/login/feed.xml")
        );
        // 写请求一律 405。
        for (method, path) in [
            (Method::POST, "/alice"),
            (Method::POST, "/api/auth/login"),
            (Method::DELETE, "/assets/public.abc.css"),
            (Method::PUT, "/media/deadbeef"),
        ] {
            match cfg.dispatch("http", space, &method, path) {
                HostAction::Reject { status, code, .. } => {
                    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
                    assert_eq!(code, "http.method-not-allowed");
                }
                other => panic!("应拒绝 {method} {path}，得到 {other:?}"),
            }
        }
    }

    #[test]
    fn studio_host_serves_page_assets_and_studio_api_only() {
        let cfg = config("example.com");
        let studio = Some("studio.example.com");
        assert_eq!(
            cfg.dispatch("https", studio, &Method::GET, "/"),
            rewrite("/studio")
        );
        assert_eq!(
            cfg.dispatch("https", studio, &Method::GET, "/studio"),
            rewrite("/studio")
        );
        assert_eq!(
            cfg.dispatch("https", studio, &Method::GET, "/assets/studio.abc.js"),
            pass()
        );
        assert_eq!(
            cfg.dispatch("https", studio, &Method::GET, "/media/deadbeef"),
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
                cfg.dispatch("https", studio, &method, path),
                pass(),
                "{method} {path}"
            );
        }
        // 其余接口不属于创作台子域名：404。
        for path in [
            "/api/console/agent",
            "/api/console/content",
            "/api/agent",
            "/api/auth/login",
            "/api/auth/password",
            "/api/platform/admin/accounts",
            "/api/studio",
        ] {
            match cfg.dispatch("https", studio, &Method::GET, path) {
                HostAction::Reject { status, code, .. } => {
                    assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
                    assert_eq!(code, "http.not-found");
                }
                other => panic!("应拒绝 {path}，得到 {other:?}"),
            }
        }
        // 其余页面 GET/HEAD 回主域名同路径。
        for path in [
            "/workspace",
            "/account",
            "/console",
            "/c/post/hello",
            "/login",
            "/api",
        ] {
            assert_eq!(
                cfg.dispatch("https", studio, &Method::HEAD, path),
                redirect(&format!("https://example.com{path}")),
                "{path}"
            );
        }
        // 非接口写请求 405。
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            match cfg.dispatch("https", studio, &method, "/workspace") {
                HostAction::Reject { status, code, .. } => {
                    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
                    assert_eq!(code, "http.method-not-allowed");
                }
                other => panic!("应拒绝 {method} /workspace，得到 {other:?}"),
            }
        }
    }
}
