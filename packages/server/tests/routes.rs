//! 路由绑定表（后置配置 `config/routes.json`）验收（真实 PostgreSQL + 站点进程）：
//! 默认纯路径模型 → 安装后写入 `config/routes.json` 热加载为「一后端多主机/多路径入口绑定不同业务面」：
//! 主域名公开站、`space.<base>` 只读公开空间、`studio.<base>` 创作台、`admin.<base>` 控制台、
//! 主域名路径前缀上的 account/workspace；`shared-parent` 与 `host-only` 两种会话作用域；
//! 别名主机 301 跳转与 `aliasRedirect: permanent`；非法更新保留上一份有效表；删除文件恢复默认。

mod support;

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "routes_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Routes-2026";
const MEMBER_USERNAME: &str = "routes_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Routes-2026";
const SITE_NAME: &str = "绑定站";

struct ServerGuard {
    child: Child,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

fn wait_tcp(port: u16, timeout: Duration, label: &str) {
    let deadline = Instant::now() + timeout;
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "{label} 未在 {timeout:?} 内启动");
        thread::sleep(Duration::from_millis(40));
    }
}

fn spawn_site(site: &Path) -> (ServerGuard, u16) {
    spawn_site_with_env(site, &[])
}

fn spawn_site_with_env(site: &Path, envs: &[(&str, &str)]) -> (ServerGuard, u16) {
    let port = free_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_hivepost-server"));
    command
        .arg("--site-dir")
        .arg(site)
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env_remove("HIVEPOST_BASE_DOMAIN")
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_LOG_LEVEL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_ADMIN_PATH")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_PUBLISHER_REGISTRY")
        .env_remove("HIVEPOST_ALLOWED_HOSTS")
        .env_remove("HIVEPOST_COOKIE_SECURE");
    for (key, value) in envs {
        command.env(key, value);
    }
    let child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hivepost-server --site-dir");
    let guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20), "hivepost-server --site-dir");
    (guard, port)
}

fn request(
    port: u16,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    let payload = body.unwrap_or("");
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        raw.push_str("Content-Type: application/json\r\n");
    }
    for (key, value) in headers {
        raw.push_str(&format!("{key}: {value}\r\n"));
    }
    raw.push_str("\r\n");
    raw.push_str(payload);
    stream.write_all(raw.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(response.len());
    let head = String::from_utf8_lossy(&response[..split]).to_string();
    let body_start = (split + 4).min(response.len());
    let body = String::from_utf8_lossy(&response[body_start..]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, body)
}

fn get(port: u16, host: &str, path: &str, headers: &[(&str, &str)]) -> (u16, String, String) {
    request(port, host, "GET", path, None, headers)
}

fn json_request(
    port: u16,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    request(port, host, method, path, body, headers)
}

fn json_body(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("响应不是 JSON（{e}）：{body}"))
}

fn header_line(head: &str, name: &str) -> String {
    head.lines()
        .find(|line| {
            line.to_ascii_lowercase()
                .starts_with(&format!("{}:", name.to_ascii_lowercase()))
        })
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default()
}

fn set_cookie_line(head: &str) -> String {
    head.split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().to_string())
        .expect("响应应带会话 Cookie")
}

fn cookie_from_head(head: &str) -> String {
    set_cookie_line(head)
        .split(';')
        .next()
        .unwrap_or("")
        .to_string()
}

fn login(port: u16, host: &str, username: &str, password: &str) -> (String, String, String, Value) {
    let payload = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) =
        json_request(port, host, "POST", "/api/auth/login", Some(&payload), &[]);
    assert_eq!(status, 200, "登录失败（{username}@{host}）：{body}");
    let set_cookie = set_cookie_line(&head);
    let cookie = cookie_from_head(&head);
    let parsed = json_body(&body);
    let csrf = parsed["csrfToken"].as_str().unwrap().to_string();
    (cookie, csrf, set_cookie, parsed)
}

fn write_routes(site: &Path, raw: &str) {
    thread::sleep(Duration::from_millis(15));
    fs::write(site.join("config").join("routes.json"), raw).unwrap();
}

fn remove_routes(site: &Path) {
    thread::sleep(Duration::from_millis(15));
    let _ = fs::remove_file(site.join("config").join("routes.json"));
}

fn exact_shared_routes(alias_redirect: &str, extra_binding: &str) -> String {
    format!(
        r#"{{
          "schema": 1,
          "primaryHost": "example.test",
          "aliasRedirect": "{alias_redirect}",
          "bindings": [
            {{ "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site", "sessionScope": "shared-parent" }},
            {extra_binding}
            {{ "id": "space", "host": "space.example.test", "pathPrefix": "/", "surface": "space", "sessionScope": "shared-parent" }},
            {{ "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio", "sessionScope": "shared-parent" }},
            {{ "id": "console", "host": "admin.example.test", "pathPrefix": "/", "surface": "console", "sessionScope": "shared-parent" }},
            {{ "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account", "sessionScope": "shared-parent" }},
            {{ "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace", "sessionScope": "shared-parent" }}
          ]
        }}"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_bindings_config_hot_reload_and_multi_host_surfaces() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 route_bindings_config_hot_reload_and_multi_host_surfaces：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);
    let loopback = format!("127.0.0.1:{port}");
    let loopback_origin = format!("http://{loopback}");

    // 0) 安装（默认无 routes.json：内置纯路径表，任意基础允许主机直通全部路径）。
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": SITE_NAME,
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": "routes_owner@example.com",
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = json_request(
        port,
        &loopback,
        "POST",
        "/api/install/run",
        Some(&install),
        &[],
    );
    assert_eq!(status, 200, "安装失败：{body}");

    let (admin_cookie, admin_csrf, admin_set_cookie, admin_login) =
        login(port, &loopback, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert_eq!(admin_login["redirectTo"], "/console");
    assert!(
        !admin_set_cookie.to_ascii_lowercase().contains("domain="),
        "默认纯路径表使用主机绑定 Cookie：{admin_set_cookie}"
    );
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = json_request(
        port,
        &loopback,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建成员失败：{body}");
    let (member_cookie, member_csrf, member_set_cookie, member_login) =
        login(port, &loopback, MEMBER_USERNAME, MEMBER_PASSWORD);
    assert_eq!(member_login["redirectTo"], "/space/routes_member");
    assert!(
        !member_set_cookie.to_ascii_lowercase().contains("domain="),
        "未启用共享作用域时不带 Domain：{member_set_cookie}"
    );
    let loop_member_auth = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];

    // 默认纯路径行为与历史一致：`/space/{handle}` 直出 200，未知主机被 Host 守卫拒绝 403。
    let (status, head, body) = get(port, &loopback, "/space/routes_member", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"{loopback_origin}/space/routes_member\">"
        )),
        "{body}"
    );
    assert_eq!(
        header_line(&head, "cache-control"),
        "public, max-age=0, must-revalidate"
    );
    let (status, _, body) = get(port, "studio.example.test", "/", &[]);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.host");

    // 成员发布一篇内容（后续在各主机上验证规范地址与跳转）。
    let entry = json!({
        "typeKey": "post",
        "title": "绑定表发布",
        "slug": "routes-post",
        "excerpt": "绑定表摘要",
        "body": "绑定表正文",
        "fields": {},
        "termIds": [],
        "status": "published",
    })
    .to_string();
    let (status, _, body) = json_request(
        port,
        &loopback,
        "POST",
        "/api/studio/content/entries",
        Some(&entry),
        &loop_member_auth,
    );
    assert_eq!(status, 200, "发布内容失败：{body}");

    // 1) 安装后写入 `config/routes.json`（精确主机 + shared-parent）：不重启热加载生效。
    write_routes(&site, &exact_shared_routes("temporary", ""));
    // 精确绑定模式下没有 `*` 绑定：未绑定的基础允许主机不再提供任何入口。
    let (status, _, body) = get(port, &loopback, "/", &[]);
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "http.not-found");
    // 未绑定的未知主机仍 403 auth.host；绑定的主机无需重启即可访问（Host 守卫随表动态放行）。
    let (status, _, body) = get(port, "other.test", "/", &[]);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.host");
    // 大写主机名命中（Host 大小写不敏感）。
    let (status, head, body) = get(port, "STUDIO.EXAMPLE.TEST", "/", &[]);
    assert_eq!(status, 302, "{body}");
    assert_eq!(
        header_line(&head, "location"),
        "http://example.test/login?next=%2Fstudio"
    );

    // 登录发到规范主域名：会话 Cookie 追加 `Domain=example.test`（shared-parent）。
    let (member_cookie, member_csrf, member_set_cookie, _) =
        login(port, "example.test", MEMBER_USERNAME, MEMBER_PASSWORD);
    assert!(
        member_set_cookie.contains("Domain=example.test"),
        "shared-parent 下会话 Cookie 应带 Domain：{member_set_cookie}"
    );
    assert!(member_set_cookie.contains("SameSite=Strict"));
    let (admin_cookie, admin_csrf, admin_set_cookie, _) =
        login(port, "example.test", ADMIN_USERNAME, ADMIN_PASSWORD);
    assert!(
        admin_set_cookie.contains("Domain=example.test"),
        "{admin_set_cookie}"
    );
    let member_only = [("Cookie", member_cookie.as_str())];
    let admin_only = [("Cookie", admin_cookie.as_str())];
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // 2) 主域名 `example.test`：公开站直通；各业务面原生路径 302 到其精确主机规范入口。
    let (status, head, body) = get(port, "example.test", "/", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<link rel=\"canonical\" href=\"http://example.test/\">"),
        "{body}"
    );
    assert!(
        body.contains("href=\"http://example.test/feed.xml\""),
        "{body}"
    );
    assert!(!body.contains("space.example.test"), "{body}");
    assert_eq!(
        header_line(&head, "cache-control"),
        "public, max-age=0, must-revalidate"
    );
    for (path, expected) in [
        (
            "/space/routes_member",
            "http://space.example.test/routes_member",
        ),
        (
            "/space/routes_member/feed.xml",
            "http://space.example.test/routes_member/feed.xml",
        ),
        ("/studio", "http://studio.example.test/"),
        ("/console", "http://admin.example.test/"),
    ] {
        let (status, head, body) = get(port, "example.test", path, &[]);
        assert_eq!(status, 302, "{path}: {body}");
        assert_eq!(header_line(&head, "location"), expected, "{path}");
        assert_eq!(header_line(&head, "cache-control"), "no-store", "{path}");
    }
    // 主域名路径绑定（account/workspace）保持直通，未声明 /studio 别名时不出现 `*` 兜底。
    let (status, _, body) = get(port, "example.test", "/workspace", &member_only);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(port, "example.test", "/account", &member_only);
    assert_eq!(status, 200, "{body}");
    // 精确绑定主域名只开放已绑定业务面的接口：控制台/创作台接口在主域名 404。
    let (status, _, body) = get(
        port,
        "example.test",
        "/api/console/overview",
        &admin_headers,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "http.not-found");
    let (status, _, body) = get(port, "example.test", "/api/studio/content", &member_only);
    assert_eq!(status, 404, "{body}");
    // 主域名自有接口正常：`/api/auth/me`（public-site）、`/api/account/*`、`/api/agent*`。
    let (status, _, body) = get(port, "example.test", "/api/auth/me", &member_only);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(port, "example.test", "/api/agent", &member_only);
    assert_eq!(status, 200, "{body}");
    let (status, _head, body) = get(port, "example.test", "/robots.txt", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("Sitemap: http://example.test/sitemap.xml"),
        "{body}"
    );

    // 3) `space.example.test`：只读公开空间（canonical/订阅源在子域名，站点与内容在主域名）。
    let (status, head, body) = get(port, "space.example.test", "/routes_member", &[]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        header_line(&head, "cache-control"),
        "public, max-age=0, must-revalidate"
    );
    assert!(
        body.contains("<link rel=\"canonical\" href=\"http://space.example.test/routes_member\">"),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"routes_member - {SITE_NAME}\" href=\"http://space.example.test/routes_member/feed.xml\">"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"{SITE_NAME}\" href=\"http://example.test/feed.xml\">"
        )),
        "{body}"
    );
    assert!(body.contains("href=\"/c/post/routes-post\""), "{body}");
    assert!(!body.contains("href=\"/workspace\""), "{body}");
    // 公开样式表与媒体在空间主机直通（不跳转）。
    let public_css = body
        .split("href=\"")
        .find_map(|rest| {
            let path = rest.split('"').next()?;
            path.starts_with("/assets/public.")
                .then(|| path.to_string())
        })
        .expect("公开页应引用外置公开样式表");
    let (status, head, _) = get(port, "space.example.test", &public_css, &[]);
    assert_eq!(status, 200, "{public_css}");
    assert!(
        header_line(&head, "content-type").starts_with("text/css"),
        "{head}"
    );
    // 本人（共享 Cookie）：no-store + 管理入口。
    let (status, head, body) = get(port, "space.example.test", "/routes_member", &member_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    for link in [
        "href=\"/workspace\"",
        "href=\"/studio\"",
        "href=\"/account\"",
    ] {
        assert!(body.contains(link), "{link}: {body}");
    }
    // 作者订阅源：频道/自链接在空间主机，条目链接在主域名内容页；ETag/304。
    let (status, head, body) = get(port, "space.example.test", "/routes_member/feed.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<link>http://space.example.test/routes_member</link>"),
        "{body}"
    );
    assert!(
        body.contains("<atom:link href=\"http://space.example.test/routes_member/feed.xml\" rel=\"self\" type=\"application/rss+xml\"/>"),
        "{body}"
    );
    assert!(
        body.contains("<link>http://example.test/c/post/routes-post</link>"),
        "{body}"
    );
    let etag = header_line(&head, "etag");
    assert!(!etag.is_empty(), "{head}");
    let (status, _, _) = get(
        port,
        "space.example.test",
        "/routes_member/feed.xml",
        &[("If-None-Match", etag.as_str())],
    );
    assert_eq!(status, 304);
    // 空间主机其余路径回主域名；根回主域名首页；写请求 405。
    for (path, expected) in [
        ("/", "http://example.test/"),
        ("/login", "http://example.test/login"),
        (
            "/c/post/routes-post",
            "http://example.test/c/post/routes-post",
        ),
        ("/feed.xml", "http://example.test/feed.xml"),
        ("/sitemap.xml", "http://example.test/sitemap.xml"),
    ] {
        let (status, head, body) = get(port, "space.example.test", path, &[]);
        assert_eq!(status, 302, "{path}: {body}");
        assert_eq!(header_line(&head, "location"), expected, "{path}");
    }
    let (status, _, body) = get(port, "space.example.test", "/nobody-here", &[]);
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("页面不存在"), "{body}");
    for method in ["POST", "DELETE", "PUT"] {
        let (status, _, body) = json_request(
            port,
            "space.example.test",
            method,
            "/routes_member",
            None,
            &member_only,
        );
        assert_eq!(status, 405, "{method}: {body}");
        assert_eq!(json_body(&body)["code"], "http.method-not-allowed");
    }

    // 4) `studio.example.test`：创作台页面 + 创作接口（同源 Origin + CSRF）；其余接口 404、其余页面回主域名。
    let (status, head, body) = get(port, "studio.example.test", "/", &[]);
    assert_eq!(status, 302, "{body}");
    assert_eq!(
        header_line(&head, "location"),
        "http://example.test/login?next=%2Fstudio"
    );
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    let (status, _, body) = get(port, "studio.example.test", "/api/studio/content", &[]);
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");

    for path in ["/", "/studio"] {
        let (status, head, body) = get(port, "studio.example.test", path, &member_only);
        assert_eq!(status, 200, "{path}: {body}");
        let csp = header_line(&head, "content-security-policy");
        assert!(csp.contains("script-src 'self'"), "{path}: {csp}");
        assert!(!csp.contains("unsafe-inline"), "{path}: {csp}");
        assert_eq!(header_line(&head, "cache-control"), "no-store", "{path}");
        assert!(
            body.contains("data-studio-shell=\"true\""),
            "{path}: {body}"
        );
        assert!(
            body.contains("<title>绑定站 创作台</title>"),
            "{path}: {body}"
        );
    }
    let (_, _, studio_html) = get(port, "studio.example.test", "/", &member_only);
    let studio_css = studio_html
        .split("href=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("创作台应引用外置样式表")
        .to_string();
    assert!(studio_css.starts_with("/assets/studio."), "{studio_css}");
    let (status, head, _) = get(port, "studio.example.test", &studio_css, &[]);
    assert_eq!(status, 200, "{studio_css}");
    assert!(header_line(&head, "content-type").starts_with("text/css"));
    let (status, _, body) = get(
        port,
        "studio.example.test",
        "/api/studio/content",
        &member_only,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("routes-post"), "{body}");

    let draft = json!({
        "typeKey": "post",
        "title": "创作台子域名新稿",
        "slug": "routes-post-2",
        "excerpt": "摘要",
        "body": "正文",
        "fields": {},
        "termIds": [],
        "status": "published",
    })
    .to_string();
    let (status, _, body) = json_request(
        port,
        "studio.example.test",
        "POST",
        "/api/studio/content/entries",
        Some(&draft),
        &member_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let studio_auth = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
        ("Origin", "http://studio.example.test"),
    ];
    let (status, _, body) = json_request(
        port,
        "studio.example.test",
        "POST",
        "/api/studio/content/entries",
        Some(&draft),
        &studio_auth,
    );
    assert_eq!(status, 200, "创作台子域名发布失败：{body}");
    // 非允许的跨站 Origin 仍 403 auth.origin。
    let bad_origin = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
        ("Origin", "http://evil.example"),
    ];
    let (status, _, body) = json_request(
        port,
        "studio.example.test",
        "POST",
        "/api/studio/content/entries",
        Some(&draft),
        &bad_origin,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.origin");
    // 未开放接口 404（含管理员会话），其余页面 302 回主域名，非接口写 405。
    for path in [
        "/api/console/overview",
        "/api/agent",
        "/api/auth/password",
        "/api/platform/admin/accounts",
    ] {
        let (status, _, body) = get(port, "studio.example.test", path, &admin_headers);
        assert_eq!(status, 404, "{path}: {body}");
        assert_eq!(json_body(&body)["code"], "http.not-found", "{path}");
    }
    for (path, expected) in [
        ("/workspace", "http://example.test/workspace"),
        ("/account", "http://example.test/account"),
        ("/console", "http://example.test/console"),
        (
            "/c/post/routes-post",
            "http://example.test/c/post/routes-post",
        ),
        ("/login", "http://example.test/login"),
    ] {
        let (status, head, body) = get(port, "studio.example.test", path, &member_only);
        assert_eq!(status, 302, "{path}: {body}");
        assert_eq!(header_line(&head, "location"), expected, "{path}");
    }
    let (status, _, body) = json_request(
        port,
        "studio.example.test",
        "POST",
        "/workspace",
        None,
        &member_only,
    );
    assert_eq!(status, 405, "{body}");
    assert_eq!(json_body(&body)["code"], "http.method-not-allowed");

    // 5) `admin.example.test`：控制台主机（`/` 改写为 `/console`，控制台/主题/平台接口开放，其余 404）。
    let (status, head, body) = get(port, "admin.example.test", "/", &admin_only);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("console-root"), "{body}");
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    let (status, _, body) = get(
        port,
        "admin.example.test",
        "/api/console/overview",
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(port, "admin.example.test", "/api/themes", &admin_only);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(
        port,
        "admin.example.test",
        "/api/studio/content",
        &admin_only,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "http.not-found");
    let (status, _, body) = get(port, "admin.example.test", "/api/auth/me", &admin_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["user"]["username"], ADMIN_USERNAME);
    let (status, head, _) = get(port, "admin.example.test", "/login", &[]);
    assert_eq!(status, 302);
    assert_eq!(header_line(&head, "location"), "http://example.test/login");
    // 控制台写接口：同源 Origin + CSRF 可用（维护模式开关往返）。
    let admin_origin = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
        ("Origin", "http://admin.example.test"),
    ];
    let (status, _, body) = json_request(
        port,
        "admin.example.test",
        "POST",
        "/api/console/maintenance",
        Some(&json!({ "enabled": false }).to_string()),
        &admin_origin,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(port, "space.example.test", "/routes_member", &[]);
    assert_eq!(status, 200, "{body}");

    // 6) 主域名内容详情与站点地图按规范主机生成：站点/内容在主域名，空间与作者订阅源在 `space.<base>`。
    let (status, _, body) = get(port, "example.test", "/c/post/routes-post", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<link rel=\"canonical\" href=\"http://example.test/c/post/routes-post\">"),
        "{body}"
    );
    assert!(
        body.contains("href=\"http://space.example.test/routes_member/feed.xml\""),
        "{body}"
    );
    assert!(body.contains("href=\"/space/routes_member\""), "{body}");
    let (status, _, body) = get(port, "example.test", "/sitemap.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("<loc>http://example.test/</loc>"), "{body}");
    assert!(
        body.contains("<loc>http://example.test/c/post/routes-post</loc>"),
        "{body}"
    );
    assert!(
        body.contains("<loc>http://space.example.test/routes_member</loc>"),
        "{body}"
    );
    assert!(
        !body.contains("<loc>http://example.test/space/"),
        "站点地图不应再列出主域名 /space/ 地址：{body}"
    );

    // 7) 非法热更新保留上一份有效表（JSON 损坏 / 校验失败），站点不中断、不变更。
    write_routes(&site, "{ this is not json");
    let (status, head, _) = get(port, "example.test", "/space/routes_member", &[]);
    assert_eq!(status, 302);
    assert_eq!(
        header_line(&head, "location"),
        "http://space.example.test/routes_member"
    );
    write_routes(
        &site,
        r#"{"bindings":[{"id":"only","host":"example.test","pathPrefix":"/","surface":"public-site"}]}"#,
    );
    let (status, head, _) = get(port, "example.test", "/space/routes_member", &[]);
    assert_eq!(status, 302);
    assert_eq!(
        header_line(&head, "location"),
        "http://space.example.test/routes_member"
    );
    let (status, _, body) = get(
        port,
        "studio.example.test",
        "/api/studio/content",
        &member_only,
    );
    assert_eq!(status, 200, "{body}");

    // 8) 热更新为永久跳转 + `www` 别名主机：别名 301、规范跳转 301、删除别名绑定后主机立即失效。
    let www_binding = r#"{ "id": "site-www", "host": "www.example.test", "pathPrefix": "/", "surface": "public-site", "canonical": false, "sessionScope": "shared-parent" },"#;
    write_routes(&site, &exact_shared_routes("permanent", www_binding));
    let (status, head, _) = get(port, "www.example.test", "/c/post/routes-post", &[]);
    assert_eq!(status, 301, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        "http://example.test/c/post/routes-post"
    );
    assert!(
        header_line(&head, "cache-control").is_empty(),
        "永久跳转不附加 no-store：{head}"
    );
    let (status, head, _) = get(port, "www.example.test", "/", &[]);
    assert_eq!(status, 301);
    assert_eq!(header_line(&head, "location"), "http://example.test/");
    let (status, head, _) = get(port, "example.test", "/space/routes_member", &[]);
    assert_eq!(status, 301);
    assert_eq!(
        header_line(&head, "location"),
        "http://space.example.test/routes_member"
    );
    // 别名主机不接受写请求（非规范入口）。
    let (status, _, body) = json_request(
        port,
        "www.example.test",
        "POST",
        "/api/auth/logout",
        None,
        &member_only,
    );
    assert_eq!(status, 405, "{body}");
    assert_eq!(json_body(&body)["code"], "http.method-not-allowed");
    // 去掉 `www` 别名绑定后该主机立即回到 Host 守卫 403（热更新同时刷新允许主机集合）。
    write_routes(&site, &exact_shared_routes("temporary", ""));
    let (status, _, body) = get(port, "www.example.test", "/", &[]);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.host");

    // 9) 删除 `config/routes.json`：恢复内置默认纯路径绑定（任何基础允许主机、主机绑定 Cookie）。
    remove_routes(&site);
    let (status, _, body) = get(port, &loopback, "/", &[]);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(port, &loopback, "/space/routes_member", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"{loopback_origin}/space/routes_member\">"
        )),
        "{body}"
    );
    let (status, _, body) = get(port, "studio.example.test", "/", &[]);
    assert_eq!(status, 403, "{body}");
    let (_, _, _, member_login_after) = login(port, &loopback, MEMBER_USERNAME, MEMBER_PASSWORD);
    assert_eq!(member_login_after["redirectTo"], "/space/routes_member");

    // 10) `host-only`（默认）+ 主域名路径前缀绑定：无需共享父域，仅只读空间放独立主机。
    let host_only = r#"{
      "bindings": [
        { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
        { "id": "space", "host": "space.example.test", "pathPrefix": "/", "surface": "space" },
        { "id": "studio", "host": "example.test", "pathPrefix": "/studio", "surface": "studio" },
        { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
        { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
        { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }
      ]
    }"#;
    write_routes(&site, host_only);
    let (host_cookie, host_csrf, host_set_cookie, _) =
        login(port, "example.test", MEMBER_USERNAME, MEMBER_PASSWORD);
    assert!(
        !host_set_cookie.to_ascii_lowercase().contains("domain="),
        "未启用 shared-parent 时会话 Cookie 保持主机绑定：{host_set_cookie}"
    );
    let host_only_headers = [("Cookie", host_cookie.as_str())];
    let host_auth = [
        ("Cookie", host_cookie.as_str()),
        ("X-Hivepost-CSRF", host_csrf.as_str()),
    ];
    // 主域名路径模型：`/studio` 与 `/api/studio/*` 在 host-only 会话下正常工作。
    let (status, _, body) = get(port, "example.test", "/studio", &host_only_headers);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(
        port,
        "example.test",
        "/api/studio/content",
        &host_only_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("routes-post"), "{body}");
    let (status, _, body) = get(
        port,
        "example.test",
        "/api/console/overview",
        &host_only_headers,
    );
    assert_eq!(status, 403, "成员访问控制台接口仍 403：{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, head, body) = get(port, "example.test", "/space/routes_member", &[]);
    assert_eq!(status, 302, "{body}");
    assert_eq!(
        header_line(&head, "location"),
        "http://space.example.test/routes_member"
    );
    // 只读空间主机：匿名可读；根回主域名；写 405；主机绑定 Cookie 下本人访问无会话（仍公开页，无管理入口）。
    let (status, _, body) = get(port, "space.example.test", "/routes_member", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<link rel=\"canonical\" href=\"http://space.example.test/routes_member\">"),
        "{body}"
    );
    assert!(!body.contains("href=\"/workspace\""), "{body}");
    let (status, head, _) = get(port, "space.example.test", "/", &[]);
    assert_eq!(status, 302);
    assert_eq!(header_line(&head, "location"), "http://example.test/");
    let (status, head, _) = get(port, "space.example.test", "/login", &[]);
    assert_eq!(status, 302);
    assert_eq!(header_line(&head, "location"), "http://example.test/login");
    // 同源 Origin 下的成员写请求仍正常（host-only 会话 + 路径前缀的 account/workspace/console 入口）。
    let (status, head, body) = json_request(
        port,
        "example.test",
        "POST",
        "/api/auth/logout",
        None,
        &host_auth,
    );
    assert_eq!(status, 200, "{body}");
    let cleared = set_cookie_line(&head);
    assert!(
        !cleared.to_ascii_lowercase().contains("domain="),
        "清除 Cookie 同样不带 Domain：{cleared}"
    );
}

fn admin_routing_audit_events(port: u16, host: &str, headers: &[(&str, &str)]) -> Vec<Value> {
    let (status, _, body) = get(
        port,
        host,
        "/api/console/audit?action=routing.binding.&limit=50",
        headers,
    );
    assert_eq!(status, 200, "读取审计失败：{body}");
    json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_routing_editor_preview_confirm_and_audit() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 console_routing_editor_preview_confirm_and_audit：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);
    let loopback = format!("127.0.0.1:{port}");
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": SITE_NAME,
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": "routes_owner@example.com",
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = json_request(
        port,
        &loopback,
        "POST",
        "/api/install/run",
        Some(&install),
        &[],
    );
    assert_eq!(status, 200, "安装失败：{body}");
    let (admin_cookie, admin_csrf, _, _) = login(port, &loopback, ADMIN_USERNAME, ADMIN_PASSWORD);
    let admin_loopback = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_exact = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // 1) 只读视图：未配置 routes.json 时为内置默认纯路径表；未登录/缺 CSRF 被拒。
    let (status, _, body) = get(port, &loopback, "/api/console/routing", &[]);
    assert_eq!(status, 401, "{body}");
    let (status, _, body) = json_request(
        port,
        &loopback,
        "POST",
        "/api/console/routing",
        Some(r#"{"bindings":[]}"#),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "缺 CSRF 应失败：{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = get(port, &loopback, "/api/console/routing", &admin_loopback);
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["source"], "builtin-default");
    assert_eq!(view["envLocked"], false);
    assert_eq!(view["envVariable"], "HIVEPOST_BASE_DOMAIN");
    assert_eq!(view["canEdit"], true);
    assert!(view["lastError"].is_null(), "{view}");
    assert_eq!(view["table"]["schema"], 1);
    assert!(view["table"]["primaryHost"].is_null(), "{view}");
    assert_eq!(view["table"]["aliasRedirect"], "temporary");
    let default_bindings = view["table"]["bindings"].as_array().unwrap();
    assert_eq!(default_bindings.len(), 6);
    for binding in default_bindings {
        assert_eq!(binding["host"], "*");
        assert_eq!(binding["canonical"], true);
        assert_eq!(binding["sessionScope"], "host-only");
    }

    // 2) 解析预览（当前生效表）：直通、Host 守卫拒绝、非法输入。
    let preview = |host: &str, method: &str, path: &str| {
        json_request(
            port,
            &loopback,
            "POST",
            "/api/console/routing/preview",
            Some(&json!({ "host": host, "method": method, "path": path }).to_string()),
            &admin_loopback,
        )
    };
    let (status, _, body) = preview(&loopback, "GET", "/space/alice?page=2");
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "continue");
    assert_eq!(parsed["status"], 200);
    assert!(parsed["rewrittenPath"].is_null(), "{parsed}");
    assert_eq!(parsed["scheme"], "http");
    let (status, _, body) = preview("other.test", "GET", "/");
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "reject");
    assert_eq!(parsed["status"], 403);
    assert_eq!(parsed["code"], "auth.host");
    let (status, _, body) = preview(&loopback, "GET", "space/alice");
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "routing.preview");
    let (status, _, body) = preview(&loopback, "G E T", "/");
    assert_eq!(status, 400, "{body}");

    // 3) 危险变更需二次确认：内置 host-only `*` 表 → 精确主机 + shared-parent。
    let mut next_table: Value =
        serde_json::from_str(&exact_shared_routes("temporary", "")).unwrap();
    let confirm_required = json_request(
        port,
        &loopback,
        "POST",
        "/api/console/routing",
        Some(&next_table.to_string()),
        &admin_loopback,
    );
    assert_eq!(confirm_required.0, 409, "{}", confirm_required.2);
    let danger_body = json_body(&confirm_required.2);
    assert_eq!(danger_body["code"], "routing.confirm-required");
    let dangers = danger_body["dangers"].as_array().unwrap();
    for expected in ["canonical-removed", "primary-host", "shared-parent"] {
        assert!(
            dangers.iter().any(|value| value == expected),
            "缺少危险类型 {expected}: {danger_body}"
        );
    }
    // 未确认时不写入文件：仍为内置默认。
    assert!(!site.join("config").join("routes.json").exists());
    next_table["confirmDangerous"] = json!(true);
    let (status, _, body) = json_request(
        port,
        &loopback,
        "POST",
        "/api/console/routing",
        Some(&next_table.to_string()),
        &admin_loopback,
    );
    assert_eq!(status, 200, "确认后保存失败：{body}");
    let saved = json_body(&body);
    assert_eq!(saved["source"], "routes-file");
    assert_eq!(saved["canEdit"], true);
    assert!(saved["lastError"].is_null(), "{saved}");
    assert_eq!(saved["table"]["primaryHost"], "example.test");
    assert_eq!(saved["table"]["bindings"].as_array().unwrap().len(), 6);
    let routes_file = site.join("config").join("routes.json");
    let on_disk = fs::read_to_string(&routes_file).unwrap();
    assert!(
        on_disk.contains("\"primaryHost\": \"example.test\""),
        "{on_disk}"
    );
    assert!(
        on_disk.contains("\"sessionScope\": \"shared-parent\""),
        "{on_disk}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&routes_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "routes.json 应为 0600");
    }
    // 热加载立即生效：主域名 `/space/x` → 302 空间主机；旧回环主机不再提供入口。
    let (status, head, body) = get(port, "example.test", "/space/alice", &[]);
    assert_eq!(status, 302, "{body}");
    assert_eq!(
        header_line(&head, "location"),
        "http://space.example.test/alice"
    );
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    let (status, _, body) = get(port, &loopback, "/", &[]);
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "http.not-found");

    // 4) 审计仅记录元信息（绑定数量/字段键/主域名/别名重定向），不落整表。
    let events = admin_routing_audit_events(port, "admin.example.test", &admin_exact);
    let update = events
        .iter()
        .find(|event| event["action"] == "routing.binding.update")
        .unwrap_or_else(|| panic!("缺少 routing.binding.update 审计：{events:?}"));
    assert_eq!(update["outcome"], "success");
    assert_eq!(update["targetType"], "routing");
    assert_eq!(update["detail"]["bindingCount"], 6);
    assert_eq!(update["detail"]["addedCount"], 6);
    assert_eq!(update["detail"]["removedCount"], 6);
    assert_eq!(update["detail"]["primaryHost"], "example.test");
    assert_eq!(update["detail"]["aliasRedirect"], "temporary");
    assert_eq!(update["detail"]["confirmDangerous"], true);
    assert_eq!(
        update["detail"]["dangerousKinds"].as_array().unwrap().len(),
        3
    );
    let update_detail = update["detail"].to_string();
    assert!(
        !update_detail.contains("space.example.test"),
        "审计不应落整张绑定表：{update_detail}"
    );
    assert!(
        update["detail"].get("bindings").is_none(),
        "{update_detail}"
    );
    let delete = events
        .iter()
        .find(|event| event["action"] == "routing.binding.delete")
        .unwrap_or_else(|| panic!("删除旧绑定应记 routing.binding.delete：{events:?}"));
    assert_eq!(delete["detail"]["removedCount"], 6);
    assert_eq!(delete["detail"]["bindingCount"], 6);
    assert_eq!(delete["detail"]["primaryHost"], "example.test");
    assert_eq!(delete["detail"]["aliasRedirect"], "temporary");
    assert!(
        !delete["detail"].to_string().contains("space.example.test"),
        "删除审计不应落整张绑定表：{delete}"
    );

    // 5) 新表上的解析预览（控制台主机）：跳转、405、改写、接口归属、拒绝。
    let preview_exact = |host: &str, method: &str, path: &str| {
        json_request(
            port,
            "admin.example.test",
            "POST",
            "/api/console/routing/preview",
            Some(&json!({ "host": host, "method": method, "path": path }).to_string()),
            &admin_exact,
        )
    };
    let (status, _, body) = preview_exact("example.test", "GET", "/space/alice?page=2");
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "redirect");
    assert_eq!(parsed["status"], 302);
    assert_eq!(parsed["location"], "http://space.example.test/alice?page=2");
    assert_eq!(parsed["cacheControl"], "no-store");
    let (_, _, body) = preview_exact("space.example.test", "POST", "/alice");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "reject");
    assert_eq!(parsed["status"], 405);
    assert_eq!(parsed["code"], "http.method-not-allowed");
    let (_, _, body) = preview_exact("admin.example.test", "GET", "/");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "continue");
    assert_eq!(parsed["rewrittenPath"], "/console");
    let (_, _, body) = preview_exact("admin.example.test", "GET", "/api/studio/content");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "reject");
    assert_eq!(parsed["status"], 404);
    assert_eq!(parsed["code"], "http.not-found");
    let (_, _, body) = preview_exact("admin.example.test", "GET", "/workspace");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "redirect");
    assert_eq!(parsed["location"], "http://example.test/workspace");

    // 6) 非法表保存被拒且不覆盖文件；外部写入非法内容触发 lastError 且保留上一份有效表。
    let mut bad_table = saved["table"].clone();
    bad_table["confirmDangerous"] = json!(true);
    bad_table["bindings"][0]["host"] = json!("*.example.test");
    let (status, _, body) = json_request(
        port,
        "admin.example.test",
        "POST",
        "/api/console/routing",
        Some(&bad_table.to_string()),
        &admin_exact,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "routing.config");
    assert_eq!(fs::read_to_string(&routes_file).unwrap(), on_disk);
    let mut unknown_field = saved["table"].clone();
    unknown_field["confirmDangerous"] = json!(true);
    unknown_field["extra"] = json!(true);
    let (status, _, body) = json_request(
        port,
        "admin.example.test",
        "POST",
        "/api/console/routing",
        Some(&unknown_field.to_string()),
        &admin_exact,
    );
    assert_eq!(status, 400, "{body}");
    write_routes(&site, "{ this is not valid json");
    let (status, _, body) = get(
        port,
        "admin.example.test",
        "/api/console/routing",
        &admin_exact,
    );
    assert_eq!(status, 200, "{body}");
    let broken = json_body(&body);
    assert_eq!(broken["source"], "routes-file");
    assert!(
        broken["lastError"]
            .as_str()
            .unwrap_or("")
            .contains("校验失败"),
        "应展示热加载错误：{broken}"
    );
    assert_eq!(broken["table"]["primaryHost"], "example.test");
    assert_eq!(broken["table"]["bindings"].as_array().unwrap().len(), 6);
    // 恢复合法文件后 lastError 清空。
    write_routes(&site, &exact_shared_routes("temporary", ""));
    let (status, _, body) = get(
        port,
        "admin.example.test",
        "/api/console/routing",
        &admin_exact,
    );
    assert_eq!(status, 200, "{body}");
    assert!(json_body(&body)["lastError"].is_null());

    // 7) 非危险改写（仅改 aliasRedirect）：无需确认，热加载为 301，审计新增 update 但不新增 delete。
    let mut permanent = json_body(&body)["table"].clone();
    permanent["aliasRedirect"] = json!("permanent");
    let (status, _, body) = json_request(
        port,
        "admin.example.test",
        "POST",
        "/api/console/routing",
        Some(&permanent.to_string()),
        &admin_exact,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["table"]["aliasRedirect"], "permanent");
    let (status, head, _) = get(port, "example.test", "/space/alice", &[]);
    assert_eq!(status, 301);
    assert_eq!(
        header_line(&head, "location"),
        "http://space.example.test/alice"
    );
    let events = admin_routing_audit_events(port, "admin.example.test", &admin_exact);
    let updates = events
        .iter()
        .filter(|event| event["action"] == "routing.binding.update")
        .collect::<Vec<_>>();
    assert_eq!(updates.len(), 2, "{events:?}");
    let latest_update = updates[0];
    assert!(
        latest_update["detail"]["changedFields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == "aliasRedirect"),
        "{latest_update}"
    );
    assert_eq!(latest_update["detail"]["confirmDangerous"], false);
    let deletes = events
        .iter()
        .filter(|event| event["action"] == "routing.binding.delete")
        .count();
    assert_eq!(deletes, 1, "无绑定删除时不应新增 delete 审计：{events:?}");

    // 8) 恢复内置默认：删除 routes.json、立即回退默认表并记 delete 审计（元信息）。
    let (status, _, body) = json_request(
        port,
        "admin.example.test",
        "DELETE",
        "/api/console/routing",
        Some("{}"),
        &admin_exact,
    );
    assert_eq!(status, 200, "{body}");
    let reset = json_body(&body);
    assert_eq!(reset["source"], "builtin-default");
    assert_eq!(reset["table"]["primaryHost"], Value::Null);
    assert_eq!(reset["table"]["bindings"].as_array().unwrap().len(), 6);
    assert!(!routes_file.exists());
    let (status, _, body) = get(port, &loopback, "/", &[]);
    assert_eq!(status, 200, "恢复默认后回环主机应重新可用：{body}");
    let (status, _, body) = json_request(
        port,
        &loopback,
        "DELETE",
        "/api/console/routing",
        Some("{}"),
        &admin_loopback,
    );
    assert_eq!(status, 409, "已是默认时无需恢复：{body}");
    assert_eq!(json_body(&body)["code"], "routing.not-configured");
    let events = admin_routing_audit_events(port, &loopback, &admin_loopback);
    let reset_delete = events
        .iter()
        .find(|event| {
            event["action"] == "routing.binding.delete" && event["detail"]["resetToDefault"] == true
        })
        .unwrap_or_else(|| panic!("恢复默认应记 routing.binding.delete：{events:?}"));
    assert_eq!(reset_delete["detail"]["removedCount"], 6);
    assert_eq!(reset_delete["detail"]["bindingCount"], 6);
    assert!(reset_delete["detail"]["primaryHost"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_routing_readonly_when_base_domain_env_active() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 console_routing_readonly_when_base_domain_env_active：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site_with_env(&site, &[("HIVEPOST_BASE_DOMAIN", "example.test")]);
    let loopback = format!("127.0.0.1:{port}");
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": SITE_NAME,
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": "routes_owner@example.com",
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = json_request(
        port,
        &loopback,
        "POST",
        "/api/install/run",
        Some(&install),
        &[],
    );
    assert_eq!(status, 200, "安装失败：{body}");
    let (admin_cookie, admin_csrf, set_cookie, _) =
        login(port, "example.test", ADMIN_USERNAME, ADMIN_PASSWORD);
    assert!(
        set_cookie.contains("Domain=example.test"),
        "BASE_DOMAIN 展开应启用 shared-parent：{set_cookie}"
    );
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let (status, _, body) = get(port, "example.test", "/api/console/routing", &admin_headers);
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["source"], "base-domain-env");
    assert_eq!(view["envLocked"], true);
    assert_eq!(view["canEdit"], false);
    assert_eq!(view["table"]["primaryHost"], "example.test");
    let bindings = view["table"]["bindings"].as_array().unwrap();
    assert_eq!(bindings.len(), 9);
    assert!(bindings
        .iter()
        .all(|binding| binding["sessionScope"] == "shared-parent"));
    assert!(
        bindings
            .iter()
            .any(|binding| binding["host"] == "*.example.test"
                && binding["surface"] == "space"
                && binding["canonical"] == true),
        "BASE_DOMAIN 展开应包含租户通配绑定：{bindings:?}"
    );
    // 环境变量模式下保存与恢复默认均被拒绝，且不会创建 routes.json。
    let save_body = view["table"].to_string();
    let (status, _, body) = json_request(
        port,
        "example.test",
        "POST",
        "/api/console/routing",
        Some(&save_body),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "routing.env-conflict");
    let (status, _, body) = json_request(
        port,
        "example.test",
        "DELETE",
        "/api/console/routing",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "routing.env-conflict");
    assert!(!site.join("config").join("routes.json").exists());
    // 只读模式仍可解析预览（使用环境变量展开的绑定表）。
    let (status, _, body) = json_request(
        port,
        "example.test",
        "POST",
        "/api/console/routing/preview",
        Some(
            &json!({ "host": "example.test", "method": "GET", "path": "/space/alice" }).to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "redirect");
    assert_eq!(parsed["location"], "http://alice.example.test/");
}
