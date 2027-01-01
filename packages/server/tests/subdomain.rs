//! 子域名路由验收（真实 PostgreSQL + 站点进程 + `HIVEPOST_BASE_DOMAIN=localhost:<port>`）：
//! 主域名规范跳转（`/space/{handle}`、`/studio` → 子域名 302 no-store）、`space.<base>` 只读公开空间
//! （`/{handle}` 规范化、旧 handle 留在当前主机 302、feed 主频道在子域名/条目在主域名、样式与媒体直服、
//! 其余路径回主域名、写请求 405）、`studio.<base>` 创作台（`/` 改写为 `/studio`、会话 Cookie `Domain=`
//! 共享、未登录跳主域名登录页、创作 API 与同源 Origin/CSRF、其余 `/api/*` 404、其余路径回主域名）、
//! 站点地图/订阅源自动发现使用规范主机、Host 守卫精确放行派生主机、维护模式与退出登录。

mod support;

use serde_json::{json, Value};
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "sub_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Subdomain-2026";
const MEMBER_USERNAME: &str = "sub_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Subdomain-2026";
const SITE_NAME: &str = "子域名站";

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
    let port = free_port();
    let base_domain = format!("localhost:{port}");
    let child = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("--site-dir")
        .arg(site)
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env("HIVEPOST_BASE_DOMAIN", &base_domain)
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_LOG_LEVEL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_ADMIN_PATH")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_PUBLISHER_REGISTRY")
        .env_remove("HIVEPOST_ALLOWED_HOSTS")
        .env_remove("HIVEPOST_COOKIE_SECURE")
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
    body: Option<&[u8]>,
    content_type: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    let payload = body.unwrap_or(&[]);
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(value) = content_type {
        raw.push_str(&format!("Content-Type: {value}\r\n"));
    }
    for (key, value) in headers {
        raw.push_str(&format!("{key}: {value}\r\n"));
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).unwrap();
    stream.write_all(payload).unwrap();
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
    request(port, host, "GET", path, None, None, headers)
}

fn json_request(
    port: u16,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    request(
        port,
        host,
        method,
        path,
        body.map(str::as_bytes),
        body.map(|_| "application/json"),
        headers,
    )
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

fn cookie_from_head(head: &str) -> String {
    head.split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
        .expect("响应应带会话 Cookie")
}

fn make_png(width: u32, height: u32) -> Vec<u8> {
    let image = image::RgbImage::from_fn(width, height, |x, y| {
        image::Rgb([
            ((x * 3) % 251) as u8,
            ((y * 5) % 241) as u8,
            ((x + y) % 239) as u8,
        ])
    });
    let mut out = Vec::new();
    image
        .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subdomain_routing_cookie_scope_and_canonical_hosts() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 subdomain_routing_cookie_scope_and_canonical_hosts：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);

    let apex = format!("localhost:{port}");
    let space = format!("space.localhost:{port}");
    let studio = format!("studio.localhost:{port}");
    let apex_origin = format!("http://{apex}");
    let space_origin = format!("http://{space}");
    let studio_origin = format!("http://{studio}");

    // 0) 安装站点（经 127.0.0.1 主域名允许项），管理员与成员在主域名登录：
    //    配置子域名后会话 Cookie 带 `Domain=localhost` 以跨 `space.`/`studio.` 共享。
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": SITE_NAME,
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": "sub_owner@example.com",
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) =
        json_request(port, &apex, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    let admin_login_body =
        json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = json_request(
        port,
        &apex,
        "POST",
        "/api/auth/login",
        Some(&admin_login_body),
        &[],
    );
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let admin_set_cookie = header_line(&head, "set-cookie");
    for attr in [
        "hivepost_session=",
        "Path=/",
        "HttpOnly",
        "SameSite=Strict",
        "Domain=localhost",
        "Max-Age=43200",
    ] {
        assert!(
            admin_set_cookie.contains(attr),
            "会话 Cookie 缺少 {attr}: {admin_set_cookie}"
        );
    }
    assert!(
        !admin_set_cookie.contains("Secure"),
        "回环 HTTP 下不应带 Secure: {admin_set_cookie}"
    );
    let admin_cookie = cookie_from_head(&head);
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_only = [("Cookie", admin_cookie.as_str())];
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
        &apex,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建成员失败：{body}");

    let member_login_body =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = json_request(
        port,
        &apex,
        "POST",
        "/api/auth/login",
        Some(&member_login_body),
        &[],
    );
    assert_eq!(status, 200, "成员登录失败：{body}");
    assert!(
        header_line(&head, "set-cookie").contains("Domain=localhost"),
        "成员会话 Cookie 也应带 Domain 作用域：{head}"
    );
    let member_cookie = cookie_from_head(&head);
    let member_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let member_only = [("Cookie", member_cookie.as_str())];
    let member_auth = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];

    // 1) 主域名规范跳转：`/space/{handle}`、作者 feed、`/studio` 302 no-store 到子域名。
    for (path, expected) in [
        ("/space/sub_member", format!("{space_origin}/sub_member")),
        (
            "/space/sub_member/feed.xml",
            format!("{space_origin}/sub_member/feed.xml"),
        ),
        (
            "/space/sub_member?page=2",
            format!("{space_origin}/sub_member?page=2"),
        ),
        ("/studio", format!("{studio_origin}/")),
        ("/studio?x=1", format!("{studio_origin}/?x=1")),
    ] {
        let (status, head, body) = get(port, &apex, path, &[]);
        assert_eq!(status, 302, "{path}: {body}");
        assert_eq!(header_line(&head, "location"), expected, "{path}");
        assert_eq!(header_line(&head, "cache-control"), "no-store", "{path}");
    }
    // 主域名既有行为不受影响：`/space` 仍 404 公开页；未登录 `/workspace` 仍相对登录页。
    let (status, _, body) = get(port, &apex, "/space", &[]);
    assert_eq!(status, 404, "{body}");
    let (status, head, _) = get(port, &apex, "/workspace", &[]);
    assert_eq!(status, 302);
    assert_eq!(header_line(&head, "location"), "/login?next=%2Fworkspace");
    // 非 GET/HEAD 的 `space` 路径与控制台/API 不受跳转规则影响。
    let (status, _, body) = json_request(port, &apex, "GET", "/api/auth/me", None, &member_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["authenticated"], true);

    // 主域名公开首页：规范地址、站点订阅源仍在主域名，且不出现空间子域名链接。
    let (status, head, body) = get(port, &apex, "/", &[]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        header_line(&head, "cache-control"),
        "public, max-age=0, must-revalidate"
    );
    assert!(
        body.contains(&format!("<link rel=\"canonical\" href=\"{apex_origin}/\">")),
        "{body}"
    );
    assert!(
        body.contains(&format!("href=\"{apex_origin}/feed.xml\"")),
        "{body}"
    );
    assert!(!body.contains("space.localhost"), "{body}");
    let (status, _, body) = get(port, &apex, "/robots.txt", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!("Sitemap: {apex_origin}/sitemap.xml")),
        "{body}"
    );

    // 2) `studio.<base>`：未登录 302 到主域名登录页（绝对地址 + next），no-store。
    let (status, head, _) = get(port, &studio, "/", &[]);
    assert_eq!(status, 302);
    assert_eq!(
        header_line(&head, "location"),
        format!("{apex_origin}/login?next=%2Fstudio")
    );
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    let (status, _, body) = get(port, &studio, "/api/studio/content", &[]);
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");

    // 带会话（经 Domain 共享）：`/` 与 `/studio` 均为创作台页面（严格 CSP、no-store、无 wasm）。
    for path in ["/", "/studio"] {
        let (status, head, body) = get(port, &studio, path, &member_only);
        assert_eq!(status, 200, "{path}: {body}");
        let csp = header_line(&head, "content-security-policy");
        assert!(csp.contains("script-src 'self'"), "{path}: {csp}");
        assert!(csp.contains("style-src 'self'"), "{path}: {csp}");
        assert!(!csp.contains("unsafe-inline"), "{path}: {csp}");
        assert!(!csp.contains("wasm-unsafe-eval"), "{path}: {csp}");
        assert_eq!(header_line(&head, "cache-control"), "no-store", "{path}");
        assert_eq!(header_line(&head, "x-frame-options"), "DENY", "{path}");
        assert_eq!(
            header_line(&head, "referrer-policy"),
            "no-referrer",
            "{path}"
        );
        assert!(
            body.contains("data-studio-shell=\"true\""),
            "{path}: {body}"
        );
        assert!(
            body.contains("<title>子域名站 创作台</title>"),
            "{path}: {body}"
        );
        assert!(body.contains("href=\"/workspace\""), "{path}: {body}");
        assert!(!body.contains("<script>"), "{path}: {body}");
    }

    // 静态资产与媒体在创作台子域名直接服务。
    let (_, _, studio_html) = get(port, &studio, "/", &member_only);
    let studio_css = studio_html
        .split("href=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("创作台页面应引用外置样式表")
        .to_string();
    assert!(studio_css.starts_with("/assets/studio."), "{studio_css}");
    let (status, head, _) = get(port, &studio, &studio_css, &[]);
    assert_eq!(status, 200, "{studio_css}");
    assert!(
        header_line(&head, "content-type").starts_with("text/css"),
        "{head}"
    );
    let studio_js = studio_html
        .split("src=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("创作台页面应引用外置脚本")
        .to_string();
    assert!(studio_js.starts_with("/assets/studio."), "{studio_js}");
    let (status, head, _) = get(port, &studio, &studio_js, &[]);
    assert_eq!(status, 200, "{studio_js}");
    assert!(
        header_line(&head, "content-type").starts_with("text/javascript"),
        "{head}"
    );

    // 创作台接口（同源 Origin + CSRF）：`/api/auth/me` 与 `/api/studio/*` 可用，缺 CSRF 403。
    let (status, _, body) = get(port, &studio, "/api/auth/me", &member_only);
    assert_eq!(status, 200, "{body}");
    let me = json_body(&body);
    assert_eq!(me["authenticated"], true);
    assert_eq!(me["user"]["publicHandle"], "sub_member");

    let draft = json!({
        "typeKey": "post",
        "title": "子域名发布",
        "slug": "subdomain-post",
        "excerpt": "子域名摘要",
        "body": "子域名正文",
        "fields": {},
        "termIds": [],
        "status": "published",
    })
    .to_string();
    let (status, _, body) = json_request(
        port,
        &studio,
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
        ("Origin", studio_origin.as_str()),
    ];
    let (status, _, body) = json_request(
        port,
        &studio,
        "POST",
        "/api/studio/content/entries",
        Some(&draft),
        &studio_auth,
    );
    assert_eq!(status, 200, "创作台子域名发布内容失败：{body}");
    let entry = json_body(&body)["entry"].clone();
    assert_eq!(entry["slug"], "subdomain-post");
    assert_eq!(entry["status"], "published");

    // 跨子域名的写请求：Origin 不在允许列表（含派生主机之外的来源）仍 403 auth.origin。
    let bad_origin = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
        ("Origin", "http://evil.example"),
    ];
    let (status, _, body) = json_request(
        port,
        &studio,
        "POST",
        "/api/studio/content/entries",
        Some(&draft),
        &bad_origin,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.origin");

    let png = make_png(48, 24);
    let (status, _, body) = request(
        port,
        &studio,
        "POST",
        "/api/studio/content/media/upload?filename=sub.png",
        Some(&png),
        Some("application/octet-stream"),
        &studio_auth,
    );
    assert_eq!(status, 200, "创作台子域名上传图片失败：{body}");
    let asset = json_body(&body)["asset"].clone();
    let media_id = asset["id"].as_str().unwrap().to_string();
    let media_sha = asset["sha256"].as_str().unwrap().to_string();
    let (status, head, _) = get(port, &studio, &format!("/media/{media_sha}"), &[]);
    assert_eq!(status, 200);
    assert!(
        header_line(&head, "content-type").starts_with("image/png"),
        "{head}"
    );

    // 创作台子域名不提供其余接口（即使管理员会话也 404），其余页面回主域名，非接口写 405。
    for path in [
        "/api/console/overview",
        "/api/console/agent",
        "/api/platform/admin/accounts",
        "/api/agent",
        "/api/auth/password",
        "/api/studio",
    ] {
        let (status, _, body) = get(port, &studio, path, &admin_headers);
        assert_eq!(status, 404, "{path}: {body}");
        assert_eq!(json_body(&body)["code"], "http.not-found", "{path}");
    }
    for (path, expected) in [
        ("/workspace", format!("{apex_origin}/workspace")),
        (
            "/account?tab=security",
            format!("{apex_origin}/account?tab=security"),
        ),
        ("/console", format!("{apex_origin}/console")),
        (
            "/c/post/subdomain-post",
            format!("{apex_origin}/c/post/subdomain-post"),
        ),
        ("/login", format!("{apex_origin}/login")),
    ] {
        let (status, head, body) = get(port, &studio, path, &member_only);
        assert_eq!(status, 302, "{path}: {body}");
        assert_eq!(header_line(&head, "location"), expected, "{path}");
        assert_eq!(header_line(&head, "cache-control"), "no-store", "{path}");
    }
    let (status, _, body) = json_request(port, &studio, "POST", "/workspace", None, &member_only);
    assert_eq!(status, 405, "{body}");
    assert_eq!(json_body(&body)["code"], "http.method-not-allowed");

    // 3) `space.<base>` 公开空间：`/{handle}` 为规范地址，canonical 与作者订阅源在子域名，
    //    站点订阅源与内容条目仍在主域名；访客不显示管理入口，本人经共享 Cookie 可见且 no-store。
    let (status, head, body) = get(port, &space, "/sub_member", &[]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        header_line(&head, "cache-control"),
        "public, max-age=0, must-revalidate"
    );
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"{space_origin}/sub_member\">"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"sub_member - {SITE_NAME}\" href=\"{space_origin}/sub_member/feed.xml\">"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"{SITE_NAME}\" href=\"{apex_origin}/feed.xml\">"
        )),
        "{body}"
    );
    assert!(body.contains("href=\"/c/post/subdomain-post\""), "{body}");
    assert!(
        !body.contains("href=\"/workspace\""),
        "访客不应看到管理入口：{body}"
    );
    let public_css = body
        .split("href=\"")
        .find_map(|rest| {
            let path = rest.split('"').next()?;
            if path.starts_with("/assets/public.") {
                Some(path.to_string())
            } else {
                None
            }
        })
        .expect("公开页应引用外置公开样式表");
    let (status, head, _) = get(port, &space, &public_css, &[]);
    assert_eq!(status, 200, "{public_css}");
    assert!(
        header_line(&head, "content-type").starts_with("text/css"),
        "{head}"
    );
    // 未登录访问者从主浏览器直连时不会带 `Domain=localhost` 不匹配的问题测试：Cookie 共享由 Domain 保证。
    let (status, head, body) = get(port, &space, "/sub_member", &member_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    for link in [
        "href=\"/workspace\"",
        "href=\"/studio\"",
        "href=\"/account\"",
    ] {
        assert!(body.contains(link), "本人应看到管理入口 {link}: {body}");
    }
    // 大写主机名同样命中（Host 大小写不敏感）。
    let (status, _, _) = get(port, &format!("SPACE.LOCALHOST:{port}"), "/sub_member", &[]);
    assert_eq!(status, 200);

    // 作者订阅源：频道与自链接在空间子域名，条目链接（内容页）在主域名；ETag/304 生效。
    let (status, head, body) = get(port, &space, "/sub_member/feed.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        header_line(&head, "content-type").starts_with("application/rss+xml"),
        "{head}"
    );
    assert!(
        body.contains(&format!("<link>{space_origin}/sub_member</link>")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<atom:link href=\"{space_origin}/sub_member/feed.xml\" rel=\"self\" type=\"application/rss+xml\"/>"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!("<link>{apex_origin}/c/post/subdomain-post</link>")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<guid isPermaLink=\"true\">{apex_origin}/c/post/subdomain-post</guid>"
        )),
        "{body}"
    );
    let etag = header_line(&head, "etag");
    assert!(!etag.is_empty(), "作者订阅源应带 ETag：{head}");
    let (status, _, _) = get(
        port,
        &space,
        "/sub_member/feed.xml",
        &[("If-None-Match", etag.as_str())],
    );
    assert_eq!(status, 304);

    // 空间子域名其余路径回主域名同路径；未知 handle 走公开 404 页；写请求 405。
    for (path, expected) in [
        ("/", format!("{apex_origin}/")),
        (
            "/c/post/subdomain-post",
            format!("{apex_origin}/c/post/subdomain-post"),
        ),
        ("/login", format!("{apex_origin}/login")),
        ("/studio", format!("{apex_origin}/studio")),
        ("/workspace", format!("{apex_origin}/workspace")),
        (
            "/space/sub_member",
            format!("{apex_origin}/space/sub_member"),
        ),
        ("/feed.xml", format!("{apex_origin}/feed.xml")),
        ("/sitemap.xml", format!("{apex_origin}/sitemap.xml")),
        ("/robots.txt", format!("{apex_origin}/robots.txt")),
        ("/ab", format!("{apex_origin}/ab")),
        ("/a.b", format!("{apex_origin}/a.b")),
        (
            "/sub_member/extra",
            format!("{apex_origin}/sub_member/extra"),
        ),
    ] {
        let (status, head, body) = get(port, &space, path, &[]);
        assert_eq!(status, 302, "{path}: {body}");
        assert_eq!(header_line(&head, "location"), expected, "{path}");
        assert_eq!(header_line(&head, "cache-control"), "no-store", "{path}");
    }
    let (status, _, body) = get(port, &space, "/nobody-here", &[]);
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("页面不存在"), "{body}");
    for (method, path) in [
        ("POST", "/sub_member"),
        ("POST", "/api/auth/login"),
        ("DELETE", "/sub_member"),
        ("PUT", "/assets/public.abc.css"),
    ] {
        let (status, _, body) = json_request(port, &space, method, path, None, &member_only);
        assert_eq!(status, 405, "{method} {path}: {body}");
        assert_eq!(json_body(&body)["code"], "http.method-not-allowed");
    }

    // 4) 主域名内容详情：canonical 在主域名，作者订阅源自动发现指向空间子域名，作者链接仍为站内路径。
    let (status, _, body) = get(port, &apex, "/c/post/subdomain-post", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"{apex_origin}/c/post/subdomain-post\">"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!("href=\"{space_origin}/sub_member/feed.xml\"")),
        "{body}"
    );
    assert!(
        body.contains(&format!("href=\"{apex_origin}/feed.xml\"")),
        "{body}"
    );
    assert!(body.contains("href=\"/space/sub_member\""), "{body}");

    // 5) 改公开 handle：旧 handle 在两台主机上都留在当前主机 302 到新地址（相对 Location）。
    let profile = json!({
        "handle": "sub_renamed",
        "displayName": "改名后",
        "bio": "子域名简介",
        "avatarMediaId": media_id,
    })
    .to_string();
    let (status, _, body) = json_request(
        port,
        &apex,
        "POST",
        "/api/account/profile",
        Some(&profile),
        &member_auth,
    );
    assert_eq!(status, 200, "改名失败：{body}");

    let (status, head, _) = get(port, &space, "/sub_member", &[]);
    assert_eq!(status, 302);
    assert_eq!(header_line(&head, "location"), "/sub_renamed");
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    let (status, head, _) = get(port, &space, "/sub_member/feed.xml", &[]);
    assert_eq!(status, 302);
    assert_eq!(header_line(&head, "location"), "/sub_renamed/feed.xml");

    // 新规范地址：canonical 指向新 handle，头像经 `/media/{sha}` 直接服务，访客仍无管理入口。
    let (status, _, body) = get(port, &space, "/sub_renamed", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"{space_origin}/sub_renamed\">"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!("src=\"/media/{media_sha}\"")),
        "{body}"
    );
    assert!(body.contains("改名后"), "{body}");
    assert!(!body.contains("href=\"/workspace\""), "{body}");
    let (status, head, _) = get(port, &space, &format!("/media/{media_sha}"), &[]);
    assert_eq!(status, 200);
    assert!(
        header_line(&head, "content-type").starts_with("image/png"),
        "{head}"
    );
    // 新作者订阅源在子域名：频道/自链接用新 handle。
    let (status, _, body) = get(port, &space, "/sub_renamed/feed.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!("<link>{space_origin}/sub_renamed</link>")),
        "{body}"
    );
    let (status, head, _) = get(port, &apex, "/space/sub_renamed", &[]);
    assert_eq!(status, 302);
    assert_eq!(
        header_line(&head, "location"),
        format!("{space_origin}/sub_renamed")
    );
    // 主域名直接请求旧 handle 路径（不经子域名分发）仍按既有内容层 302 语义工作。
    let (status, head, _) = get(port, &apex, "/space/sub_member/feed.xml", &[]);
    assert_eq!(status, 302);
    assert_eq!(
        header_line(&head, "location"),
        format!("{space_origin}/sub_member/feed.xml")
    );

    // 6) 站点地图：首页/内容在主域名，账号空间在 `space.<base>/{handle}`，不含旧 handle。
    let (status, _, body) = get(port, &apex, "/sitemap.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!("<loc>{apex_origin}/</loc>")),
        "{body}"
    );
    assert!(
        body.contains(&format!("<loc>{apex_origin}/c/post/subdomain-post</loc>")),
        "{body}"
    );
    assert!(
        body.contains(&format!("<loc>{space_origin}/sub_renamed</loc>")),
        "{body}"
    );
    assert!(
        body.contains(&format!("<loc>{space_origin}/{ADMIN_USERNAME}</loc>")),
        "{body}"
    );
    assert!(
        !body.contains(&format!("<loc>{apex_origin}/space/")),
        "配置子域名后站点地图不应再列出主域名 /space/ 地址：{body}"
    );
    assert!(!body.contains("sub_member"), "旧 handle 不应出现：{body}");

    // 7) Host 守卫：派生主机必须精确命中（含配置的端口）；未知/错端口主机 403 auth.host；
    //    通配租户子域（`*.localhost:<port>`）语法合法但无此租户/保留字子域回 404（不回退全量路由）。
    let wrong_port = if port == u16::MAX { port - 1 } else { port + 1 };
    for host in [
        format!("space.localhost:{wrong_port}"),
        format!("studio.localhost.{port}"),
        "space.localhost".to_string(),
    ] {
        let (status, _, body) = get(port, &host, "/", &[]);
        assert_eq!(status, 403, "{host}: {body}");
        assert_eq!(json_body(&body)["code"], "auth.host", "{host}");
    }
    let (status, _, _) = get(port, &format!("evil.localhost:{port}"), "/", &[]);
    assert_eq!(status, 404, "未绑定租户子域应 404");

    // 8) 维护模式：空间子域名公开页 503 维护提示（无脚本）；创作台子域名非管理员 503、管理员仍可达。
    let enable = json!({ "enabled": true, "message": "维护中 <b>x</b>" }).to_string();
    let (status, _, body) = json_request(
        port,
        &apex,
        "POST",
        "/api/console/maintenance",
        Some(&enable),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, head, body) = get(port, &space, "/sub_renamed", &[]);
    assert_eq!(status, 503, "{body}");
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    assert!(body.contains("站点维护中"), "{body}");
    assert!(body.contains("维护中 &lt;b&gt;x&lt;/b&gt;"), "{body}");
    assert!(!body.contains("<script"), "{body}");
    let (status, _, body) = get(port, &space, "/sub_renamed/feed.xml", &[]);
    assert_eq!(status, 503, "{body}");
    let (status, _, _) = get(port, &studio, "/", &member_only);
    assert_eq!(status, 503);
    let (status, _, body) = get(port, &studio, "/", &admin_only);
    assert_eq!(status, 200, "管理员维护期间仍可进创作台：{body}");
    let disable = json!({ "enabled": false }).to_string();
    let (status, _, body) = json_request(
        port,
        &apex,
        "POST",
        "/api/console/maintenance",
        Some(&disable),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = get(port, &space, "/sub_renamed", &[]);
    assert_eq!(status, 200);

    // 9) 创作台子域名退出登录：清除会话 Cookie 也带同一 Domain 作用域（Max-Age=0）。
    let (status, head, body) = json_request(
        port,
        &studio,
        "POST",
        "/api/auth/logout",
        None,
        &studio_auth,
    );
    assert_eq!(status, 200, "{body}");
    let cleared = header_line(&head, "set-cookie");
    assert!(cleared.contains("Domain=localhost"), "{cleared}");
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
    // 退出后原会话在子域名上立即失效。
    let (status, head, body) = get(port, &studio, "/", &member_only);
    assert_eq!(status, 302, "{body}");
    assert_eq!(
        header_line(&head, "location"),
        format!("{apex_origin}/login?next=%2Fstudio")
    );
}
