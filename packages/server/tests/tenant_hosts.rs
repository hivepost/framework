//! 切片 ③：租户子域（`{handle}.<base>`）与自定义域验收（真实 PostgreSQL 17 + 站点进程）。
//!
//! 覆盖：routes.json 通配主机绑定与自定义域 `handle` 映射；精确主机优先于通配；租户主机只读
//! （根 `/` 改写为 `/space/{handle}`、`/feed.xml` 改写为作者 feed、其余只读路径回主域名、写 405、
//! 接口 404、保留字/非法 handle 404）；canonical/RSS/sitemap 指向租户规范入口；旧 handle 302 到
//! 当前 handle 的租户入口；自定义域优先于通配子域；控制台预览/危险确认/审计与冲突校验；
//! `HIVEPOST_BASE_DOMAIN` 模式同样展开 `*.base` 租户空间且精确 `space`/`studio` 优先。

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

const ADMIN_USERNAME: &str = "tenant_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Tenant-2026";
const MEMBER_USERNAME: &str = "tenant-alice";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Tenant-2026";
const SITE_NAME: &str = "租户站";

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

fn spawn_site(site: &Path) -> (ServerGuard, u16) {
    spawn_site_with_env(site, &[])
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

fn post_json(
    port: u16,
    host: &str,
    path: &str,
    body: &Value,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    request(port, host, "POST", path, Some(&body.to_string()), headers)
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

fn login(port: u16, host: &str, username: &str, password: &str) -> (String, String, Value) {
    let payload = json!({ "username": username, "password": password });
    let (status, head, body) = post_json(port, host, "/api/auth/login", &payload, &[]);
    assert_eq!(status, 200, "登录失败（{username}@{host}）：{body}");
    let set_cookie = header_line(&head, "set-cookie");
    assert!(
        !set_cookie.to_ascii_lowercase().contains("domain="),
        "host-only 模式登录 Cookie 不应带 Domain：{set_cookie}"
    );
    let cookie = set_cookie.split(';').next().unwrap_or("").to_string();
    let parsed = json_body(&body);
    let csrf = parsed["csrfToken"].as_str().unwrap().to_string();
    (cookie, csrf, parsed)
}

fn write_routes(site: &Path, raw: &str) {
    thread::sleep(Duration::from_millis(15));
    fs::write(site.join("config").join("routes.json"), raw).unwrap();
}

fn tenant_routes() -> String {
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
        { "id": "tenants", "host": "*.example.test", "pathPrefix": "/", "surface": "space" }
      ]
    }"#
    .to_string()
}

async fn install_site(port: u16, db: &TestDatabase) {
    let loopback = format!("127.0.0.1:{port}");
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": SITE_NAME,
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": "tenant_owner@example.com",
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = request(
        port,
        &loopback,
        "POST",
        "/api/install/run",
        Some(&install),
        &[],
    );
    assert_eq!(status, 200, "安装失败：{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tenant_wildcard_custom_domain_canonical_redirects_and_console() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 tenant_wildcard_custom_domain_canonical_redirects_and_console：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);
    install_site(port, &db).await;
    write_routes(&site, &tenant_routes());
    let (admin_cookie, admin_csrf, _) = login(port, "example.test", ADMIN_USERNAME, ADMIN_PASSWORD);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    });
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/platform/admin/accounts",
        &create_member,
        &admin_headers,
    );
    assert_eq!(status, 200, "创建成员失败：{body}");
    let (member_cookie, member_csrf, _) =
        login(port, "example.test", MEMBER_USERNAME, MEMBER_PASSWORD);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];

    // 1) 通配租户子域：根 `/` 渲染该 handle 的公开空间，canonical 与作者 feed 指向租户主机。
    let tenant_host = format!("{MEMBER_USERNAME}.example.test");
    let (status, _, body) = get(port, &tenant_host, "/", &[]);
    assert_eq!(status, 200, "租户主页失败：{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://{tenant_host}/\">"
        )),
        "租户主页 canonical 应指向租户根：{body}"
    );
    assert!(
        body.contains(&format!("@{MEMBER_USERNAME}")),
        "租户主页应渲染该 handle：{body}"
    );
    assert!(
        body.contains(&format!("href=\"http://{tenant_host}/feed.xml\"")),
        "租户主页应自动发现作者 feed：{body}"
    );
    let (status, head, body) = get(port, &tenant_host, "/feed.xml", &[]);
    assert_eq!(status, 200, "租户 feed 失败：{body}");
    assert!(
        header_line(&head, "content-type").contains("application/rss+xml"),
        "{head}"
    );
    assert!(
        body.contains(&format!("<link>http://{tenant_host}/</link>")),
        "作者 feed 频道链接应指向租户根：{body}"
    );
    assert!(
        body.contains(&format!(
            "<atom:link href=\"http://{tenant_host}/feed.xml\" rel=\"self\""
        )),
        "作者 feed 自链接应指向租户 feed：{body}"
    );

    // 2) 租户主机只读与最小页面：其它只读路径回主域名，写 405，接口 404，保留字/非法 handle 404。
    let (status, head, _) = get(port, &tenant_host, "/space/tenant-alice", &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        "http://example.test/space/tenant-alice"
    );
    let (status, head, _) = get(port, &tenant_host, "/c/post/hello", &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        "http://example.test/c/post/hello"
    );
    let (status, _, body) = post_json(port, &tenant_host, "/", &json!({}), &[]);
    assert_eq!(status, 405, "{body}");
    assert_eq!(json_body(&body)["code"], "http.method-not-allowed");
    for path in [
        "/api/auth/me",
        "/api/studio/content",
        "/api/console/overview",
    ] {
        let (status, _, body) = get(port, &tenant_host, path, &[]);
        assert_eq!(status, 404, "{path}: {body}");
        assert_eq!(json_body(&body)["code"], "http.not-found");
    }
    for blocked in ["www.example.test", "admin.example.test", "ab.example.test"] {
        let (status, _, body) = get(port, blocked, "/", &[]);
        assert_eq!(status, 404, "{blocked}: {body}");
    }
    let (status, _, body) = get(port, "bad_label.example.test", "/", &[]);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.host");
    // 精确主机绑定优先于通配：studio 精确主机仍服务 studio 面（/api/auth/me 可用），不被通配吞掉。
    let (status, _, body) = get(port, "studio.example.test", "/api/auth/me", &[]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["authenticated"], false);

    // 3) 主域名空间路径跳租户规范入口；站点地图列出租户 URL 而非主域名旧路径。
    let (status, head, _) = get(port, "example.test", "/space/tenant-alice", &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        format!("http://{tenant_host}/")
    );
    let (status, head, _) = get(port, "example.test", "/space/tenant-alice/feed.xml", &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        format!("http://{tenant_host}/feed.xml")
    );
    let (status, _, body) = get(port, "example.test", "/sitemap.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!("<loc>http://{tenant_host}/</loc>")),
        "站点地图应含租户规范地址：{body}"
    );
    assert!(
        !body.contains(&format!(
            "<loc>http://example.test/space/{MEMBER_USERNAME}</loc>"
        )),
        "站点地图不应再列主域名旧空间路径：{body}"
    );

    // 4) 旧 handle → 当前 handle 的租户规范入口（主页与 feed 都 302 到新租户主机）。
    let update_profile = json!({
        "handle": "tenant-bob",
        "displayName": "租户 Bob",
        "bio": "旧 handle 跳转测试",
        "avatarMediaId": null,
    });
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/account/profile",
        &update_profile,
        &member_headers,
    );
    assert_eq!(status, 200, "更新 handle 失败：{body}");
    let new_tenant_host = "tenant-bob.example.test";
    let (status, head, _) = get(port, &tenant_host, "/", &[]);
    assert_eq!(status, 302, "旧租户主机应 302：{head}");
    assert_eq!(
        header_line(&head, "location"),
        format!("http://{new_tenant_host}/")
    );
    let (status, head, _) = get(port, &tenant_host, "/feed.xml", &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        format!("http://{new_tenant_host}/feed.xml")
    );
    let (status, _, body) = get(port, new_tenant_host, "/", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://{new_tenant_host}/\">"
        )),
        "{body}"
    );

    // 5) 控制台解析预览（租户子域 / 保留字 / 非法主机）与新增自定义域危险确认 + 审计。
    let preview_tenant = json!({ "host": new_tenant_host, "method": "GET", "path": "/" });
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/console/routing/preview",
        &preview_tenant,
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["action"], "continue", "{parsed}");
    assert_eq!(parsed["rewrittenPath"], "/space/tenant-bob");
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/console/routing/preview",
        &json!({ "host": "www.example.test", "method": "GET", "path": "/" }),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["action"], "reject");
    assert_eq!(json_body(&body)["status"], 404);
    assert_eq!(json_body(&body)["code"], "http.not-found");
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/console/routing/preview",
        &json!({ "host": "bad_label.example.test", "method": "GET", "path": "/" }),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["action"], "reject");
    assert_eq!(json_body(&body)["code"], "auth.host");

    let (status, _, body) = get(port, "example.test", "/api/console/routing", &admin_headers);
    assert_eq!(status, 200, "{body}");
    let mut table = json_body(&body)["table"].clone();
    let mut bindings = table["bindings"].as_array().unwrap().clone();
    bindings.push(json!({
        "id": "custom-bob",
        "host": "bob.example.org",
        "pathPrefix": "/",
        "surface": "space",
        "canonical": true,
        "sessionScope": "host-only",
        "handle": "tenant-bob",
    }));
    table["bindings"] = Value::Array(bindings.clone());
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/console/routing",
        &table,
        &admin_headers,
    );
    assert_eq!(status, 409, "自定义域新增应要求危险确认：{body}");
    let danger = json_body(&body);
    assert_eq!(danger["code"], "routing.confirm-required");
    assert!(
        danger["dangers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "tenant-domain"),
        "{danger}"
    );
    let on_disk = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    assert!(
        !on_disk.contains("bob.example.org"),
        "未确认前不得写盘：{on_disk}"
    );
    table["confirmDangerous"] = json!(true);
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/console/routing",
        &table,
        &admin_headers,
    );
    assert_eq!(status, 200, "确认后保存自定义域失败：{body}");
    let saved = json_body(&body);
    assert_eq!(saved["table"]["bindings"].as_array().unwrap().len(), 8);
    let saved_custom = saved["table"]["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|binding| binding["id"] == "custom-bob")
        .unwrap();
    assert_eq!(saved_custom["handle"], "tenant-bob");
    let on_disk = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    assert!(on_disk.contains("\"handle\": \"tenant-bob\""), "{on_disk}");

    // 6) 自定义域主机行为：只读空间、自定义域优先为规范地址、主域名跳自定义域。
    let custom_host = "bob.example.org";
    let (status, _, body) = get(port, custom_host, "/", &[]);
    assert_eq!(status, 200, "自定义域主页失败：{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://{custom_host}/\">"
        )),
        "自定义域 canonical 应为自身：{body}"
    );
    assert!(body.contains("@tenant-bob"), "{body}");
    let (status, _, body) = get(port, custom_host, "/feed.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!("<link>http://{custom_host}/</link>")),
        "{body}"
    );
    let (status, _, body) = get(port, new_tenant_host, "/", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://{custom_host}/\">"
        )),
        "通配租户主机存在自定义域时 canonical 应指向自定义域：{body}"
    );
    let (status, head, _) = get(port, "example.test", "/space/tenant-bob", &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        format!("http://{custom_host}/")
    );
    let (status, _, body) = post_json(port, custom_host, "/", &json!({}), &[]);
    assert_eq!(status, 405, "{body}");
    let (status, _, body) = get(port, custom_host, "/api/auth/me", &[]);
    assert_eq!(status, 404, "{body}");
    let (status, _, body) = get(port, "evil.org", "/", &[]);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.host");
    // 站点地图改用自定义域规范地址。
    let (status, _, body) = get(port, "example.test", "/sitemap.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!("<loc>http://{custom_host}/</loc>")),
        "{body}"
    );
    assert!(!body.contains(&format!("<loc>http://{new_tenant_host}/</loc>")));

    // 7) 冲突/非法配置校验：重复 handle、保留主机、非法通配面一律 400 routing.config。
    let conflict_cases = [
        json!({
            "id": "dup-handle",
            "host": "bob2.example.org",
            "pathPrefix": "/",
            "surface": "space",
            "canonical": true,
            "handle": "tenant-bob",
        }),
        json!({
            "id": "reserved-host",
            "host": "www.example.test",
            "pathPrefix": "/",
            "surface": "space",
            "canonical": true,
            "handle": "tenant-bob",
        }),
        json!({
            "id": "bad-wildcard",
            "host": "*.example.test",
            "pathPrefix": "/",
            "surface": "studio",
            "canonical": true,
        }),
    ];
    for conflict in conflict_cases {
        let mut bad_table = table.clone();
        let mut bad_bindings = bad_table["bindings"].as_array().unwrap().clone();
        if conflict["id"] == "bad-wildcard" {
            bad_bindings.retain(|binding| binding["id"] != "tenants");
        }
        bad_bindings.push(conflict);
        bad_table["bindings"] = Value::Array(bad_bindings);
        let (status, _, body) = post_json(
            port,
            "example.test",
            "/api/console/routing",
            &bad_table,
            &admin_headers,
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], "routing.config", "{body}");
    }

    // 8) 删除自定义域同样需要二次确认；删除后规范地址回退到通配子域；审计含危险元信息。
    let mut without_custom = table.clone();
    without_custom["bindings"] = Value::Array(
        bindings
            .iter()
            .filter(|binding| binding["id"] != "custom-bob")
            .cloned()
            .collect(),
    );
    without_custom["confirmDangerous"] = json!(false);
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/console/routing",
        &without_custom,
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert!(json_body(&body)["dangers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == "tenant-domain"));
    without_custom["confirmDangerous"] = json!(true);
    let (status, _, body) = post_json(
        port,
        "example.test",
        "/api/console/routing",
        &without_custom,
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(port, new_tenant_host, "/", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://{new_tenant_host}/\">"
        )),
        "删除自定义域后 canonical 应回退通配租户入口：{body}"
    );
    let (status, _, body) = get(
        port,
        "example.test",
        "/api/console/audit?action=routing.binding.&limit=50",
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let events = json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(!events.is_empty(), "应记录路由变更审计");
    assert!(events.iter().any(|event| {
        event["detail"]["dangerousKinds"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|kind| kind == "tenant-domain"))
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base_domain_mode_expands_tenant_wildcard_with_exact_host_precedence() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 base_domain_mode_expands_tenant_wildcard_with_exact_host_precedence：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let port = free_port();
    let base_domain = format!("localhost:{port}");
    let (_guard, port) = {
        // 使用已分配端口启动，确保 HIVEPOST_BASE_DOMAIN 与实际监听端口一致。
        let mut command = Command::new(env!("CARGO_BIN_EXE_hivepost-server"));
        command
            .arg("--site-dir")
            .arg(&site)
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg(port.to_string())
            .env_remove("HIVEPOST_DATABASE_URL")
            .env_remove("HIVEPOST_LOG_LEVEL")
            .env_remove("HIVEPOST_SITE_ROOT")
            .env_remove("HIVEPOST_SETUP_TOKEN")
            .env_remove("HIVEPOST_MCP_TOKEN")
            .env_remove("HIVEPOST_ALLOWED_HOSTS")
            .env_remove("HIVEPOST_COOKIE_SECURE")
            .env("HIVEPOST_BASE_DOMAIN", &base_domain);
        let child = command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hivepost-server --site-dir");
        let guard = ServerGuard { child };
        wait_tcp(port, Duration::from_secs(20), "hivepost-server --site-dir");
        (guard, port)
    };
    let apex = format!("localhost:{port}");
    let loopback = format!("127.0.0.1:{port}");
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": SITE_NAME,
        "adminUsername": "tenantowner",
        "adminEmail": "tenantowner@example.com",
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = request(
        port,
        &loopback,
        "POST",
        "/api/install/run",
        Some(&install),
        &[],
    );
    assert_eq!(status, 200, "安装失败：{body}");
    let tenant_host = format!("tenantowner.{apex}");
    // 租户子域：根渲染 handle 空间，canonical 指向租户主机。
    let (status, _, body) = get(port, &tenant_host, "/", &[]);
    assert_eq!(status, 200, "BASE_DOMAIN 租户子域失败：{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://{tenant_host}/\">"
        )),
        "{body}"
    );
    assert!(body.contains("@tenantowner"), "{body}");
    // 主域名空间路径直跳租户规范入口（不再两跳到 space.<base>）。
    let (status, head, _) = get(port, &apex, "/space/tenantowner", &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        format!("http://{tenant_host}/")
    );
    // 保留字子域 404；精确 space/studio 主机仍优先于通配。
    let (status, _, _) = get(port, &format!("www.{apex}"), "/", &[]);
    assert_eq!(status, 404);
    let space_host = format!("space.{apex}");
    let (status, _, body) = get(port, &space_host, "/tenantowner", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://{tenant_host}/\">"
        )),
        "旧 space.<base> 主机页面 canonical 应指向租户主机：{body}"
    );
    let studio_host = format!("studio.{apex}");
    let (status, _, body) = get(port, &studio_host, "/api/auth/me", &[]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["authenticated"], false);
    // 站点地图列租户 URL。
    let (status, _, body) = get(port, &apex, "/sitemap.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!("<loc>http://{tenant_host}/</loc>")),
        "{body}"
    );
}
