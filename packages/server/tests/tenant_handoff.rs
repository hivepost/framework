//! 切片 ④：租户主机登录态（host-only + 一次性 code 交接）验收（真实 PostgreSQL 17 + 站点进程）。
//!
//! 覆盖：主域名已登录会话向租户主机 `{handle}.<base>[:port]` 签发一次性 code（含端口/大小写规范化、
//! 当前启用账号公开 handle 校验、旧 handle/停用/保留字/未绑定/非法输入统一 `400 auth.handoff-target`）；
//! 租户目标 `nextPath` 仅 `/` 或缺省（精确主机白名单不变）；租户主机 API 兑换/失败矩阵（过期、已用、
//! 主机不符、伪造、空 code、停用账号、强制改密受限、TOTP 未完成/pending challenge、并发双花仅一次）；
//! 租户主机页面落地 `POST /_handoff`（303 + host-only Cookie + no-store；失败通用 401 页面不回显 code；
//! 主域名 404；GET 405）；租户页访客登录入口与主域名 `/login?returnToTenant=` 的 CSP/模板；
//! `/api/auth/me` 在租户主机仍 404、其它写请求 405、维护模式 503；审计仅元信息。

mod support;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "th_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Tenant-Handoff-2026";
const ALICE_PASSWORD: &str = "Cedar-Vault-Pass-Tenant-Handoff-2026";
const BOB_PASSWORD: &str = "Birch-Vault-Pass-Tenant-Handoff-2026";
const CAROL_PASSWORD: &str = "Aspen-Vault-Pass-Tenant-Handoff-2026";
const DAVE_PASSWORD: &str = "Spruce-Vault-Pass-Tenant-Handoff-2026";
const ERIN_PASSWORD: &str = "Fir-Bay-Pass-Tenant-Handoff-2026";
const SITE_NAME: &str = "租户交接站";
const APEX: &str = "example.test:4318";
const STUDIO: &str = "studio.example.test:4318";

fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    hex::encode(digest)
}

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
    let child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hivepost-server --site-dir");
    let guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20), "hivepost-server --site-dir");
    (guard, port)
}

fn request_typed(
    port: u16,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    content_type: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    let payload = body.unwrap_or("");
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(kind) = content_type {
        raw.push_str(&format!("Content-Type: {kind}\r\n"));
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

fn request(
    port: u16,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    request_typed(
        port,
        host,
        method,
        path,
        body,
        body.map(|_| "application/json"),
        headers,
    )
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

fn post_form(
    port: u16,
    host: &str,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    request_typed(
        port,
        host,
        "POST",
        path,
        Some(body),
        Some("application/x-www-form-urlencoded"),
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

fn set_cookie_line(head: &str) -> String {
    header_line(head, "set-cookie")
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
    let (status, head, body) = request(port, host, "POST", "/api/auth/login", Some(&payload), &[]);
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

fn tenant_routes() -> String {
    r#"{
      "schema": 1,
      "primaryHost": "example.test:4318",
      "bindings": [
        { "id": "site", "host": "example.test:4318", "pathPrefix": "/", "surface": "public-site" },
        { "id": "space", "host": "example.test:4318", "pathPrefix": "/space", "surface": "space" },
        { "id": "studio", "host": "studio.example.test:4318", "pathPrefix": "/", "surface": "studio" },
        { "id": "account", "host": "example.test:4318", "pathPrefix": "/account", "surface": "account" },
        { "id": "workspace", "host": "example.test:4318", "pathPrefix": "/workspace", "surface": "workspace" },
        { "id": "console", "host": "example.test:4318", "pathPrefix": "/console", "surface": "console" },
        { "id": "tenants", "host": "*.example.test:4318", "pathPrefix": "/", "surface": "space" }
      ]
    }"#
    .to_string()
}

async fn connect_db(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .expect("connect test db");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

fn assert_no_store(head: &str) {
    let cache = header_line(head, "cache-control");
    assert!(
        cache.to_ascii_lowercase().contains("no-store"),
        "响应必须 no-store：{head}"
    );
}

fn assert_handoff_invalid(status: u16, body: &str) {
    assert_eq!(status, 401, "应统一 auth.handoff-invalid：{body}");
    assert_eq!(json_body(body)["code"], "auth.handoff-invalid", "{body}");
}

#[allow(clippy::too_many_arguments)]
async fn issue_handoff(
    port: u16,
    host: &str,
    cookie: &str,
    csrf: &str,
    body: Value,
) -> (u16, String, String) {
    post_json(
        port,
        host,
        "/api/auth/handoff",
        &body,
        &[
            ("Cookie", cookie),
            ("X-Hivepost-CSRF", csrf),
            ("Origin", &format!("http://{host}")),
        ],
    )
}

async fn exchange_api(port: u16, host: &str, body: Value) -> (u16, String, String) {
    post_json(port, host, "/api/auth/handoff/exchange", &body, &[])
}

async fn create_member(
    port: u16,
    admin_cookie: &str,
    admin_csrf: &str,
    username: &str,
    password: &str,
) {
    let payload = json!({
        "username": username,
        "password": password,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    });
    let (status, _, body) = post_json(
        port,
        APEX,
        "/api/platform/admin/accounts",
        &payload,
        &[("Cookie", admin_cookie), ("X-Hivepost-CSRF", admin_csrf)],
    );
    assert_eq!(status, 200, "创建成员 {username} 失败：{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tenant_login_handoff_tenant_home_landing_and_security() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 tenant_login_handoff_tenant_home_landing_and_security：未配置 PostgreSQL 测试环境"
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
        "adminEmail": "th_owner@example.com",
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

    // 0) 使用内置默认绑定表（安装后、写 routes.json 前）先在回环主机为 erin 绑定 TOTP（后续 pending 挑战用）。
    let (admin_lo_cookie, admin_lo_csrf, _, _) =
        login(port, &loopback, ADMIN_USERNAME, ADMIN_PASSWORD);
    let create_erin = json!({
        "username": "erin",
        "password": ERIN_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    });
    let (status, _, body) = post_json(
        port,
        &loopback,
        "/api/platform/admin/accounts",
        &create_erin,
        &[
            ("Cookie", admin_lo_cookie.as_str()),
            ("X-Hivepost-CSRF", admin_lo_csrf.as_str()),
        ],
    );
    assert_eq!(status, 200, "创建 erin 失败：{body}");
    let (erin_cookie, erin_csrf, _, _) = login(port, &loopback, "erin", ERIN_PASSWORD);
    let (_erin_secret, _erin_recovery) =
        support::auth::enroll_totp(port, "erin", ERIN_PASSWORD, &erin_cookie, &erin_csrf);

    // 1) 写入带端口的通配租户绑定表；主域名建号并登录。
    write_routes(&site, &tenant_routes());
    let (admin_cookie, admin_csrf, admin_set_cookie, admin_parsed) =
        login(port, APEX, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert!(
        !admin_set_cookie.to_ascii_lowercase().contains("domain="),
        "host-only 登录 Cookie 不应带 Domain：{admin_set_cookie}"
    );
    let admin_account_id = admin_parsed["user"]["id"].as_str().unwrap().to_string();
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    for (name, password) in [
        ("alice", ALICE_PASSWORD),
        ("bob", BOB_PASSWORD),
        ("carol", CAROL_PASSWORD),
        ("dave", DAVE_PASSWORD),
    ] {
        create_member(port, &admin_cookie, &admin_csrf, name, password).await;
    }
    let (alice_cookie, alice_csrf, _, _) = login(port, APEX, "alice", ALICE_PASSWORD);
    let _ = login(port, APEX, "bob", BOB_PASSWORD);
    let _ = login(port, APEX, "carol", CAROL_PASSWORD);
    let (dave_cookie, dave_csrf, _, _) = login(port, APEX, "dave", DAVE_PASSWORD);
    let alice_headers = [
        ("Cookie", alice_cookie.as_str()),
        ("X-Hivepost-CSRF", alice_csrf.as_str()),
    ];
    let mut issued_codes: Vec<String> = Vec::new();

    // 2) 目标为租户主机 `alice.<base>:port`：签发（大小写规范化、含端口、nextPath 缺省等价 `/`）
    //    并在租户主机 API 兑换 host-only 会话；owner/访客视图与登录入口；原主机会话仍有效。
    let alice_tenant = "alice.example.test:4318";
    let (status, head, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": "Alice.Example.Test:4318" }),
    )
    .await;
    assert_eq!(status, 200, "租户目标签发失败：{body}");
    assert_no_store(&head);
    assert!(
        set_cookie_line(&head).is_empty(),
        "签发接口不应下发会话 Cookie"
    );
    let issued = json_body(&body);
    let alice_code = issued["code"].as_str().unwrap().to_string();
    issued_codes.push(alice_code.clone());
    assert_eq!(alice_code.len(), 64);
    assert!(alice_code.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(issued["targetHost"], alice_tenant);
    assert_eq!(issued["nextPath"], "/");

    let (status, head, body) =
        exchange_api(port, alice_tenant, json!({ "code": alice_code })).await;
    assert_eq!(status, 200, "租户主机兑换失败：{body}");
    assert_no_store(&head);
    let set_cookie = set_cookie_line(&head);
    assert!(!set_cookie.is_empty(), "兑换成功应下发会话 Cookie");
    assert!(
        !set_cookie.to_ascii_lowercase().contains("domain="),
        "租户主机兑换必须 host-only（无 Domain）：{set_cookie}"
    );
    assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
    assert!(set_cookie.contains("SameSite=Strict"), "{set_cookie}");
    let tenant_cookie = cookie_from_head(&head);
    let exchanged = json_body(&body);
    assert_eq!(exchanged["authenticated"], true);
    assert_eq!(exchanged["redirectTo"], "/");
    assert_eq!(exchanged["user"]["username"], "alice");

    // 带 cookie 的租户 `GET /` → owner 视图（owner 链接）；不带 cookie → 访客视图（登录入口）。
    let (status, head, body) = get(
        port,
        alice_tenant,
        "/",
        &[("Cookie", tenant_cookie.as_str())],
    );
    assert_eq!(status, 200, "租户主页（owner）失败：{body}");
    assert_no_store(&head);
    assert!(
        body.contains("进入工作区"),
        "owner 视图应含 owner 链接：{body}"
    );
    assert!(body.contains("href=\"/workspace\""), "{body}");
    assert!(body.contains("创作台"), "{body}");
    assert!(body.contains("账户设置"), "{body}");
    assert!(
        !body.contains("returnToTenant"),
        "owner 视图不应含访客登录入口：{body}"
    );
    let (status, _, body) = get(port, alice_tenant, "/", &[]);
    assert_eq!(status, 200, "租户主页（访客）失败：{body}");
    assert!(
        body.contains(&format!("href=\"/login?returnToTenant={alice_tenant}\"")),
        "访客视图应含登录入口：{body}"
    );
    assert!(body.contains(">登录</a>"), "{body}");
    assert!(
        !body.contains("进入工作区"),
        "访客视图不应出现 owner 链接：{body}"
    );
    // 租户主机上的登录入口相对路径 302 到主域名登录页并保留查询串。
    let (status, head, _) = get(
        port,
        alice_tenant,
        &format!("/login?returnToTenant={alice_tenant}"),
        &[],
    );
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_line(&head, "location"),
        format!("http://{APEX}/login?returnToTenant={alice_tenant}")
    );
    assert_no_store(&head);
    // 主域名登录页：正常渲染、allowedNext 不变、CSP form-action 仅追加绑定表中的租户主机来源。
    let (status, head, body) = get(
        port,
        APEX,
        &format!("/login?returnToTenant={alice_tenant}"),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(
        "data-allowed-next=\"[&quot;/workspace&quot;,&quot;/console&quot;,&quot;/account&quot;,&quot;/studio&quot;]\""
    ));
    assert!(body.contains("/assets/login."));
    assert!(
        !body.contains("returnToTenant"),
        "登录页不应回显参数：{body}"
    );
    assert!(!body.contains("<script>"));
    let csp = header_line(&head, "content-security-policy");
    assert!(
        csp.contains("form-action 'self' http://*.example.test:4318 http://example.test:4318")
            || csp.contains("form-action 'self' http://*.example.test:4318"),
        "登录页 CSP form-action 应含租户主机来源：{csp}"
    );
    assert!(csp.contains("script-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    // 原主机（主域名）原会话仍有效。
    let (status, _, body) = get(
        port,
        APEX,
        "/api/auth/me",
        &[("Cookie", alice_cookie.as_str())],
    );
    assert_eq!(status, 200, "原主机会话应保持有效：{body}");
    assert_eq!(json_body(&body)["authenticated"], true);

    // 3) 签发拒绝矩阵：保留字/不存在/未绑定/当前主机/协议/路径/IP/非法 label 一律同一 400 文案。
    let mut target_error_messages: Vec<String> = Vec::new();
    for case in [
        json!({ "targetHost": "www.example.test:4318" }),
        json!({ "targetHost": "space.example.test:4318" }),
        json!({ "targetHost": "admin.example.test:4318" }),
        json!({ "targetHost": "nobody.example.test:4318" }),
        json!({ "targetHost": "other.test" }),
        json!({ "targetHost": APEX }),
        json!({ "targetHost": "https://alice.example.test:4318" }),
        json!({ "targetHost": "alice.example.test:4318/path" }),
        json!({ "targetHost": "127.0.0.1" }),
        json!({ "targetHost": "ab.example.test:4318" }),
        json!({ "targetHost": "bad_label.example.test:4318" }),
    ] {
        let (status, head, body) =
            issue_handoff(port, APEX, &alice_cookie, &alice_csrf, case).await;
        assert_eq!(status, 400, "{body}");
        let parsed = json_body(&body);
        assert_eq!(parsed["code"], "auth.handoff-target", "{body}");
        assert_no_store(&head);
        target_error_messages.push(parsed["error"].as_str().unwrap_or("").to_string());
    }
    // 停用账号 handle 同样 400 且文案一致。
    let (status, _, body) = post_json(
        port,
        APEX,
        "/api/platform/admin/accounts/bob/disabled",
        &json!({ "disabled": true }),
        &admin_headers,
    );
    assert_eq!(status, 200, "停用 bob 失败：{body}");
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": "bob.example.test:4318" }),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["code"], "auth.handoff-target", "{body}");
    target_error_messages.push(parsed["error"].as_str().unwrap_or("").to_string());
    let first_message = target_error_messages[0].clone();
    assert!(
        !first_message.is_empty(),
        "目标错误应含统一文案：{target_error_messages:?}"
    );
    for message in &target_error_messages {
        assert_eq!(
            *message, first_message,
            "目标错误文案不得区分具体原因：{target_error_messages:?}"
        );
    }

    // 旧 handle 不得作为目标；改 handle 后当前 handle 可作目标。
    let (status, _, body) = post_json(
        port,
        APEX,
        "/api/account/profile",
        &json!({
            "handle": "alice-new",
            "displayName": "Alice New",
            "bio": "",
            "avatarMediaId": null,
        }),
        &alice_headers,
    );
    assert_eq!(status, 200, "更新 handle 失败：{body}");
    let new_alice_tenant = "alice-new.example.test:4318";
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": alice_tenant }),
    )
    .await;
    assert_eq!(status, 400, "旧 handle 目标应拒绝：{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["code"], "auth.handoff-target", "{body}");
    assert_eq!(parsed["error"].as_str().unwrap_or(""), first_message);
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": new_alice_tenant }),
    )
    .await;
    assert_eq!(status, 200, "当前 handle 目标应通过：{body}");
    issued_codes.push(json_body(&body)["code"].as_str().unwrap().to_string());

    // nextPath：精确主机白名单不变；租户目标仅接受 `/` 或缺省。
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": STUDIO, "nextPath": "/workspace" }),
    )
    .await;
    assert_eq!(status, 200, "精确主机 nextPath 白名单应保持：{body}");
    issued_codes.push(json_body(&body)["code"].as_str().unwrap().to_string());
    for bad_next in [
        "/workspace",
        "/console",
        "/account",
        "/studio",
        "//evil.test",
        "https://evil.test",
        "",
    ] {
        let (status, _, body) = issue_handoff(
            port,
            APEX,
            &alice_cookie,
            &alice_csrf,
            json!({ "targetHost": new_alice_tenant, "nextPath": bad_next }),
        )
        .await;
        assert_eq!(status, 400, "租户目标 nextPath={bad_next:?}: {body}");
        assert_eq!(json_body(&body)["code"], "auth.handoff-next", "{body}");
    }
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": new_alice_tenant, "nextPath": "/" }),
    )
    .await;
    assert_eq!(status, 200, "租户目标 nextPath=/ 应通过：{body}");
    let root_next_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(root_next_code.clone());
    // 兑换请求体带非根 nextPath 在租户主机同样拒绝且不消费 code。
    let (status, _, body) = exchange_api(
        port,
        new_alice_tenant,
        json!({ "code": root_next_code, "nextPath": "/workspace" }),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.handoff-next", "{body}");
    let (status, _, body) = exchange_api(
        port,
        new_alice_tenant,
        json!({ "code": root_next_code, "nextPath": "/" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // 4) 租户主机兑换失败矩阵与并发双花。
    // 过期
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": new_alice_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let expired_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(expired_code.clone());
    let client = connect_db(db.app_url()).await;
    client
        .execute(
            "UPDATE hivepost_platform.auth_handoff_codes
             SET expires_at = now() - interval '1 second', created_at = now() - interval '1 hour'
             WHERE code_hash = $1",
            &[&sha256_hex(&expired_code)],
        )
        .await
        .unwrap();
    let (status, head, body) =
        exchange_api(port, new_alice_tenant, json!({ "code": expired_code })).await;
    assert_handoff_invalid(status, &body);
    assert!(set_cookie_line(&head).is_empty(), "过期兑换不得下发 Cookie");

    // 已用（双花）
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": new_alice_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let used_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(used_code.clone());
    let (status, head, body) =
        exchange_api(port, new_alice_tenant, json!({ "code": used_code })).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        !set_cookie_line(&head)
            .to_ascii_lowercase()
            .contains("domain="),
        "API 兑换 Cookie 必须 host-only"
    );
    let (status, head, body) =
        exchange_api(port, new_alice_tenant, json!({ "code": used_code })).await;
    assert_handoff_invalid(status, &body);
    assert!(set_cookie_line(&head).is_empty());

    // 目标主机不符（换到另一个租户主机）：401 且不消费，回目标主机仍可兑换。
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": new_alice_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let mismatch_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(mismatch_code.clone());
    let carol_tenant = "carol.example.test:4318";
    let (status, _, body) =
        exchange_api(port, carol_tenant, json!({ "code": mismatch_code })).await;
    assert_handoff_invalid(status, &body);
    let still_unconsumed: bool = client
        .query_one(
            "SELECT consumed_at IS NULL FROM hivepost_platform.auth_handoff_codes WHERE code_hash = $1",
            &[&sha256_hex(&mismatch_code)],
        )
        .await
        .unwrap()
        .get(0);
    assert!(still_unconsumed, "主机不符不应消费 code");
    let (status, _, body) =
        exchange_api(port, new_alice_tenant, json!({ "code": mismatch_code })).await;
    assert_eq!(status, 200, "{body}");

    // 伪造 / 空 code
    for code in ["0".repeat(64), String::new(), "   ".to_string()] {
        let (status, head, body) =
            exchange_api(port, new_alice_tenant, json!({ "code": code })).await;
        assert_handoff_invalid(status, &body);
        assert!(set_cookie_line(&head).is_empty());
    }

    // 停用账号
    let dave_tenant = "dave.example.test:4318";
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &dave_cookie,
        &dave_csrf,
        json!({ "targetHost": dave_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let dave_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(dave_code.clone());
    let (status, _, body) = post_json(
        port,
        APEX,
        "/api/platform/admin/accounts/dave/disabled",
        &json!({ "disabled": true }),
        &admin_headers,
    );
    assert_eq!(status, 200, "停用 dave 失败：{body}");
    let (status, head, body) = exchange_api(port, dave_tenant, json!({ "code": dave_code })).await;
    assert_handoff_invalid(status, &body);
    assert!(set_cookie_line(&head).is_empty(), "停用账号不得签发会话");

    // 受限会话（强制改密）语义保持
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &admin_cookie,
        &admin_csrf,
        json!({ "targetHost": new_alice_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let restricted_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(restricted_code.clone());
    client
        .execute(
            "UPDATE hivepost_platform.accounts SET password_policy_version = 0 WHERE id = $1",
            &[&admin_account_id],
        )
        .await
        .unwrap();
    let (status, _, body) =
        exchange_api(port, new_alice_tenant, json!({ "code": restricted_code })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["passwordChangeRequired"], true, "{body}");
    client
        .execute(
            "UPDATE hivepost_platform.accounts SET password_policy_version = 1 WHERE id = $1",
            &[&admin_account_id],
        )
        .await
        .unwrap();

    // TOTP 未完成（存在 pending challenge）：拒绝且消费 code；挑战结束后重新签发可兑换。
    let erin_tenant = "erin.example.test:4318";
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &erin_cookie,
        &erin_csrf,
        json!({ "targetHost": erin_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let erin_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(erin_code.clone());
    let (status, head, body) = post_json(
        port,
        APEX,
        "/api/auth/login",
        &json!({ "username": "erin", "password": ERIN_PASSWORD }),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    let challenge = json_body(&body);
    assert_eq!(challenge["mfaRequired"], true, "{challenge}");
    assert!(
        set_cookie_line(&head).is_empty(),
        "MFA 挑战阶段不得签发会话"
    );
    let (status, head, body) = exchange_api(port, erin_tenant, json!({ "code": erin_code })).await;
    assert_handoff_invalid(status, &body);
    assert!(set_cookie_line(&head).is_empty(), "TOTP 未完成不得签发会话");
    let consumed_flag: bool = client
        .query_one(
            "SELECT consumed_at IS NOT NULL FROM hivepost_platform.auth_handoff_codes WHERE code_hash = $1",
            &[&sha256_hex(&erin_code)],
        )
        .await
        .unwrap()
        .get(0);
    assert!(consumed_flag, "TOTP pending 拒绝也应消费 code");
    // 模拟原主机完成 MFA（清理 pending 挑战）后重新签发并兑换成功。
    client
        .execute(
            "UPDATE hivepost_platform.login_challenges SET consumed_at = now()
             WHERE account_id = (SELECT id FROM hivepost_platform.accounts WHERE username = 'erin')
               AND consumed_at IS NULL",
            &[],
        )
        .await
        .unwrap();
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &erin_cookie,
        &erin_csrf,
        json!({ "targetHost": erin_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let erin_code2 = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(erin_code2.clone());
    let (status, _, body) = exchange_api(port, erin_tenant, json!({ "code": erin_code2 })).await;
    assert_eq!(status, 200, "TOTP 完成后兑换应成功：{body}");

    // 并发双花：同一 code 并发兑换仅一次成功。
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": new_alice_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let race_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(race_code.clone());
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let barrier = barrier.clone();
        let race_code = race_code.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let payload = json!({ "code": race_code }).to_string();
            request(
                port,
                new_alice_tenant,
                "POST",
                "/api/auth/handoff/exchange",
                Some(&payload),
                &[],
            )
        }));
    }
    let mut successes = 0;
    let mut failures = 0;
    for handle in handles {
        let (status, _, body) = handle.join().unwrap();
        if status == 200 {
            successes += 1;
        } else {
            failures += 1;
            assert_handoff_invalid(status, &body);
        }
    }
    assert_eq!(successes, 1, "并发双花只应成功一次");
    assert_eq!(failures, 3);

    // 5) 页面落地 `POST /_handoff`：主域名 404、租户 GET 405、失败通用 401 页不回显 code、成功 303。
    for host in [APEX, STUDIO] {
        let (status, _, body) = post_form(port, host, "/_handoff", "code=abc", &[]);
        assert_eq!(
            status, 404,
            "主域名/精确主机 /_handoff 应 404：{host}: {body}"
        );
        assert_eq!(json_body(&body)["code"], "http.not-found");
    }
    let (status, _, body) = get(port, new_alice_tenant, "/_handoff", &[]);
    assert_eq!(status, 405, "租户主机 GET /_handoff 应 405：{body}");
    assert_eq!(json_body(&body)["code"], "http.method-not-allowed");
    // 错误内容类型被拒绝（415），仅接受 form-urlencoded。
    let (status, _, body) = post_json(
        port,
        new_alice_tenant,
        "/_handoff",
        &json!({ "code": "abc" }),
        &[],
    );
    assert_eq!(status, 415, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.content-type");
    // 伪造/空/超长/停用 code：通用 401 错误页、no-store、无 Cookie、不回显 code。
    let long_code = "f".repeat(300);
    let forged_code = "0".repeat(64);
    let mut failure_bodies: Vec<String> = Vec::new();
    for code in [
        forged_code.as_str(),
        "",
        long_code.as_str(),
        dave_code.as_str(),
    ] {
        let (status, head, body) = post_form(
            port,
            new_alice_tenant,
            "/_handoff",
            &format!("code={code}"),
            &[],
        );
        assert_eq!(status, 401, "失败落地应 401 页：{body}");
        assert!(
            header_line(&head, "content-type").contains("text/html"),
            "{head}"
        );
        assert_no_store(&head);
        assert!(
            set_cookie_line(&head).is_empty(),
            "失败落地不得下发会话 Cookie"
        );
        assert!(
            !body.contains(code) || code.is_empty(),
            "错误页不得回显 code：{body}"
        );
        assert!(body.contains("登录未完成"), "通用错误页文案：{body}");
        failure_bodies.push(body);
    }
    for body in &failure_bodies[1..] {
        assert_eq!(body, &failure_bodies[0], "失败页面不得区分具体原因");
    }
    // 成功路径：303 + Location `/` + host-only Set-Cookie + no-store；随后 GET `/` 为 owner 视图。
    let (status, _, body) = issue_handoff(
        port,
        APEX,
        &alice_cookie,
        &alice_csrf,
        json!({ "targetHost": new_alice_tenant }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let landing_code = json_body(&body)["code"].as_str().unwrap().to_string();
    issued_codes.push(landing_code.clone());
    let (status, head, body) = post_form(
        port,
        new_alice_tenant,
        "/_handoff",
        &format!("code={landing_code}"),
        &[],
    );
    assert_eq!(status, 303, "落地成功应 303：{body}");
    assert_eq!(header_line(&head, "location"), "/");
    assert_no_store(&head);
    let landing_cookie_line = set_cookie_line(&head);
    assert!(!landing_cookie_line.is_empty(), "落地成功应签发 Cookie");
    assert!(
        !landing_cookie_line.to_ascii_lowercase().contains("domain="),
        "落地 Cookie 必须 host-only：{landing_cookie_line}"
    );
    let landing_cookie = cookie_from_head(&head);
    let (status, _, body) = get(
        port,
        new_alice_tenant,
        "/",
        &[("Cookie", landing_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("进入工作区"), "落地后应为 owner 视图：{body}");
    assert!(!body.contains("returnToTenant"), "{body}");

    // 6) 租户主机仍只读：`/api/auth/me` 404、其它写请求 405、未开放接口 404。
    let (status, _, body) = get(port, new_alice_tenant, "/api/auth/me", &[]);
    assert_eq!(status, 404, "租户主机 /api/auth/me 仍应 404：{body}");
    assert_eq!(json_body(&body)["code"], "http.not-found");
    let (status, _, body) = get(port, new_alice_tenant, "/api/auth/login", &[]);
    assert_eq!(status, 404, "{body}");
    let (status, _, body) = post_json(port, new_alice_tenant, "/", &json!({}), &[]);
    assert_eq!(status, 405, "{body}");
    assert_eq!(json_body(&body)["code"], "http.method-not-allowed");
    let (status, _, body) = post_json(
        port,
        new_alice_tenant,
        "/api/auth/login",
        &json!({ "username": "alice", "password": ALICE_PASSWORD }),
        &[],
    );
    assert_eq!(status, 405, "租户主机其它写请求（含 /api/*）仍 405：{body}");

    // 7) 维护模式：租户主页与 `POST /_handoff` 均 503；关闭后恢复。
    let (status, _, body) = post_json(
        port,
        APEX,
        "/api/console/maintenance",
        &json!({ "enabled": true, "message": "升级维护中" }),
        &admin_headers,
    );
    assert_eq!(status, 200, "开启维护失败：{body}");
    let (status, head, body) = get(port, new_alice_tenant, "/", &[]);
    assert_eq!(status, 503, "租户主机维护时应 503：{body}");
    assert_no_store(&head);
    let (status, _, body) = post_form(port, new_alice_tenant, "/_handoff", "code=whatever", &[]);
    assert_eq!(status, 503, "维护时 /_handoff 应 503：{body}");
    let (status, _, body) = post_json(
        port,
        APEX,
        "/api/console/maintenance",
        &json!({ "enabled": false, "message": "" }),
        &admin_headers,
    );
    assert_eq!(status, 200, "关闭维护失败：{body}");

    // 8) 审计：auth.handoff.issue/exchange 成功与失败均有记录；detail 仅既有元信息字段，
    // 不含明文 code、不含独立 handle/nextPath 字段。
    let (status, _, body) = get(
        port,
        APEX,
        "/api/console/audit?action=auth.handoff.&limit=200",
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "读取审计失败：{body}");
    let events = json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(!events.is_empty(), "应存在 auth.handoff.* 审计");
    let mut saw_issue_success = false;
    let mut saw_issue_failure = false;
    let mut saw_exchange_success = false;
    let mut saw_exchange_failure = false;
    let mut reasons: Vec<String> = Vec::new();
    for event in &events {
        let action = event["action"].as_str().unwrap_or("");
        let outcome = event["outcome"].as_str().unwrap_or("");
        match (action, outcome) {
            ("auth.handoff.issue", "success") => saw_issue_success = true,
            ("auth.handoff.issue", "failure") => saw_issue_failure = true,
            ("auth.handoff.exchange", "success") => saw_exchange_success = true,
            ("auth.handoff.exchange", "failure") => saw_exchange_failure = true,
            other => panic!("未知 handoff 审计动作/结果：{other:?}：{event}"),
        }
        let detail = event["detail"].as_object().expect("detail object");
        for key in detail.keys() {
            assert!(
                matches!(
                    key.as_str(),
                    "accountId" | "targetHost" | "reason" | "requestId" | "ttlSecs" | "hasNextPath"
                ),
                "审计 detail 只允许既有元信息字段，出现 {key}：{event}"
            );
        }
        assert!(detail.contains_key("targetHost"), "{event}");
        assert!(detail.contains_key("reason"), "{event}");
        assert!(detail.contains_key("requestId"), "{event}");
        reasons.push(detail["reason"].as_str().unwrap_or("").to_string());
        assert!(event.get("nextPath").is_none(), "{event}");
    }
    assert!(
        saw_issue_success && saw_issue_failure && saw_exchange_success && saw_exchange_failure,
        "缺少成功/失败审计：{events:?}"
    );
    for reason in [
        "issued",
        "exchanged",
        "totp-pending",
        "host-mismatch",
        "expired",
        "consumed",
    ] {
        assert!(
            reasons.iter().any(|value| value == reason),
            "缺少审计原因 {reason}: {reasons:?}"
        );
    }
    let events_text = serde_json::to_string(&events).unwrap();
    for code in &issued_codes {
        assert!(
            !events_text.contains(code.as_str()),
            "审计不得包含明文 code：{code}"
        );
    }
    assert!(
        !events_text.contains("evil.test"),
        "审计不得包含非法 next：{events_text}"
    );
    assert!(
        !events_text.contains("/workspace"),
        "审计不得包含 next 路径值：{events_text}"
    );
}
