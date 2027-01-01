//! 切片 ②：主机间登录交接（host-only + 一次性 code）验收（真实 PostgreSQL 17 + 站点进程）。
//!
//! 覆盖：host-only 精确主机登录业务面绑定（不依赖 shared-parent）；A 已登录签发一次性 code →
//! B 兑换并签发 B 主机 host-only 会话（Set-Cookie 无 Domain）；B 绑定业务接口可用且 A 会话仍有效；
//! code 二次使用 / 过期 / 目标主机不符 / 伪造 / 空 code 统一 `auth.handoff-invalid`；DB 只存
//! SHA-256 哈希且消费后标记；审计仅元信息（不含明文 code / next）；未登录 401、缺 CSRF 403、
//! 成员可用、停用账号拒绝、受限会话语义保持、open redirect 拒绝与机会式清理。

mod support;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "handoff_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Handoff-2026";
const MEMBER_USERNAME: &str = "handoff_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Handoff-2026";
const SITE_NAME: &str = "交接站";
const HOST_A: &str = "example.test";
const HOST_B: &str = "studio.example.test";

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

fn host_only_routes() -> String {
    r#"{
      "schema": 1,
      "primaryHost": "example.test",
      "bindings": [
        { "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" },
        { "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" },
        { "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" },
        { "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" },
        { "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio" },
        { "id": "space", "host": "space.example.test", "pathPrefix": "/", "surface": "space" }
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_only_handoff_issue_exchange_security_and_audit() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 host_only_handoff_issue_exchange_security_and_audit：未配置 PostgreSQL 测试环境"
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
        "adminEmail": "handoff_owner@example.com",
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

    // 0) 热加载 host-only 多主机表：主域名业务路径 + studio 精确主机登录业务面（不启用 shared-parent）。
    write_routes(&site, &host_only_routes());
    let (admin_cookie, admin_csrf, admin_set_cookie, _) =
        login(port, HOST_A, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert!(
        !admin_set_cookie.to_ascii_lowercase().contains("domain="),
        "host-only 登录 Cookie 不应带 Domain：{admin_set_cookie}"
    );
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // 创建普通成员（验证成员也可发起与兑换交接）。
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    });
    let (status, _, body) = post_json(
        port,
        HOST_A,
        "/api/platform/admin/accounts",
        &create_member,
        &admin_headers,
    );
    assert_eq!(status, 200, "创建成员失败：{body}");
    let (member_cookie, member_csrf, member_set_cookie, _) =
        login(port, HOST_A, MEMBER_USERNAME, MEMBER_PASSWORD);
    assert!(
        !member_set_cookie.to_ascii_lowercase().contains("domain="),
        "成员登录 Cookie 不应带 Domain：{member_set_cookie}"
    );

    // 1) 未登录发起 401、缺 CSRF 403、非允许 Origin 403（Host/Origin 守卫）。
    let (status, _, body) = post_json(
        port,
        HOST_A,
        "/api/auth/handoff",
        &json!({ "targetHost": HOST_B }),
        &[],
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");
    let (status, _, body) = post_json(
        port,
        HOST_A,
        "/api/auth/handoff",
        &json!({ "targetHost": HOST_B }),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = post_json(
        port,
        HOST_A,
        "/api/auth/handoff/exchange",
        &json!({ "code": "x" }),
        &[("Origin", "https://evil.test")],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.origin");

    // 2) 目标主机与 nextPath 非法输入统一 JSON {code,error}。
    for (case, expected_code) in [
        (json!({ "targetHost": HOST_A }), "auth.handoff-target"),
        (json!({ "targetHost": "other.test" }), "auth.handoff-target"),
        (
            json!({ "targetHost": "https://studio.example.test" }),
            "auth.handoff-target",
        ),
        (
            json!({ "targetHost": "studio.example.test/path" }),
            "auth.handoff-target",
        ),
        (json!({ "targetHost": "" }), "auth.handoff-target"),
        (
            json!({ "targetHost": HOST_B, "nextPath": "//evil.test" }),
            "auth.handoff-next",
        ),
        (
            json!({ "targetHost": HOST_B, "nextPath": "https://evil.test" }),
            "auth.handoff-next",
        ),
        (
            json!({ "targetHost": HOST_B, "nextPath": "/\\evil.test" }),
            "auth.handoff-next",
        ),
        (
            json!({ "targetHost": HOST_B, "nextPath": "/workspace?x=1" }),
            "auth.handoff-next",
        ),
        (
            json!({ "targetHost": HOST_B, "nextPath": "/admin" }),
            "auth.handoff-next",
        ),
        (
            json!({ "targetHost": HOST_B, "nextPath": "/workspace\n" }),
            "auth.handoff-next",
        ),
    ] {
        let (status, head, body) =
            issue_handoff(port, HOST_A, &admin_cookie, &admin_csrf, case).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], expected_code, "{body}");
        assert_no_store(&head);
    }
    // 非法请求体（未知字段 / 缺字段）同样统一 JSON。
    let (status, _, body) = post_json(
        port,
        HOST_A,
        "/api/auth/handoff",
        &json!({ "targetHost": HOST_B, "unknown": true }),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.validation");

    // 3) 管理员在 A 发起 → 目标大写主机规范化 → 返回一次性 code（不落明文）+ no-store。
    let (status, head, body) = issue_handoff(
        port,
        HOST_A,
        &admin_cookie,
        &admin_csrf,
        json!({ "targetHost": "Studio.Example.Test", "nextPath": "/studio" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_no_store(&head);
    let issued = json_body(&body);
    let admin_code = issued["code"].as_str().unwrap().to_string();
    assert_eq!(
        admin_code.len(),
        64,
        "一次性 code 应为高熵 64 hex：{issued}"
    );
    assert!(
        admin_code.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{issued}"
    );
    assert_eq!(issued["targetHost"], HOST_B);
    assert_eq!(issued["nextPath"], "/studio");
    let ttl = issued["expiresInSec"].as_u64().unwrap();
    assert!((60..=120).contains(&ttl), "TTL 应在 60–120s：{issued}");
    assert!(
        set_cookie_line(&head).is_empty(),
        "签发接口不应下发会话 Cookie"
    );
    // DB 只存 SHA-256 哈希，绑定账号/目标主机/next/过期时间，未消费。
    let client = connect_db(db.app_url()).await;
    let row = client
        .query_one(
            "SELECT code_hash, account_id, target_host, next_path, consumed_at IS NULL,
                    expires_at > now()
             FROM hivepost_platform.auth_handoff_codes
             WHERE target_host = $1",
            &[&HOST_B],
        )
        .await
        .expect("应落库一条 handoff code");
    let code_hash: String = row.get(0);
    let account_id: String = row.get(1);
    let stored_target: String = row.get(2);
    let stored_next: Option<String> = row.get(3);
    let unconsumed: bool = row.get(4);
    let unexpired: bool = row.get(5);
    assert_eq!(code_hash, sha256_hex(&admin_code));
    assert_ne!(code_hash, admin_code);
    assert_eq!(code_hash.len(), 64);
    assert_eq!(stored_target, HOST_B);
    assert_eq!(stored_next.as_deref(), Some("/studio"));
    assert!(unconsumed && unexpired);

    // 4) 在 B 兑换：Host/Origin 守卫通过，签发 B 主机 host-only 会话（Set-Cookie 无 Domain）。
    let (status, head, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": admin_code }),
        &[("Origin", "http://studio.example.test")],
    );
    assert_eq!(status, 200, "兑换失败：{body}");
    assert_no_store(&head);
    let set_cookie = set_cookie_line(&head);
    assert!(!set_cookie.is_empty(), "兑换成功应下发会话 Cookie");
    assert!(
        !set_cookie.to_ascii_lowercase().contains("domain="),
        "handoff 兑换必须下发明文无 Domain 的 host-only Cookie：{set_cookie}"
    );
    assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
    assert!(set_cookie.contains("SameSite=Strict"), "{set_cookie}");
    let b_cookie = cookie_from_head(&head);
    let exchanged = json_body(&body);
    assert_eq!(exchanged["authenticated"], true);
    assert_eq!(exchanged["redirectTo"], "/studio");
    assert_eq!(exchanged["user"]["username"], ADMIN_USERNAME);
    assert!(exchanged["csrfToken"]
        .as_str()
        .is_some_and(|v| !v.is_empty()));
    assert_eq!(exchanged["passwordChangeRequired"], false);

    // 消费后标记 consumed_at；B 上绑定的业务接口（studio）可用；A 会话仍有效。
    let consumed_flag: bool = client
        .query_one(
            "SELECT consumed_at IS NOT NULL FROM hivepost_platform.auth_handoff_codes WHERE code_hash = $1",
            &[&code_hash],
        )
        .await
        .unwrap()
        .get(0);
    assert!(consumed_flag, "兑换后应标记 consumed_at");
    let (status, _, body) = get(
        port,
        HOST_B,
        "/api/studio/content",
        &[("Cookie", b_cookie.as_str())],
    );
    assert_eq!(status, 200, "B 主机绑定业务接口应可用：{body}");
    let (status, _, body) = get(
        port,
        HOST_B,
        "/api/auth/me",
        &[("Cookie", b_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["authenticated"], true);
    let (status, _, body) = get(
        port,
        HOST_A,
        "/api/auth/me",
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "A 主机会话应保持有效：{body}");
    assert_eq!(json_body(&body)["authenticated"], true);

    // 5) 二次使用同一 code 失败（无 Set-Cookie），且仍统一 auth.handoff-invalid。
    let (status, head, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": admin_code }),
        &[],
    );
    assert_handoff_invalid(status, &body);
    assert!(set_cookie_line(&head).is_empty(), "失败兑换不得下发 Cookie");

    // 6) 成员也可发起 → 在 B 兑换并使用 B 上业务接口。
    let (status, _, body) = issue_handoff(
        port,
        HOST_A,
        &member_cookie,
        &member_csrf,
        json!({ "targetHost": HOST_B }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let member_code = json_body(&body)["code"].as_str().unwrap().to_string();
    let (status, head, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": member_code }),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    let member_b_cookie = cookie_from_head(&head);
    assert!(
        !set_cookie_line(&head)
            .to_ascii_lowercase()
            .contains("domain="),
        "成员交接 Cookie 也不带 Domain"
    );
    assert_eq!(json_body(&body)["user"]["username"], MEMBER_USERNAME);
    let (status, _, body) = get(
        port,
        HOST_B,
        "/api/studio/content",
        &[("Cookie", member_b_cookie.as_str())],
    );
    assert_eq!(status, 200, "成员在 B 的业务接口应可用：{body}");

    // 7) 目标主机不符：在 A 兑换（目标应为 B）失败且不消费；随后在 B 兑换仍成功。
    let (status, _, body) = issue_handoff(
        port,
        HOST_A,
        &admin_cookie,
        &admin_csrf,
        json!({ "targetHost": HOST_B, "nextPath": "/studio" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let mismatch_code = json_body(&body)["code"].as_str().unwrap().to_string();
    let mismatch_hash = sha256_hex(&mismatch_code);
    let (status, _, body) = post_json(
        port,
        HOST_A,
        "/api/auth/handoff/exchange",
        &json!({ "code": mismatch_code }),
        &[],
    );
    assert_handoff_invalid(status, &body);
    let still_unconsumed: bool = client
        .query_one(
            "SELECT consumed_at IS NULL FROM hivepost_platform.auth_handoff_codes WHERE code_hash = $1",
            &[&mismatch_hash],
        )
        .await
        .unwrap()
        .get(0);
    assert!(still_unconsumed, "主机不符不应消费 code");
    let (status, _, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": mismatch_code }),
        &[],
    );
    assert_eq!(status, 200, "改在目标主机兑换应成功：{body}");

    // 8) 过期 code 失败（DB 时间回拨模拟），且兑换接口带 nextPath 时同样拒绝 open redirect。
    let (status, _, body) = issue_handoff(
        port,
        HOST_A,
        &admin_cookie,
        &admin_csrf,
        json!({ "targetHost": HOST_B }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let expired_code = json_body(&body)["code"].as_str().unwrap().to_string();
    let expired_hash = sha256_hex(&expired_code);
    client
        .execute(
            "UPDATE hivepost_platform.auth_handoff_codes
             SET expires_at = now() - interval '1 second', created_at = now() - interval '1 hour'
             WHERE code_hash = $1",
            &[&expired_hash],
        )
        .await
        .unwrap();
    let (status, head, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": expired_code }),
        &[],
    );
    assert_handoff_invalid(status, &body);
    assert!(set_cookie_line(&head).is_empty());
    // 兑换请求体里的 nextPath 同样只能命中白名单（open redirect 拒绝且不消费 code）。
    let (status, _, body) = issue_handoff(
        port,
        HOST_A,
        &admin_cookie,
        &admin_csrf,
        json!({ "targetHost": HOST_B }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let redirect_code = json_body(&body)["code"].as_str().unwrap().to_string();
    for bad_next in ["//evil.test", "https://evil.test", "/\\evil.test"] {
        let (status, _, body) = post_json(
            port,
            HOST_B,
            "/api/auth/handoff/exchange",
            &json!({ "code": redirect_code, "nextPath": bad_next }),
            &[],
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], "auth.handoff-next", "{body}");
    }
    let (status, _, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": redirect_code, "nextPath": "/workspace" }),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["redirectTo"], "/workspace");

    // 9) 伪造 / 空 / 缺失 code 全部失败，统一 JSON。
    let forged = "0".repeat(64);
    let (status, _, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": forged }),
        &[],
    );
    assert_handoff_invalid(status, &body);
    for empty in ["", "   "] {
        let (status, _, body) = post_json(
            port,
            HOST_B,
            "/api/auth/handoff/exchange",
            &json!({ "code": empty }),
            &[],
        );
        assert_handoff_invalid(status, &body);
    }
    let (status, _, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "unknown": "x" }),
        &[],
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.validation");

    // 10) 停用账号后兑换拒绝（无会话 Cookie），且 code 已消费。
    let (status, _, body) = issue_handoff(
        port,
        HOST_A,
        &member_cookie,
        &member_csrf,
        json!({ "targetHost": HOST_B }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let disabled_code = json_body(&body)["code"].as_str().unwrap().to_string();
    let disabled_hash = sha256_hex(&disabled_code);
    let (status, _, body) = post_json(
        port,
        HOST_A,
        &format!("/api/platform/admin/accounts/{MEMBER_USERNAME}/disabled"),
        &json!({ "disabled": true }),
        &admin_headers,
    );
    assert_eq!(status, 200, "停用账号失败：{body}");
    let (status, head, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": disabled_code }),
        &[],
    );
    assert_handoff_invalid(status, &body);
    assert!(set_cookie_line(&head).is_empty(), "停用账号不得签发会话");
    let consumed_flag: bool = client
        .query_one(
            "SELECT consumed_at IS NOT NULL FROM hivepost_platform.auth_handoff_codes WHERE code_hash = $1",
            &[&disabled_hash],
        )
        .await
        .unwrap()
        .get(0);
    assert!(consumed_flag, "停用账号兑换失败也应消费 code");

    // 11) 受限会话语义保持：原主机签发的 code 兑换后仍保留强制改密受限状态。
    let (status, _, body) = issue_handoff(
        port,
        HOST_A,
        &admin_cookie,
        &admin_csrf,
        json!({ "targetHost": HOST_B, "nextPath": "/studio" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let restricted_code = json_body(&body)["code"].as_str().unwrap().to_string();
    client
        .execute(
            "UPDATE hivepost_platform.accounts SET password_policy_version = 0 WHERE id = $1",
            &[&account_id],
        )
        .await
        .unwrap();
    let (status, head, body) = post_json(
        port,
        HOST_B,
        "/api/auth/handoff/exchange",
        &json!({ "code": restricted_code }),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    let restricted = json_body(&body);
    assert_eq!(restricted["passwordChangeRequired"], true, "{restricted}");
    let restricted_cookie = cookie_from_head(&head);
    let (status, _, body) = get(
        port,
        HOST_B,
        "/api/studio/content",
        &[("Cookie", restricted_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.password-change-required");
    client
        .execute(
            "UPDATE hivepost_platform.accounts SET password_policy_version = 1 WHERE id = $1",
            &[&account_id],
        )
        .await
        .unwrap();

    // 12) 审计：auth.handoff.issue / auth.handoff.exchange 成功与失败均有记录，仅元信息，
    // 不落明文 code 或 next 路径；issue 记录 TTL。
    let (status, _, body) = get(
        port,
        HOST_A,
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
            ("auth.handoff.issue", "success") => {
                saw_issue_success = true;
                assert_eq!(event["detail"]["ttlSecs"], 90);
            }
            ("auth.handoff.issue", "failure") => saw_issue_failure = true,
            ("auth.handoff.exchange", "success") => saw_exchange_success = true,
            ("auth.handoff.exchange", "failure") => saw_exchange_failure = true,
            other => panic!("未知 handoff 审计动作/结果：{other:?}：{event}"),
        }
        assert!(event["detail"].get("targetHost").is_some(), "{event}");
        assert!(event["detail"].get("reason").is_some(), "{event}");
        assert!(event["detail"].get("requestId").is_some(), "{event}");
        assert!(event["detail"].get("accountId").is_some(), "{event}");
        assert!(
            event["detail"].get("nextPath").is_none(),
            "审计不得记录 nextPath 值：{event}"
        );
        reasons.push(event["detail"]["reason"].as_str().unwrap_or("").to_string());
    }
    assert!(
        saw_issue_success && saw_issue_failure && saw_exchange_success && saw_exchange_failure,
        "缺少成功/失败审计：{events:?}"
    );
    for reason in [
        "issued",
        "exchanged",
        "expired",
        "consumed",
        "host-mismatch",
        "not-found",
        "empty-code",
        "account-disabled",
    ] {
        assert!(
            reasons.iter().any(|value| value == reason),
            "缺少失败/成功原因 {reason}: {reasons:?}"
        );
    }
    let events_text = serde_json::to_string(&events).unwrap();
    for secret in [
        &admin_code,
        &member_code,
        &mismatch_code,
        &expired_code,
        &redirect_code,
        &disabled_code,
        &restricted_code,
    ] {
        assert!(
            !events_text.contains(secret.as_str()),
            "审计不得包含明文 code：{secret}"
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

    // 13) 机会式清理：超过保留期的旧记录在下次签发时被清理。
    let stale_hash = "a".repeat(64);
    client
        .execute(
            "INSERT INTO hivepost_platform.auth_handoff_codes
             (code_hash, account_id, target_host, expires_at, created_at)
             VALUES ($1, $2, $3, now() - interval '2 days', now() - interval '3 days')",
            &[&stale_hash, &account_id, &HOST_B],
        )
        .await
        .unwrap();
    let (status, _, body) = issue_handoff(
        port,
        HOST_A,
        &admin_cookie,
        &admin_csrf,
        json!({ "targetHost": HOST_B }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let stale_gone: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.auth_handoff_codes WHERE code_hash = $1",
            &[&stale_hash],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stale_gone, 0, "机会式清理应删除超期旧记录");

    // 14) 数据库 schema 为 v17，且表中所有 code_hash 均为 64 位 hex（绝无明文）。
    let schema_version: i32 = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0)::int FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(schema_version, 17);
    let hashes: Vec<String> = client
        .query(
            "SELECT code_hash FROM hivepost_platform.auth_handoff_codes",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert!(!hashes.is_empty());
    for hash in &hashes {
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!hash.contains(&admin_code));
    }
}
