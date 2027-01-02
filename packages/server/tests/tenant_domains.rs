//! 切片 ⑤：租户自定义域申请单（DNS TXT 所有权验证 + 实例管理员审批 → 写入 `config/routes.json`）。
//!
//! 覆盖：schema v17 与 `tenant_domain_requests` 不进备份；成员 API 鉴权/CSRF；创建申请（host 规范化、
//! token 只回显一次、库中只存 SHA-256 哈希、列表不回显）；host 校验矩阵；配额/冲突；真实本地 UDP
//! 假 DNS 应答器下的 TXT 验证（匹配/不匹配/无记录/多段拼接/引号/畸形应答/超时/重复幂等/限流）；
//! 管理员审批（写入 routes.json + 热加载后自定义域只读租户行为与 canonical/feed）；审批前置条件
//! （env-conflict / not-configured / primary-required / handle-invalid / host-conflict）；拒绝与取消；
//! 并发审批只成功一次；审计仅元信息且无 token。

mod support;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "domain_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Domain-2026";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Domain-2026";
const SITE_NAME: &str = "自定义域站";
const APEX: &str = "example.test";

fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    hex::encode(digest)
}

// -------------------- 测试用本地 UDP DNS 应答器 --------------------

#[derive(Default)]
struct FakeDnsState {
    /// 记录名（小写无尾点）→ TXT 记录列表；每条记录 = 字符字符串分片。
    records: HashMap<String, Vec<Vec<Vec<u8>>>>,
    drop_names: HashSet<String>,
    garbage: bool,
}

struct FakeDns {
    addr: SocketAddr,
    state: Arc<Mutex<FakeDnsState>>,
    stop: Arc<AtomicBool>,
}

impl FakeDns {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind fake dns");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let state = Arc::new(Mutex::new(FakeDnsState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let state_clone = state.clone();
        let stop_clone = stop.clone();
        thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            loop {
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                let Ok((len, peer)) = socket.recv_from(&mut buffer) else {
                    continue;
                };
                let response = {
                    let guard = state_clone.lock().unwrap();
                    build_dns_response(&buffer[..len], &guard)
                };
                if let Some(response) = response {
                    let _ = socket.send_to(&response, peer);
                }
            }
        });
        Self { addr, state, stop }
    }

    fn resolver_env(&self) -> String {
        self.addr.to_string()
    }

    fn set_txt(&self, name: &str, value: &str) {
        let key = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let bytes = value.as_bytes();
        let mut chunks = Vec::new();
        if bytes.len() > 1 {
            let split = bytes.len() / 2;
            chunks.push(bytes[..split].to_vec());
            chunks.push(bytes[split..].to_vec());
        } else {
            chunks.push(bytes.to_vec());
        }
        self.state
            .lock()
            .unwrap()
            .records
            .entry(key)
            .or_default()
            .push(chunks);
    }

    fn clear_txt(&self, name: &str) {
        let key = name.trim().trim_end_matches('.').to_ascii_lowercase();
        self.state.lock().unwrap().records.remove(&key);
    }

    fn set_garbage(&self, on: bool) {
        self.state.lock().unwrap().garbage = on;
    }

    fn drop_name(&self, name: &str, on: bool) {
        let key = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut guard = self.state.lock().unwrap();
        if on {
            guard.drop_names.insert(key);
        } else {
            guard.drop_names.remove(&key);
        }
    }
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn parse_dns_question(query: &[u8]) -> Option<(String, usize)> {
    if query.len() < 12 {
        return None;
    }
    let mut index = 12;
    let mut labels = Vec::new();
    loop {
        let len = *query.get(index)? as usize;
        index += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || index + len > query.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&query[index..index + len]).to_ascii_lowercase());
        index += len;
    }
    if index + 4 > query.len() {
        return None;
    }
    index += 4;
    Some((labels.join("."), index))
}

fn build_dns_response(query: &[u8], state: &FakeDnsState) -> Option<Vec<u8>> {
    if state.garbage {
        return Some(vec![0x00, 0x01, 0x02, 0x03]);
    }
    if query.len() < 12 {
        return None;
    }
    let (name, question_end) = parse_dns_question(query)?;
    if state.drop_names.contains(&name) {
        return None;
    }
    let qtype = u16::from_be_bytes([query[question_end - 4], query[question_end - 3]]);
    let answers = if qtype == 16 {
        state.records.get(&name).cloned().unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut response = Vec::new();
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&0x8180u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&query[12..question_end]);
    for chunks in answers {
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&16u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        let data_len: usize = chunks.iter().map(|chunk| 1 + chunk.len()).sum();
        response.extend_from_slice(&(data_len as u16).to_be_bytes());
        for chunk in chunks {
            response.push(chunk.len() as u8);
            response.extend_from_slice(&chunk);
        }
    }
    Some(response)
}

// -------------------- 站点/HTTP 辅助 --------------------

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

fn spawn_site_env(site: &Path, envs: &[(&str, &str)], port: Option<u16>) -> (ServerGuard, u16) {
    let port = port.unwrap_or_else(free_port);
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
        .env_remove("HIVEPOST_COOKIE_SECURE")
        .env_remove("HIVEPOST_DNS_RESOLVER");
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

fn login(port: u16, host: &str, username: &str, password: &str) -> (String, String) {
    let payload = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = request(port, host, "POST", "/api/auth/login", Some(&payload), &[]);
    assert_eq!(status, 200, "登录失败（{username}@{host}）：{body}");
    let set_cookie = header_line(&head, "set-cookie");
    let cookie = set_cookie.split(';').next().unwrap_or("").to_string();
    let parsed = json_body(&body);
    let csrf = parsed["csrfToken"].as_str().unwrap().to_string();
    (cookie, csrf)
}

fn install_site(port: u16, db: &TestDatabase, admin_username: &str, admin_password: &str) {
    let loopback = format!("127.0.0.1:{port}");
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": SITE_NAME,
        "adminUsername": admin_username,
        "adminEmail": "domain_owner@example.com",
        "adminPassword": admin_password,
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

fn main_routes() -> String {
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

/// `main_routes()` 的绑定 + 额外租户绑定（用于健康检查/同步 handle 测试）。
fn routes_with_tenant_bindings(extra_bindings: &[&str]) -> String {
    let mut bindings = vec![
        r#"{ "id": "site", "host": "example.test", "pathPrefix": "/", "surface": "public-site" }"#,
        r#"{ "id": "space", "host": "example.test", "pathPrefix": "/space", "surface": "space" }"#,
        r#"{ "id": "studio", "host": "studio.example.test", "pathPrefix": "/", "surface": "studio" }"#,
        r#"{ "id": "account", "host": "example.test", "pathPrefix": "/account", "surface": "account" }"#,
        r#"{ "id": "workspace", "host": "example.test", "pathPrefix": "/workspace", "surface": "workspace" }"#,
        r#"{ "id": "console", "host": "example.test", "pathPrefix": "/console", "surface": "console" }"#,
        r#"{ "id": "tenants", "host": "*.example.test", "pathPrefix": "/", "surface": "space" }"#,
    ];
    bindings.extend_from_slice(extra_bindings);
    format!(
        "{{\n  \"schema\": 1,\n  \"primaryHost\": \"example.test\",\n  \"bindings\": [\n    {}\n  ]\n}}",
        bindings.join(",\n    ")
    )
}

fn health_check<'a>(health: &'a Value, id: &str) -> &'a Value {
    health["checks"]
        .as_array()
        .unwrap_or_else(|| panic!("健康响应缺少 checks：{health}"))
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("缺少健康检查项 {id}：{health}"))
}

fn write_routes(site: &Path, raw: &str) {
    thread::sleep(Duration::from_millis(20));
    fs::write(site.join("config").join("routes.json"), raw).unwrap();
}

fn create_member(port: u16, admin: &(String, String), username: &str, password: &str) {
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
        &[
            ("Cookie", admin.0.as_str()),
            ("X-Hivepost-CSRF", admin.1.as_str()),
        ],
    );
    assert_eq!(status, 200, "创建成员 {username} 失败：{body}");
}

fn member_post(
    port: u16,
    host: &str,
    path: &str,
    body: &Value,
    session: &(String, String),
) -> (u16, String, String) {
    post_json(
        port,
        host,
        path,
        body,
        &[
            ("Cookie", session.0.as_str()),
            ("X-Hivepost-CSRF", session.1.as_str()),
        ],
    )
}

fn admin_post(
    port: u16,
    path: &str,
    body: &Value,
    admin: &(String, String),
) -> (u16, String, String) {
    post_json(
        port,
        APEX,
        path,
        body,
        &[
            ("Cookie", admin.0.as_str()),
            ("X-Hivepost-CSRF", admin.1.as_str()),
        ],
    )
}

fn admin_get(port: u16, path: &str, admin: &(String, String)) -> (u16, String, String) {
    get(port, APEX, path, &[("Cookie", admin.0.as_str())])
}

fn create_domain_request(
    port: u16,
    session: &(String, String),
    host: &str,
) -> (u16, String, String) {
    member_post(
        port,
        APEX,
        "/api/account/domain-requests",
        &json!({ "host": host }),
        session,
    )
}

fn verify_request(port: u16, session: &(String, String), id: &str) -> (u16, String, String) {
    member_post(
        port,
        APEX,
        &format!("/api/account/domain-requests/{id}/verify"),
        &json!({}),
        session,
    )
}

fn assert_no_store(head: &str) {
    let cache = header_line(head, "cache-control");
    assert!(
        cache.to_ascii_lowercase().contains("no-store"),
        "响应必须 no-store：{head}"
    );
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

// -------------------- 测试 1：完整生命周期 + DNS 验证 + 审批 + 热加载生效 + 审计 --------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_domain_request_lifecycle_dns_approval_and_custom_host_routing() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 custom_domain_request_lifecycle_dns_approval_and_custom_host_routing：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let dns = FakeDns::start();
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let resolver_env = dns.resolver_env();
    let (_guard, port) = spawn_site_env(&site, &[("HIVEPOST_DNS_RESOLVER", &resolver_env)], None);
    install_site(port, &db, ADMIN_USERNAME, ADMIN_PASSWORD);
    write_routes(&site, &main_routes());
    let admin = login(port, APEX, ADMIN_USERNAME, ADMIN_PASSWORD);
    create_member(port, &admin, "alice", MEMBER_PASSWORD);
    let alice = login(port, APEX, "alice", MEMBER_PASSWORD);
    let client = connect_db(db.app_url()).await;

    // 1) 鉴权与 CSRF：未登录 401、缺 CSRF 403。
    let (status, _, body) = get(port, APEX, "/api/account/domain-requests", &[]);
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");
    let (status, _, body) = post_json(
        port,
        APEX,
        "/api/account/domain-requests",
        &json!({ "host": "shop.example.com" }),
        &[("Cookie", alice.0.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");

    // 2) 创建申请：host 规范化、成功仅本次返回 dnsRecord token，库中只存 SHA-256 哈希。
    let (status, head, body) = create_domain_request(port, &alice, "SHOP.Example.COM");
    assert_eq!(status, 201, "创建申请失败：{body}");
    assert_no_store(&head);
    let created = json_body(&body);
    assert_eq!(created["request"]["host"], "shop.example.com", "{created}");
    assert_eq!(created["request"]["status"], "pending", "{created}");
    assert_eq!(created["request"]["handle"], "alice", "{created}");
    let request_id = created["request"]["id"].as_str().unwrap().to_string();
    assert!((1..=64).contains(&request_id.len()));
    assert_eq!(created["dnsRecord"]["type"], "TXT");
    assert_eq!(created["dnsRecord"]["name"], "_hivepost.shop.example.com");
    let token = created["dnsRecord"]["value"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let row = client
        .query_one(
            "SELECT token_hash, handle, host, status, verified_at IS NULL
             FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
            &[&request_id],
        )
        .await
        .expect("申请应落库");
    let token_hash: String = row.get(0);
    let stored_handle: String = row.get(1);
    let stored_host: String = row.get(2);
    let stored_status: String = row.get(3);
    let unverified: bool = row.get(4);
    assert_eq!(token_hash, sha256_hex(&token));
    assert_ne!(token_hash, token);
    assert_eq!(token_hash.len(), 64);
    assert_eq!(stored_handle, "alice");
    assert_eq!(stored_host, "shop.example.com");
    assert_eq!(stored_status, "pending");
    assert!(unverified);

    // 列表响应不回显 token / token_hash。
    let (status, _, body) = get(
        port,
        APEX,
        "/api/account/domain-requests",
        &[("Cookie", alice.0.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(&token), "列表不得回显 token：{body}");
    assert!(
        !body.contains(&token_hash),
        "列表不得回显 token_hash：{body}"
    );
    let listed = json_body(&body);
    let item = listed["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == request_id)
        .expect("列表应包含申请");
    assert_eq!(item["host"], "shop.example.com");
    assert_eq!(item["record"]["name"], "_hivepost.shop.example.com");
    assert!(item
        .get("record")
        .and_then(|record| record.get("value"))
        .is_none());

    // 3) DNS TXT 未配置 → 409 verify-pending 且仍 pending；配置为多段拼接 + 引号包裹 → verified。
    let (status, _, body) = verify_request(port, &alice, &request_id);
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.verify-pending");
    let still_pending: String = client
        .query_one(
            "SELECT status FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(still_pending, "pending");
    dns.set_txt("_hivepost.shop.example.com", &format!("\"{token}\""));
    let (status, head, body) = verify_request(port, &alice, &request_id);
    assert_eq!(status, 200, "DNS TXT 匹配应 verified：{body}");
    assert_no_store(&head);
    assert!(!body.contains(&token), "验证响应不得回显 token：{body}");
    let verified = json_body(&body);
    assert_eq!(verified["request"]["status"], "verified", "{verified}");
    assert!(verified["request"]["verifiedAtMs"].is_number());
    let (db_status, verified_at_set): (String, bool) = {
        let row = client
            .query_one(
                "SELECT status, verified_at IS NOT NULL FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
                &[&request_id],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(db_status, "verified");
    assert!(verified_at_set);
    // 重复 verify 幂等返回 verified。
    let (status, _, body) = verify_request(port, &alice, &request_id);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["request"]["status"], "verified");

    // 4) 管理员列表（含 username，无 token/hash）；普通成员访问 403。
    let (status, _, body) = get(
        port,
        APEX,
        "/api/console/routing/domain-requests",
        &[("Cookie", alice.0.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = admin_get(port, "/api/console/routing/domain-requests", &admin);
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(&token));
    assert!(!body.contains(&token_hash));
    let admin_list = json_body(&body);
    let admin_item = admin_list["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == request_id)
        .expect("管理员列表应包含 verified 申请");
    assert_eq!(admin_item["host"], "shop.example.com");
    assert_eq!(admin_item["handle"], "alice");
    assert_eq!(admin_item["username"], "alice");
    assert_eq!(admin_item["status"], "verified");
    assert!(admin_item["accountId"].as_str().is_some());

    // 5) 管理员批准：pending 不能批准（用第二个申请验证）；verified 批准写入 routes.json 并热加载。
    let (status, _, body) = create_domain_request(port, &alice, "blog.example.com");
    assert_eq!(status, 201, "{body}");
    let blog = json_body(&body);
    let blog_id = blog["request"]["id"].as_str().unwrap().to_string();
    let (status, _, body) = admin_post(
        port,
        &format!("/api/console/routing/domain-requests/{blog_id}/approve"),
        &json!({}),
        &admin,
    );
    assert_eq!(status, 409, "pending 申请不能批准：{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.not-verified");

    let (status, head, body) = admin_post(
        port,
        &format!("/api/console/routing/domain-requests/{request_id}/approve"),
        &json!({}),
        &admin,
    );
    assert_eq!(status, 200, "批准失败：{body}");
    assert_no_store(&head);
    assert!(!body.contains(&token));
    let approved = json_body(&body);
    assert_eq!(approved["request"]["status"], "approved", "{approved}");
    assert_eq!(approved["bindingId"], format!("tenant-domain-{request_id}"));
    let routes_text = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    let routes_json: Value = serde_json::from_str(&routes_text).unwrap();
    let binding = routes_json["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|binding| binding["host"] == "shop.example.com")
        .expect("routes.json 应出现自定义域精确绑定");
    assert_eq!(binding["id"], format!("tenant-domain-{request_id}"));
    assert_eq!(binding["pathPrefix"], "/");
    assert_eq!(binding["surface"], "space");
    assert_eq!(binding["canonical"], true);
    assert_eq!(binding["handle"], "alice");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(site.join("config").join("routes.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "routes.json 权限应为 0600");
    }
    let approved_row: (String, bool, Option<String>) = {
        let row = client
            .query_one(
                "SELECT status, decided_at IS NOT NULL, decided_by FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
                &[&request_id],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(approved_row.0, "approved");
    assert!(approved_row.1);
    assert!(approved_row.2.is_some());

    // 6) 热加载后自定义域主机按租户只读空间主机工作。
    let (status, _, body) = get(port, "shop.example.com", "/", &[]);
    assert_eq!(status, 200, "自定义域主页失败：{body}");
    assert!(
        body.contains("<link rel=\"canonical\" href=\"http://shop.example.com/\">"),
        "{body}"
    );
    assert!(body.contains("@alice"), "{body}");
    let (status, _, body) = get(port, "shop.example.com", "/feed.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<link>http://shop.example.com/</link>"),
        "{body}"
    );
    let (status, _, body) = post_json(port, "shop.example.com", "/", &json!({}), &[]);
    assert_eq!(status, 405, "{body}");
    assert_eq!(json_body(&body)["code"], "http.method-not-allowed");
    let (status, _, body) = get(port, "shop.example.com", "/api/auth/me", &[]);
    assert_eq!(status, 404, "{body}");
    let (status, head, _) = get(port, APEX, "/space/alice", &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "http://shop.example.com/");
    let (status, _, body) = get(port, APEX, "/sitemap.xml", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<loc>http://shop.example.com/</loc>"),
        "{body}"
    );

    // 7) 拒绝流程：reason 去控制字符落库；已拒绝不可取消；同一 host 拒绝后可重新申请；pending 可删除。
    let (status, _, body) = admin_post(
        port,
        &format!("/api/console/routing/domain-requests/{blog_id}/reject"),
        &json!({ "reason": "x".repeat(501) }),
        &admin,
    );
    assert_eq!(status, 400, "超长拒绝原因应 400：{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.reason");
    let (status, _, body) = admin_post(
        port,
        &format!("/api/console/routing/domain-requests/{blog_id}/reject"),
        &json!({ "reason": "材料不完整\n" }),
        &admin,
    );
    assert_eq!(status, 200, "拒绝失败：{body}");
    let rejected = json_body(&body);
    assert_eq!(rejected["request"]["status"], "rejected");
    assert_eq!(rejected["request"]["decisionReason"], "材料不完整");
    let (status, _, body) = request(
        port,
        APEX,
        "DELETE",
        &format!("/api/account/domain-requests/{blog_id}"),
        None,
        &[
            ("Cookie", alice.0.as_str()),
            ("X-Hivepost-CSRF", alice.1.as_str()),
        ],
    );
    assert_eq!(status, 409, "已拒绝不可取消：{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.not-cancellable");
    let (status, _, body) = create_domain_request(port, &alice, "blog.example.com");
    assert_eq!(status, 201, "拒绝后同 host 可重新申请：{body}");
    let blog2_id = json_body(&body)["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(blog2_id, blog_id);
    let (status, _, body) = request(
        port,
        APEX,
        "DELETE",
        &format!("/api/account/domain-requests/{blog2_id}"),
        None,
        &[
            ("Cookie", alice.0.as_str()),
            ("X-Hivepost-CSRF", alice.1.as_str()),
        ],
    );
    assert_eq!(status, 200, "删除 pending 失败：{body}");
    let gone: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
            &[&blog2_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(gone, 0);
    let (status, _, body) = request(
        port,
        APEX,
        "DELETE",
        &format!("/api/account/domain-requests/{request_id}"),
        None,
        &[
            ("Cookie", alice.0.as_str()),
            ("X-Hivepost-CSRF", alice.1.as_str()),
        ],
    );
    assert_eq!(status, 409, "已批准不可取消：{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.not-cancellable");

    // 7.1) 管理员列表默认仅非终态；?status=all 包含已批准/已拒绝。
    let (status, _, body) = admin_get(port, "/api/console/routing/domain-requests", &admin);
    assert_eq!(status, 200, "{body}");
    let active_list = json_body(&body);
    assert!(
        !active_list["requests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == request_id || item["id"] == blog_id),
        "默认列表不应包含终态申请：{active_list}"
    );
    let (status, _, body) = admin_get(
        port,
        "/api/console/routing/domain-requests?status=all",
        &admin,
    );
    assert_eq!(status, 200, "{body}");
    let all_list = json_body(&body);
    let all_requests = all_list["requests"].as_array().unwrap();
    assert!(all_requests
        .iter()
        .any(|item| item["id"] == request_id && item["status"] == "approved"));
    assert!(all_requests
        .iter()
        .any(|item| item["id"] == blog_id && item["status"] == "rejected"));
    let (status, _, body) = admin_get(
        port,
        "/api/console/routing/domain-requests?status=unknown",
        &admin,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.query");

    // 8) 审计：tenant.domain.* 成功/失败元信息，绝不包含 token / token_hash。
    let (status, _, body) = admin_get(
        port,
        "/api/console/audit?action=tenant.domain.&limit=200",
        &admin,
    );
    assert_eq!(status, 200, "{body}");
    let events = json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(!events.is_empty());
    let actions: Vec<String> = events
        .iter()
        .map(|event| event["action"].as_str().unwrap_or("").to_string())
        .collect();
    for expected in [
        "tenant.domain.request",
        "tenant.domain.verify",
        "tenant.domain.approve",
        "tenant.domain.reject",
        "tenant.domain.cancel",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "缺少审计动作 {expected}: {actions:?}"
        );
    }
    let approve_event = events
        .iter()
        .find(|event| event["action"] == "tenant.domain.approve")
        .unwrap();
    assert_eq!(approve_event["detail"]["host"], "shop.example.com");
    assert_eq!(approve_event["detail"]["handle"], "alice");
    assert_eq!(approve_event["detail"]["requestId"], request_id);
    assert_eq!(
        approve_event["detail"]["bindingId"],
        format!("tenant-domain-{request_id}")
    );
    let events_text = serde_json::to_string(&events).unwrap();
    assert!(!events_text.contains(&token), "审计不得包含 token");
    assert!(
        !events_text.contains(&token_hash),
        "审计不得包含 token_hash"
    );
    for event in &events {
        if let Some(detail) = event["detail"].as_object() {
            assert!(!detail.contains_key("token"));
            assert!(!detail.contains_key("tokenHash"));
            assert!(!detail.contains_key("table"));
        }
    }
    // 审批同时记录 routing.binding.update（via=tenant-domain-approval，仅元信息）。
    let (status, _, body) = admin_get(
        port,
        "/api/console/audit?action=routing.binding.&limit=200",
        &admin,
    );
    assert_eq!(status, 200, "{body}");
    let routing_events = json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(routing_events.iter().any(|event| {
        event["action"] == "routing.binding.update"
            && event["detail"]["via"] == "tenant-domain-approval"
            && event["detail"]["dangerousKinds"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "tenant-domain"))
    }));
}

// -------------------- 测试 2：host 校验矩阵 / handle 要求 / 配额冲突 / DNS 失败限流 --------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_domain_validation_conflicts_quota_and_dns_failures() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 custom_domain_validation_conflicts_quota_and_dns_failures：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let dns = FakeDns::start();
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let resolver_env = dns.resolver_env();
    let (_guard, port) = spawn_site_env(&site, &[("HIVEPOST_DNS_RESOLVER", &resolver_env)], None);
    install_site(port, &db, ADMIN_USERNAME, ADMIN_PASSWORD);
    write_routes(&site, &main_routes());
    let admin = login(port, APEX, ADMIN_USERNAME, ADMIN_PASSWORD);
    for name in [
        "alice",
        "bob",
        "bad_handle",
        "quota-user",
        "rate-user",
        "dns-user",
        "garbage-user",
        "drop-user",
    ] {
        create_member(port, &admin, name, MEMBER_PASSWORD);
    }
    let alice = login(port, APEX, "alice", MEMBER_PASSWORD);
    let bob = login(port, APEX, "bob", MEMBER_PASSWORD);
    let bad_handle = login(port, APEX, "bad_handle", MEMBER_PASSWORD);

    // 1) host 校验矩阵：全部统一 400 tenant-domain.host-invalid。
    let long_label = format!("{}.example.com", "a".repeat(64));
    let long_host = format!("{}.com", vec!["a".repeat(60); 5].join("."));
    let invalid_hosts = vec![
        "https://evil.com".to_string(),
        "evil.com/path".to_string(),
        "shop.example.com:443".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "*".to_string(),
        "*.evil.com".to_string(),
        "localhost".to_string(),
        "singlelabel".to_string(),
        "bad..example.com".to_string(),
        "-bad.example.com".to_string(),
        "bad-.example.com".to_string(),
        "bad_shop.example.com".to_string(),
        "evil.com ".to_string(),
        "evil.com\n".to_string(),
        "example.test".to_string(),
        "www.example.test".to_string(),
        "studio.example.test".to_string(),
        "123.456".to_string(),
        long_label,
        long_host,
        String::new(),
    ];
    for host in &invalid_hosts {
        let (status, head, body) = create_domain_request(port, &alice, host);
        assert_eq!(status, 400, "host={host:?} 应被拒绝：{body}");
        assert_eq!(
            json_body(&body)["code"],
            "tenant-domain.host-invalid",
            "host={host:?}: {body}"
        );
        assert_no_store(&head);
    }

    // 2) handle 要求：当前公开 handle 含下划线不可作为租户映射 → 409 handle-required。
    let (status, _, body) = create_domain_request(port, &bad_handle, "okname.example.com");
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.handle-required");

    // 3) 配额：每账号最多 5 条活跃申请；删除释放后可再申请。
    let quota = login(port, APEX, "quota-user", MEMBER_PASSWORD);
    let mut first_quota_id = String::new();
    for index in 0..5 {
        let host = format!("q{index}.example.com");
        let (status, _, body) = create_domain_request(port, &quota, &host);
        assert_eq!(status, 201, "第 {} 条配额申请失败：{body}", index + 1);
        if index == 0 {
            first_quota_id = json_body(&body)["request"]["id"]
                .as_str()
                .unwrap()
                .to_string();
        }
    }
    let (status, _, body) = create_domain_request(port, &quota, "q5.example.com");
    assert_eq!(status, 429, "第 6 条应超配额：{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.quota");
    let (status, _, body) = request(
        port,
        APEX,
        "DELETE",
        &format!("/api/account/domain-requests/{first_quota_id}"),
        None,
        &[
            ("Cookie", quota.0.as_str()),
            ("X-Hivepost-CSRF", quota.1.as_str()),
        ],
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = create_domain_request(port, &quota, "q5.example.com");
    assert_eq!(status, 201, "删除后应可再申请：{body}");

    // 4) 同 host 并发冲突：第二个活跃申请 409；删除后可重新申请。
    let (status, _, body) = create_domain_request(port, &alice, "dup.example.com");
    assert_eq!(status, 201, "{body}");
    let alice_dup_id = json_body(&body)["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = create_domain_request(port, &bob, "DUP.example.com");
    assert_eq!(status, 409, "同 host 第二个活跃申请应冲突：{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.conflict");
    let (status, _, body) = request(
        port,
        APEX,
        "DELETE",
        &format!("/api/account/domain-requests/{alice_dup_id}"),
        None,
        &[
            ("Cookie", alice.0.as_str()),
            ("X-Hivepost-CSRF", alice.1.as_str()),
        ],
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = create_domain_request(port, &bob, "dup.example.com");
    assert_eq!(status, 201, "删除冲突申请后应可申请：{body}");
    let bob_dup_id = json_body(&body)["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 5) DNS 失败不 fail-open：无记录、错值、畸形应答（解析失败）→ 409 且仍 pending。
    for _ in 0..2 {
        let (status, _, body) = verify_request(port, &bob, &bob_dup_id);
        assert_eq!(status, 409, "{body}");
        assert_eq!(json_body(&body)["code"], "tenant-domain.verify-pending");
    }
    dns.set_txt("_hivepost.dup.example.com", "wrong-token-value");
    let (status, _, body) = verify_request(port, &bob, &bob_dup_id);
    assert_eq!(status, 409, "{body}");
    dns.clear_txt("_hivepost.dup.example.com");
    dns.set_garbage(true);
    let (status, _, body) = verify_request(port, &bob, &bob_dup_id);
    assert_eq!(status, 409, "畸形 DNS 应答不得 fail-open：{body}");
    dns.set_garbage(false);
    let still_pending: String = {
        let client = connect_db(db.app_url()).await;
        client
            .query_one(
                "SELECT status FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
                &[&bob_dup_id],
            )
            .await
            .unwrap()
            .get(0)
    };
    assert_eq!(still_pending, "pending");

    // 6) 超时不 fail-open（丢包 → 5s×重试后失败，仍 pending）。
    let drop_user = login(port, APEX, "drop-user", MEMBER_PASSWORD);
    let (status, _, body) = create_domain_request(port, &drop_user, "drop.example.com");
    assert_eq!(status, 201, "{body}");
    let drop_id = json_body(&body)["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let drop_token = json_body(&body)["dnsRecord"]["value"]
        .as_str()
        .unwrap()
        .to_string();
    dns.set_txt("_hivepost.drop.example.com", &drop_token);
    dns.drop_name("_hivepost.drop.example.com", true);
    let started = Instant::now();
    let (status, _, body) = verify_request(port, &drop_user, &drop_id);
    assert_eq!(status, 409, "DNS 超时不得 fail-open：{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.verify-pending");
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "超时验证应实际等待 DNS 查询超时：{:?}",
        started.elapsed()
    );
    dns.drop_name("_hivepost.drop.example.com", false);

    // 7) 限流：每账号 60 秒最多 10 次 verify，超出 429。
    let rate = login(port, APEX, "rate-user", MEMBER_PASSWORD);
    let (status, _, body) = create_domain_request(port, &rate, "rate.example.com");
    assert_eq!(status, 201, "{body}");
    let rate_id = json_body(&body)["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    for attempt in 0..10 {
        let (status, _, body) = verify_request(port, &rate, &rate_id);
        assert_eq!(status, 409, "第 {} 次 verify 应 409：{body}", attempt + 1);
    }
    let (status, _, body) = verify_request(port, &rate, &rate_id);
    assert_eq!(status, 429, "第 11 次 verify 应限流：{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.rate-limit");

    // 8) 成功验证：多段拼接 TXT 值（无引号）命中 verified。
    let dns_user = login(port, APEX, "dns-user", MEMBER_PASSWORD);
    let (status, _, body) = create_domain_request(port, &dns_user, "ok.example.com");
    assert_eq!(status, 201, "{body}");
    let ok_id = json_body(&body)["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let ok_token = json_body(&body)["dnsRecord"]["value"]
        .as_str()
        .unwrap()
        .to_string();
    dns.set_txt("_hivepost.ok.example.com", &ok_token);
    let (status, _, body) = verify_request(port, &dns_user, &ok_id);
    assert_eq!(status, 200, "多段拼接 TXT 应匹配：{body}");
    assert_eq!(json_body(&body)["request"]["status"], "verified");

    // 9) 审计 verify 成功与失败元信息，无 token。
    let (status, _, body) = admin_get(
        port,
        "/api/console/audit?action=tenant.domain.verify&limit=200",
        &admin,
    );
    assert_eq!(status, 200, "{body}");
    let events = json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let reasons: Vec<String> = events
        .iter()
        .map(|event| event["detail"]["reason"].as_str().unwrap_or("").to_string())
        .collect();
    for expected in ["matched", "failed", "rate-limit"] {
        assert!(
            reasons.iter().any(|reason| reason == expected),
            "缺少 verify 审计原因 {expected}: {reasons:?}"
        );
    }
    let events_text = serde_json::to_string(&events).unwrap();
    for token in [&ok_token, &drop_token] {
        assert!(!events_text.contains(token.as_str()));
    }
}

// -------------------- 测试 3：审批前置条件（env / 未落盘 / 无 primaryHost） --------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_domain_approval_requires_routes_file_and_primary_host() {
    let dns = FakeDns::start();
    let resolver_env = dns.resolver_env();

    // A) HIVEPOST_BASE_DOMAIN 模式 → 409 routing.env-conflict。
    {
        let db = match TestDatabase::create().await {
            Ok(Some(db)) => db,
            Ok(None) => return,
            Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
        };
        let tmp = tempdir().unwrap();
        let site: PathBuf = tmp.path().join("site-env");
        let port_probe = free_port();
        let base_domain = format!("localhost:{port_probe}");
        let (_guard, port) = spawn_site_env(
            &site,
            &[
                ("HIVEPOST_DNS_RESOLVER", &resolver_env),
                ("HIVEPOST_BASE_DOMAIN", &base_domain),
            ],
            Some(port_probe),
        );
        install_site(port, &db, "owner", ADMIN_PASSWORD);
        let admin = login(port, &base_domain, "owner", ADMIN_PASSWORD);
        let admin_origin = base_domain.clone();
        // base-domain 模式下用 base host 访问账号/控制台接口。
        let post_at = |path: &str, body: &Value| {
            post_json(
                port,
                &admin_origin,
                path,
                body,
                &[
                    ("Cookie", admin.0.as_str()),
                    ("X-Hivepost-CSRF", admin.1.as_str()),
                ],
            )
        };
        let (status, _, body) = post_at(
            "/api/account/domain-requests",
            &json!({ "host": "envcase.example.com" }),
        );
        assert_eq!(status, 201, "{body}");
        let created = json_body(&body);
        let id = created["request"]["id"].as_str().unwrap().to_string();
        let token = created["dnsRecord"]["value"].as_str().unwrap().to_string();
        dns.set_txt("_hivepost.envcase.example.com", &token);
        let (status, _, body) = post_at(
            &format!("/api/account/domain-requests/{id}/verify"),
            &json!({}),
        );
        assert_eq!(status, 200, "{body}");
        let (status, _, body) = post_at(
            &format!("/api/console/routing/domain-requests/{id}/approve"),
            &json!({}),
        );
        assert_eq!(status, 409, "{body}");
        assert_eq!(json_body(&body)["code"], "routing.env-conflict");
    }

    // B) 仅内置默认（无 routes.json）→ 409 routing.not-configured。
    {
        let db = match TestDatabase::create().await {
            Ok(Some(db)) => db,
            Ok(None) => return,
            Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
        };
        let tmp = tempdir().unwrap();
        let site: PathBuf = tmp.path().join("site-builtin");
        let (_guard, port) =
            spawn_site_env(&site, &[("HIVEPOST_DNS_RESOLVER", &resolver_env)], None);
        install_site(port, &db, "owner", ADMIN_PASSWORD);
        let loopback = format!("127.0.0.1:{port}");
        let admin = login(port, &loopback, "owner", ADMIN_PASSWORD);
        let post_at = |path: &str, body: &Value| {
            post_json(
                port,
                &loopback,
                path,
                body,
                &[
                    ("Cookie", admin.0.as_str()),
                    ("X-Hivepost-CSRF", admin.1.as_str()),
                ],
            )
        };
        let (status, _, body) = post_at(
            "/api/account/domain-requests",
            &json!({ "host": "defaultcase.example.com" }),
        );
        assert_eq!(status, 201, "{body}");
        let created = json_body(&body);
        let id = created["request"]["id"].as_str().unwrap().to_string();
        let token = created["dnsRecord"]["value"].as_str().unwrap().to_string();
        dns.set_txt("_hivepost.defaultcase.example.com", &token);
        let (status, _, body) = post_at(
            &format!("/api/account/domain-requests/{id}/verify"),
            &json!({}),
        );
        assert_eq!(status, 200, "{body}");
        let (status, _, body) = post_at(
            &format!("/api/console/routing/domain-requests/{id}/approve"),
            &json!({}),
        );
        assert_eq!(status, 409, "{body}");
        assert_eq!(json_body(&body)["code"], "routing.not-configured");
    }

    // C) routes.json 无 primaryHost → 409 routing.primary-required。
    {
        let db = match TestDatabase::create().await {
            Ok(Some(db)) => db,
            Ok(None) => return,
            Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
        };
        let tmp = tempdir().unwrap();
        let site: PathBuf = tmp.path().join("site-no-primary");
        let (_guard, port) =
            spawn_site_env(&site, &[("HIVEPOST_DNS_RESOLVER", &resolver_env)], None);
        install_site(port, &db, "owner", ADMIN_PASSWORD);
        let no_primary_routes = r#"{
          "schema": 1,
          "bindings": [
            { "id": "site", "host": "*", "pathPrefix": "/", "surface": "public-site" },
            { "id": "space", "host": "*", "pathPrefix": "/space", "surface": "space" },
            { "id": "studio", "host": "*", "pathPrefix": "/studio", "surface": "studio" },
            { "id": "account", "host": "*", "pathPrefix": "/account", "surface": "account" },
            { "id": "workspace", "host": "*", "pathPrefix": "/workspace", "surface": "workspace" },
            { "id": "console", "host": "*", "pathPrefix": "/console", "surface": "console" }
          ]
        }"#;
        write_routes(&site, no_primary_routes);
        let loopback = format!("127.0.0.1:{port}");
        let _ = loopback;
        // 使用回环主机（Host 守卫基础允许，* 绑定放行）。
        let host = format!("127.0.0.1:{port}");
        let admin = login(port, &host, "owner", ADMIN_PASSWORD);
        let post_at = |path: &str, body: &Value| {
            post_json(
                port,
                &host,
                path,
                body,
                &[
                    ("Cookie", admin.0.as_str()),
                    ("X-Hivepost-CSRF", admin.1.as_str()),
                ],
            )
        };
        let (status, _, body) = post_at(
            "/api/account/domain-requests",
            &json!({ "host": "noprimary.example.com" }),
        );
        assert_eq!(status, 201, "{body}");
        let created = json_body(&body);
        let id = created["request"]["id"].as_str().unwrap().to_string();
        let token = created["dnsRecord"]["value"].as_str().unwrap().to_string();
        dns.set_txt("_hivepost.noprimary.example.com", &token);
        let (status, _, body) = post_at(
            &format!("/api/account/domain-requests/{id}/verify"),
            &json!({}),
        );
        assert_eq!(status, 200, "{body}");
        let (status, _, body) = post_at(
            &format!("/api/console/routing/domain-requests/{id}/approve"),
            &json!({}),
        );
        assert_eq!(status, 409, "{body}");
        assert_eq!(json_body(&body)["code"], "routing.primary-required");
    }
}

// -------------------- 测试 4：审批拒绝（handle 失效/停用/等待期冲突）与并发审批 --------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_domain_approval_rejects_invalid_handle_conflicts_and_races() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 custom_domain_approval_rejects_invalid_handle_conflicts_and_races：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let dns = FakeDns::start();
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let resolver_env = dns.resolver_env();
    let (_guard, port) = spawn_site_env(&site, &[("HIVEPOST_DNS_RESOLVER", &resolver_env)], None);
    install_site(port, &db, ADMIN_USERNAME, ADMIN_PASSWORD);
    write_routes(&site, &main_routes());
    let admin = login(port, APEX, ADMIN_USERNAME, ADMIN_PASSWORD);
    for name in ["renameuser", "disuser", "bob", "racer"] {
        create_member(port, &admin, name, MEMBER_PASSWORD);
    }
    let client = connect_db(db.app_url()).await;

    let prepare_verified = |session: &(String, String), host: &str| -> String {
        let (status, _, body) = create_domain_request(port, session, host);
        assert_eq!(status, 201, "创建 {host} 失败：{body}");
        let created = json_body(&body);
        let id = created["request"]["id"].as_str().unwrap().to_string();
        let token = created["dnsRecord"]["value"].as_str().unwrap().to_string();
        dns.set_txt(&format!("_hivepost.{host}"), &token);
        let (status, _, body) = verify_request(port, session, &id);
        assert_eq!(status, 200, "验证 {host} 失败：{body}");
        id
    };

    // 1) 申请后 handle 改为非法（含下划线，profile 允许但租户 label 不允许）→ 409 handle-invalid。
    let rename_user = login(port, APEX, "renameuser", MEMBER_PASSWORD);
    let rename_id = prepare_verified(&rename_user, "rename.example.com");
    let (status, _, body) = member_post(
        port,
        APEX,
        "/api/account/profile",
        &json!({
            "handle": "rename_bad",
            "displayName": "Rename Bad",
            "bio": "",
            "avatarMediaId": null,
        }),
        &rename_user,
    );
    assert_eq!(status, 200, "修改 handle 失败：{body}");
    let (status, _, body) = admin_post(
        port,
        &format!("/api/console/routing/domain-requests/{rename_id}/approve"),
        &json!({}),
        &admin,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.handle-invalid");
    let rename_status: String = client
        .query_one(
            "SELECT status FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
            &[&rename_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rename_status, "verified", "失败审批不得改变申请状态");

    // 2) 申请后账号停用 → 409 handle-invalid。
    let dis_user = login(port, APEX, "disuser", MEMBER_PASSWORD);
    let dis_id = prepare_verified(&dis_user, "disabled.example.com");
    let (status, _, body) = admin_post(
        port,
        "/api/platform/admin/accounts/disuser/disabled",
        &json!({ "disabled": true }),
        &admin,
    );
    assert_eq!(status, 200, "停用账号失败：{body}");
    let (status, _, body) = admin_post(
        port,
        &format!("/api/console/routing/domain-requests/{dis_id}/approve"),
        &json!({}),
        &admin,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.handle-invalid");

    // 3) 等待期间管理员手工绑定同 host → 409 host-conflict，不写盘、状态不变。
    let bob = login(port, APEX, "bob", MEMBER_PASSWORD);
    let conflict_id = prepare_verified(&bob, "conflict.example.com");
    let routes_before = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    let (status, _, body) = admin_get(port, "/api/console/routing", &admin);
    assert_eq!(status, 200, "{body}");
    let mut table = json_body(&body)["table"].clone();
    let mut bindings = table["bindings"].as_array().unwrap().clone();
    bindings.push(json!({
        "id": "manual-conflict",
        "host": "conflict.example.com",
        "pathPrefix": "/",
        "surface": "space",
        "canonical": true,
        "sessionScope": "host-only",
        "handle": "bob",
    }));
    table["bindings"] = Value::Array(bindings);
    table["confirmDangerous"] = json!(true);
    let (status, _, body) = admin_post(port, "/api/console/routing", &table, &admin);
    assert_eq!(status, 200, "手工绑定失败：{body}");
    let routes_after_manual = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    assert_ne!(routes_before, routes_after_manual);
    let (status, _, body) = admin_post(
        port,
        &format!("/api/console/routing/domain-requests/{conflict_id}/approve"),
        &json!({}),
        &admin,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "tenant-domain.host-conflict");
    assert_eq!(
        fs::read_to_string(site.join("config").join("routes.json")).unwrap(),
        routes_after_manual,
        "host 冲突时不得改写 routes.json"
    );
    let conflict_status: String = client
        .query_one(
            "SELECT status FROM hivepost_platform.tenant_domain_requests WHERE id = $1",
            &[&conflict_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(conflict_status, "verified");

    // 4) 并发审批同一 verified 申请：仅一次成功，routes.json 只写入一条绑定。
    let racer = login(port, APEX, "racer", MEMBER_PASSWORD);
    let race_id = prepare_verified(&racer, "race.example.com");
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let barrier = barrier.clone();
        let admin_cookie = admin.0.clone();
        let admin_csrf = admin.1.clone();
        let path = format!("/api/console/routing/domain-requests/{race_id}/approve");
        handles.push(thread::spawn(move || {
            barrier.wait();
            post_json(
                port,
                APEX,
                &path,
                &json!({}),
                &[
                    ("Cookie", admin_cookie.as_str()),
                    ("X-Hivepost-CSRF", admin_csrf.as_str()),
                ],
            )
        }));
    }
    let mut successes = 0;
    let mut conflicts = 0;
    for handle in handles {
        let (status, _, body) = handle.join().unwrap();
        if status == 200 {
            successes += 1;
        } else {
            conflicts += 1;
            assert_eq!(status, 409, "{body}");
            assert_eq!(json_body(&body)["code"], "tenant-domain.invalid-state");
        }
    }
    assert_eq!(successes, 1, "并发审批只应成功一次");
    assert_eq!(conflicts, 2);
    let routes_text = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    let routes_json: Value = serde_json::from_str(&routes_text).unwrap();
    let race_bindings: Vec<&Value> = routes_json["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|binding| binding["host"] == "race.example.com")
        .collect();
    assert_eq!(race_bindings.len(), 1);
    assert_eq!(race_bindings[0]["id"], format!("tenant-domain-{race_id}"));
    let (status, _, body) = get(port, "race.example.com", "/", &[]);
    assert_eq!(status, 200, "并发审批后自定义域应生效：{body}");
    assert!(body.contains("@racer"), "{body}");
}

// -------------------- 测试 5：迁移 16 → 17 与备份排除 --------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_v16_to_v17_creates_tenant_domain_requests_table() {
    use hivepost_server::platform::migrations::{
        apply_migrations, PLATFORM_MIGRATIONS, PLATFORM_SCHEMA_VERSION,
    };
    let Some(db) = TestDatabase::create().await.expect("prepare db") else {
        return;
    };
    let mut client = connect_db(db.app_url()).await;
    let v16 = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..16])
        .await
        .expect("apply v16");
    assert_eq!(v16.to_version, 16);
    let before: Option<String> = client
        .query_one(
            "SELECT to_regclass('hivepost_platform.tenant_domain_requests')::text",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(before, None, "v16 不应存在 tenant_domain_requests");
    let report = apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .expect("apply v17");
    assert_eq!(report.from_version, 16);
    assert_eq!(report.to_version, 17);
    assert_eq!(report.applied, vec![17]);
    assert_eq!(PLATFORM_SCHEMA_VERSION, 17);
    let after: Option<String> = client
        .query_one(
            "SELECT to_regclass('hivepost_platform.tenant_domain_requests')::text",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        after.as_deref(),
        Some("hivepost_platform.tenant_domain_requests")
    );
    let rls: (bool, bool) = {
        let row = client
            .query_one(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                 WHERE oid = 'hivepost_platform.tenant_domain_requests'::regclass",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(rls, (false, false), "工作流表不得启用工作区 RLS");
    // 同一 host 仅允许一条活跃申请（pending/verified/approved）。
    client
        .execute(
            "INSERT INTO hivepost_platform.accounts (id, username, display_name, status)
             VALUES ('acc_domain_unique', 'domain_unique', 'u', 'active')",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO hivepost_platform.tenant_domain_requests
               (id, account_id, handle, host, status, token_hash)
             VALUES ('req_a', 'acc_domain_unique', 'domuser', 'unique.example.com', 'pending', $1)",
            &[&"a".repeat(64)],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO hivepost_platform.tenant_domain_requests
               (id, account_id, handle, host, status, token_hash, decided_at)
             VALUES ('req_b', 'acc_domain_unique', 'domuser', 'unique.example.com', 'rejected', $1, now())",
            &[&"b".repeat(64)],
        )
        .await
        .unwrap();
    // pending 活跃 host 唯一索引拒绝重复。
    let duplicate_pending = client
        .execute(
            "INSERT INTO hivepost_platform.tenant_domain_requests
               (id, account_id, handle, host, status, token_hash)
             VALUES ('req_c', 'acc_domain_unique', 'domuser', 'unique.example.com', 'pending', $1)",
            &[&"c".repeat(64)],
        )
        .await;
    assert!(duplicate_pending.is_err(), "活跃 host 唯一索引应拒绝重复");
    // verified/approved 必须带 verified_at（CHECK 约束 fail-closed）。
    let missing_verified_at = client
        .execute(
            "INSERT INTO hivepost_platform.tenant_domain_requests
               (id, account_id, handle, host, status, token_hash)
             VALUES ('req_d', 'acc_domain_unique', 'domuser', 'other.example.com', 'verified', $1)",
            &[&"d".repeat(64)],
        )
        .await;
    assert!(missing_verified_at.is_err());
    // 终态 rejected 释放 host：同 host 可重新插入活跃申请。
    client
        .execute(
            "UPDATE hivepost_platform.tenant_domain_requests
             SET status = 'rejected', decided_at = now(), verified_at = now()
             WHERE id = 'req_a'",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO hivepost_platform.tenant_domain_requests
               (id, account_id, handle, host, status, token_hash)
             VALUES ('req_e', 'acc_domain_unique', 'domuser', 'unique.example.com', 'pending', $1)",
            &[&"e".repeat(64)],
        )
        .await
        .unwrap();
}

// -------------------- 测试 6：租户域收口（健康检查 + 同步 handle + 审计） --------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tenant_binding_health_sync_handle_stale_detection_and_audit() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 tenant_binding_health_sync_handle_stale_detection_and_audit：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site_env(&site, &[], None);
    install_site(port, &db, ADMIN_USERNAME, ADMIN_PASSWORD);
    // 租户绑定：通配 *.example.test + 自定义域 shop.example.org（handle=alice）；先落盘再以主域名登录。
    let routes_with_custom = routes_with_tenant_bindings(&[
        r#"{ "id": "tenant-domain-shop", "host": "shop.example.org", "pathPrefix": "/", "surface": "space", "canonical": true, "handle": "alice" }"#,
    ]);
    write_routes(&site, &routes_with_custom);
    let admin = login(port, APEX, ADMIN_USERNAME, ADMIN_PASSWORD);
    create_member(port, &admin, "alice", MEMBER_PASSWORD);
    create_member(port, &admin, "bob", MEMBER_PASSWORD);
    let alice = login(port, APEX, "alice", MEMBER_PASSWORD);

    // 配置完整 SMTP，使总体健康状态可达到 ok（便于观察路由项引发的降级）。
    let smtp_body = json!({
        "host": "127.0.0.1",
        "port": 2525,
        "security": "none",
        "username": "mailer",
        "password": "Health-Smtp-Pass-2026",
        "clearPassword": false,
        "fromAddress": "noreply@example.com",
        "fromName": "",
        "notifyAddress": "alerts@example.com",
    });
    let (status, _, body) = admin_post(port, "/api/console/smtp", &smtp_body, &admin);
    assert_eq!(status, 200, "{body}");

    // 1) 初始：正常租户绑定不误报（alice/bob 均为启用账号，自定义域 handle 为 alice 当前 handle）。
    let (status, _, body) = admin_get(port, "/api/console/health", &admin);
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    let routing = health_check(&health, "routing");
    assert_eq!(routing["label"], "路由与租户域", "{routing}");
    assert_eq!(routing["status"], "ok", "{routing}");
    assert!(routing.get("staleBindings").is_none(), "{routing}");
    assert_eq!(health_check(&health, "database")["status"], "ok");
    assert_eq!(health_check(&health, "disk")["status"], "ok");
    assert_eq!(health_check(&health, "smtp")["status"], "ok");
    assert_eq!(health_check(&health, "backup")["status"], "ok");
    assert_eq!(health_check(&health, "maintenance")["status"], "ok");
    assert_eq!(health["status"], "ok", "{body}");
    let (status, _, _) = get(port, "shop.example.org", "/", &[]);
    assert_eq!(status, 200, "初始自定义域应正常服务");

    // 2) alice 改名为 alice-new：绑定仍是旧 handle → 自定义域静默失效（302 离开自定义域）。
    let (status, _, body) = member_post(
        port,
        APEX,
        "/api/account/profile",
        &json!({ "handle": "alice-new", "displayName": "Alice", "bio": "" }),
        &alice,
    );
    assert_eq!(status, 200, "改名失败：{body}");
    let (status, head, _) = get(port, "shop.example.org", "/", &[]);
    assert_eq!(status, 302, "旧 handle 的自定义域应 302 离开：{head}");
    assert!(
        header_line(&head, "location").contains("alice-new.example.test"),
        "旧 handle 应跳到新 handle 的租户入口：{head}"
    );

    // 健康检查：routing 项 warning + 数量/首个示例 host + 结构化 staleBindings（含可同步目标）。
    let (status, _, body) = admin_get(port, "/api/console/health", &admin);
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    let routing = health_check(&health, "routing");
    assert_eq!(routing["status"], "warning", "{routing}");
    assert_eq!(
        health["status"], "warning",
        "总体状态应随路由告警降级：{body}"
    );
    let summary = routing["summary"].as_str().unwrap();
    assert!(
        summary.contains('1') && summary.contains("shop.example.org"),
        "摘要应给出数量与首个示例 host：{summary}"
    );
    let detail = routing["detail"].as_str().unwrap();
    assert!(
        detail.contains("系统 → 路由与域名"),
        "处理建议应指引到路由与域名页：{detail}"
    );
    let stale = routing["staleBindings"].as_array().unwrap();
    assert_eq!(
        stale.len(),
        1,
        "仅陈旧自定义域绑定告警，bob 正常不误报：{routing}"
    );
    assert_eq!(stale[0]["bindingId"], "tenant-domain-shop");
    assert_eq!(stale[0]["host"], "shop.example.org");
    assert_eq!(stale[0]["kind"], "custom-domain");
    assert_eq!(stale[0]["handle"], "alice");
    assert_eq!(stale[0]["syncHandle"], "alice-new");

    // 3) 管理员同步动作：成员 403、缺确认 409、确认后写盘（0600/原子写由 write_routing_table 复用）+ 热加载。
    let sync_body = json!({ "bindingId": "tenant-domain-shop", "confirmDangerous": true });
    let (status, _, body) = member_post(
        port,
        APEX,
        "/api/console/routing/tenant-bindings/sync-handle",
        &sync_body,
        &alice,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = admin_post(
        port,
        "/api/console/routing/tenant-bindings/sync-handle",
        &json!({ "bindingId": "tenant-domain-shop", "confirmDangerous": false }),
        &admin,
    );
    assert_eq!(status, 409, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["code"], "routing.confirm-required", "{parsed}");
    assert!(
        parsed["dangers"]
            .as_array()
            .is_some_and(|dangers| dangers.iter().any(|kind| kind == "tenant-domain")),
        "{parsed}"
    );
    let before = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    assert!(
        before.contains("\"handle\": \"alice\""),
        "未确认时不得改写文件：{before}"
    );
    let (status, _, body) = admin_post(
        port,
        "/api/console/routing/tenant-bindings/sync-handle",
        &sync_body,
        &admin,
    );
    assert_eq!(status, 200, "同步 handle 失败：{body}");
    let parsed = json_body(&body);
    let synced = parsed["table"]["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|binding| binding["id"] == "tenant-domain-shop")
        .unwrap_or_else(|| panic!("响应缺少绑定：{parsed}"));
    assert_eq!(synced["handle"], "alice-new", "{synced}");
    let after = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    assert!(after.contains("\"handle\": \"alice-new\""), "{after}");
    assert!(!after.contains("\"handle\": \"alice\""), "{after}");
    // 热加载：自定义域立即恢复服务且 canonical 指向自定义域。
    let (status, head, body) = get(port, "shop.example.org", "/", &[]);
    assert_eq!(status, 200, "同步后自定义域应热加载恢复：{head}");
    assert!(
        body.contains("shop.example.org"),
        "自定义域页面 canonical 应指向自定义域：{body}"
    );
    // 再次查询健康：恢复正常（通配下启用账号改名后的旧子域按设计 302，不算失效）。
    let (status, _, body) = admin_get(port, "/api/console/health", &admin);
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    assert_eq!(health_check(&health, "routing")["status"], "ok", "{body}");
    assert_eq!(health["status"], "ok", "{body}");
    // 幂等：已有效的绑定再同步返回 409 routing.handle-current，不改文件。
    let (status, _, body) = admin_post(
        port,
        "/api/console/routing/tenant-bindings/sync-handle",
        &sync_body,
        &admin,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "routing.handle-current");

    // 审计：复用 record_routing_change_audit，仅元信息（via=tenant-handle-sync、不落整表）。
    let (status, _, body) = admin_get(
        port,
        "/api/console/audit?action=routing.binding.&limit=50",
        &admin,
    );
    assert_eq!(status, 200, "{body}");
    let events = json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let sync_event = events
        .iter()
        .find(|event| {
            event["action"] == "routing.binding.update"
                && event["detail"]["via"] == "tenant-handle-sync"
        })
        .unwrap_or_else(|| panic!("缺少同步 handle 审计：{events:?}"));
    assert_eq!(sync_event["detail"]["bindingId"], "tenant-domain-shop");
    assert_eq!(sync_event["detail"]["host"], "shop.example.org");
    assert_eq!(sync_event["detail"]["updatedCount"], 1);
    assert_eq!(sync_event["detail"]["confirmDangerous"], true);
    assert!(
        sync_event["detail"]["bindingFieldKeys"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|key| key == "handle")),
        "{sync_event}"
    );
    assert!(
        sync_event["detail"]["dangerousKinds"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|kind| kind == "tenant-domain")),
        "{sync_event}"
    );
    let detail_obj = sync_event["detail"].as_object().unwrap();
    assert!(!detail_obj.contains_key("table"));
    assert!(!detail_obj.contains_key("bindings"));
    let event_text = serde_json::to_string(sync_event).unwrap();
    assert!(
        !event_text.contains("studio.example.test") && !event_text.contains("*.example.test"),
        "审计不得落整表：{event_text}"
    );

    // 4) 停用 alice-new：自定义域绑定 + 通配下停用账号子域均告警；同步目标不可用。
    let (status, _, body) = admin_post(
        port,
        "/api/platform/admin/accounts/alice/disabled",
        &json!({ "disabled": true }),
        &admin,
    );
    assert_eq!(status, 200, "停用账号失败：{body}");
    let (status, _, _) = get(port, "shop.example.org", "/", &[]);
    assert_eq!(status, 404, "账号停用后自定义域应 404");
    let (status, _, body) = admin_get(port, "/api/console/health", &admin);
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    let routing = health_check(&health, "routing");
    assert_eq!(routing["status"], "warning", "{routing}");
    assert_eq!(health["status"], "warning", "{body}");
    let summary = routing["summary"].as_str().unwrap();
    assert!(
        summary.contains('2') && summary.contains("shop.example.org"),
        "停用后应计 2 个失效绑定且首个为自定义域：{summary}"
    );
    let stale = routing["staleBindings"].as_array().unwrap();
    assert_eq!(stale.len(), 2, "{routing}");
    assert_eq!(stale[0]["kind"], "custom-domain");
    assert_eq!(stale[0]["host"], "shop.example.org");
    assert_eq!(stale[0]["handle"], "alice-new");
    assert!(stale[0]["syncHandle"].is_null(), "{stale:?}");
    assert_eq!(stale[1]["kind"], "wildcard");
    assert_eq!(stale[1]["bindingId"], "tenants");
    assert_eq!(stale[1]["host"], "alice-new.example.test");
    assert_eq!(stale[1]["handle"], "alice-new");
    assert!(stale[1]["syncHandle"].is_null());
    // 停用账号对应的通配子域确实 404；正常启用账号 bob 的子域仍 200（不误报）。
    let (status, _, _) = get(port, "alice-new.example.test", "/", &[]);
    assert_eq!(status, 404);
    let (status, _, _) = get(port, "bob.example.test", "/", &[]);
    assert_eq!(status, 200);
    // 同步动作：账号停用无唯一当前 handle → 409 routing.handle-sync-unavailable；非自定义域绑定 → 409/404。
    let (status, _, body) = admin_post(
        port,
        "/api/console/routing/tenant-bindings/sync-handle",
        &sync_body,
        &admin,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "routing.handle-sync-unavailable");
    let (status, _, body) = admin_post(
        port,
        "/api/console/routing/tenant-bindings/sync-handle",
        &json!({ "bindingId": "tenants", "confirmDangerous": true }),
        &admin,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "routing.sync-not-applicable");
    let (status, _, body) = admin_post(
        port,
        "/api/console/routing/tenant-bindings/sync-handle",
        &json!({ "bindingId": "missing-binding", "confirmDangerous": true }),
        &admin,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "routing.binding-not-found");

    // 5) routes.json 运行期非法：健康项 error（仍沿用上一份有效表），修复后恢复 warning。
    let saved = fs::read_to_string(site.join("config").join("routes.json")).unwrap();
    thread::sleep(Duration::from_millis(30));
    fs::write(site.join("config").join("routes.json"), "{ not valid json").unwrap();
    let (status, _, body) = admin_get(port, "/api/console/health", &admin);
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    let routing = health_check(&health, "routing");
    assert_eq!(routing["status"], "error", "{routing}");
    assert_eq!(health["status"], "error", "{body}");
    assert!(
        routing["summary"].as_str().unwrap().contains("热加载失败"),
        "{routing}"
    );
    assert!(routing.get("staleBindings").is_none(), "{routing}");
    let (status, _, _) = get(port, "bob.example.test", "/", &[]);
    assert_eq!(status, 200, "运行期非法配置应保留上一份有效绑定表");
    thread::sleep(Duration::from_millis(30));
    fs::write(site.join("config").join("routes.json"), &saved).unwrap();
    let (status, _, body) = admin_get(port, "/api/console/health", &admin);
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    assert_eq!(
        health_check(&health, "routing")["status"],
        "warning",
        "{body}"
    );
}
