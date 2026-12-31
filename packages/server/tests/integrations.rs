//! API/集成基线验收（真实 PostgreSQL + 站点进程）：
//! - 作用域 API Token：控制台创建（明文只回显一次）、仅存哈希、作用域白名单与最小授权、
//!   过期/撤销/账号停用即时失效、Bearer 集成接口与会话/Cookie/CSRF/MCP 隔离、审计；
//! - Webhook：订阅配置（URL/事件白名单校验、密钥密封、只回显一次）、宿主与插件自定义事件
//!   复用、HMAC-SHA256 签名投递、失败 3 次指数退避重试、限流逻辑单测、手动测试、密钥轮换、
//!   删除、投递记录脱敏、集成接口展示与审计。

mod support;

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "integration_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Integrations-2026";
const ADMIN_EMAIL: &str = "integration_owner@example.com";
const MEMBER_USERNAME: &str = "integration_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Integrations-2026";
const MEMBER_EMAIL: &str = "integration_member@example.com";
const PUBLISHER_ID: &str = "event-publisher";
const CUSTOM_EVENT_KIND: &str = "plugin.event-publisher.order-created";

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
    let child = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("--site-dir")
        .arg(site)
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_LOG_LEVEL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_ADMIN_PATH")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_PUBLISHER_REGISTRY")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hivepost-server --site-dir");
    let guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20), "hivepost-server --site-dir");
    (guard, port)
}

fn http_raw(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    headers: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    let payload = body.unwrap_or(&[]);
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        request.push_str("Content-Type: application/json\r\n");
    }
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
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
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, response[body_start..].to_vec())
}

fn http_json(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let (status, head, bytes) = http_raw(port, method, path, body.map(str::as_bytes), headers);
    (status, head, String::from_utf8_lossy(&bytes).to_string())
}

fn json_body(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|error| panic!("响应不是 JSON（{error}）：{body}"))
}

fn cookie_from_head(head: &str) -> String {
    head.split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
        .expect("响应应带会话 Cookie")
}

fn run_ops(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_hivepost-server-ops"))
        .args(args)
        .env_remove("HIVEPOST_PUBLISHER_REGISTRY")
        .output()
        .expect("run hivepost-server-ops");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn install_site(port: u16, db: &TestDatabase) {
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "集成测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http_json(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
}

fn login_admin(port: u16) -> (String, String) {
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http_json(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let cookie = cookie_from_head(&head);
    let csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    (cookie, csrf)
}

fn create_member(port: u16, cookie: &str, csrf: &str) {
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "email": MEMBER_EMAIL,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &[("Cookie", cookie), ("X-Hivepost-CSRF", csrf)],
    );
    assert_eq!(status, 200, "创建成员失败：{body}");
    let login_body =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = http_json(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "成员登录失败：{body}");
    let member_cookie = cookie_from_head(&head);
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/tokens",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "成员访问集成管理应 403：{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
}

fn audit_events(port: u16, cookie: &str, action: &str) -> Value {
    let (status, _, body) = http_json(
        port,
        "GET",
        &format!("/api/console/audit?action={action}&limit=100"),
        None,
        &[("Cookie", cookie)],
    );
    assert_eq!(status, 200, "{body}");
    json_body(&body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_tokens_manage_authenticate_expire_revoke_and_audit() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 scoped_tokens_manage_authenticate_expire_revoke_and_audit：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);
    install_site(port, &db);
    let (admin_cookie, admin_csrf) = login_admin(port);
    create_member(port, &admin_cookie, &admin_csrf);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    let (status, _, _) = http_json(port, "GET", "/api/console/integrations/tokens", None, &[]);
    assert_eq!(status, 401);
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/integrations/tokens",
        Some(
            &json!({ "name": "no-csrf", "scopes": ["events.read"], "expiresInSecs": 3600 })
                .to_string(),
        ),
        &admin_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");

    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/tokens",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["tokens"], json!([]));
    let scope_ids: Vec<&str> = view["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        scope_ids,
        vec!["events.read", "webhooks.read", "tokens.read"]
    );
    assert_eq!(view["limits"]["maxTokens"], 32);

    for bad in [
        json!({ "name": "", "scopes": ["events.read"], "expiresInSecs": 3600 }),
        json!({ "name": "bad-scope", "scopes": ["admin.all"], "expiresInSecs": 3600 }),
        json!({ "name": "bad-ttl", "scopes": ["events.read"], "expiresInSecs": 60 }),
        json!({ "name": "empty-scope", "scopes": [], "expiresInSecs": 3600 }),
    ] {
        let (status, _, body) = http_json(
            port,
            "POST",
            "/api/console/integrations/tokens",
            Some(&bad.to_string()),
            &admin_headers,
        );
        assert_eq!(status, 400, "{body}");
    }
    let creation_audit = audit_events(port, &admin_cookie, "integration.token.create");
    assert!(creation_audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["outcome"] == "failure"));

    let create_token = |name: &str, scopes: Value| {
        http_json(
            port,
            "POST",
            "/api/console/integrations/tokens",
            Some(&json!({ "name": name, "scopes": scopes, "expiresInSecs": 3600 }).to_string()),
            &admin_headers,
        )
    };
    let (status, _, body) = create_token("CI", json!(["events.read", "webhooks.read"]));
    assert_eq!(status, 200, "{body}");
    let created = json_body(&body);
    let token1 = created["token"].as_str().unwrap().to_string();
    assert!(token1.starts_with("hpat_"), "{body}");
    assert_eq!(token1.len(), 5 + 64);
    assert!(created["tokenNotice"].is_string());
    let token1_id = created["record"]["tokenId"].as_str().unwrap().to_string();
    assert_eq!(created["record"]["status"], "active");
    assert_eq!(created["record"]["tokenHint"].as_str().unwrap().len(), 6);
    assert!(created["record"].get("tokenHash").is_none());
    assert!(!body.contains("tokenHash"));

    let state_path = site.join("data/ops/api-tokens.json");
    let state_raw = fs::read_to_string(&state_path).expect("应写入 api-tokens.json");
    assert!(!state_raw.contains(&token1), "状态文件不得包含令牌原文");
    let state_json = json_body(&state_raw);
    assert_eq!(state_json["schema"], 1);
    assert!(state_json["tokens"][0]["tokenHash"]
        .as_str()
        .unwrap()
        .chars()
        .all(|ch| ch.is_ascii_hexdigit()));

    let (status, _, body) = create_token("tokens-only", json!(["tokens.read"]));
    assert_eq!(status, 200, "{body}");
    let created2 = json_body(&body);
    let token2 = created2["token"].as_str().unwrap().to_string();
    let token2_id = created2["record"]["tokenId"].as_str().unwrap().to_string();

    let (status, _, body) = create_token("events-only", json!(["events.read"]));
    assert_eq!(status, 200, "{body}");
    let created3 = json_body(&body);
    let token3 = created3["token"].as_str().unwrap().to_string();
    let token3_id = created3["record"]["tokenId"].as_str().unwrap().to_string();

    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/tokens",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(&token1) && !body.contains(&token2) && !body.contains(&token3));
    let listed = json_body(&body);
    assert_eq!(listed["tokens"].as_array().unwrap().len(), 3);

    // 集成接口：无令牌/仅会话 Cookie/坏令牌都拒绝；Bearer 不要求 CSRF，响应 no-store。
    let (status, _, body) = http_json(port, "GET", "/api/integrations/v1/events", None, &[]);
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "token.required");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/events",
        None,
        &admin_only,
    );
    assert_eq!(status, 401, "会话 Cookie 不得代替 Bearer：{body}");
    assert_eq!(json_body(&body)["code"], "token.required");
    let bearer_bad = format!("Bearer hpat_{}", "0".repeat(64));
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/events",
        None,
        &[("Authorization", bearer_bad.as_str())],
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "token.invalid");

    let bearer1 = format!("Bearer {token1}");
    let bearer2 = format!("Bearer {token2}");
    let bearer3 = format!("Bearer {token3}");
    let (status, head, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/events",
        None,
        &[("Authorization", bearer1.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{head}"
    );
    let events_view = json_body(&body);
    assert!(events_view["events"].is_array());
    assert!(events_view["eventKinds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "task.succeeded"));
    assert!(!body.contains("tokenHash"));

    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/webhooks",
        None,
        &[("Authorization", bearer1.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["webhooks"], json!([]));
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/webhooks/deliveries",
        None,
        &[("Authorization", bearer1.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["deliveries"], json!([]));

    // 作用域最小授权：token1 无 tokens.read，token2 只有 tokens.read。
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/tokens",
        None,
        &[("Authorization", bearer1.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "token.scope");
    let (status, head, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/tokens",
        None,
        &[("Authorization", bearer2.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{head}"
    );
    let token_view = json_body(&body);
    assert_eq!(token_view["token"]["tokenId"], token2_id);
    assert_eq!(token_view["token"]["status"], "active");
    assert!(token_view["token"].get("tokenHash").is_none());
    assert!(!body.contains(&token2));
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/events",
        None,
        &[("Authorization", bearer2.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "token.scope");

    let auth_audit = audit_events(port, &admin_cookie, "integration.token.auth");
    let auth_events = auth_audit["events"].as_array().unwrap();
    assert!(auth_events.iter().any(|event| {
        event["outcome"] == "failure"
            && event["detail"]["reason"] == "token.missing"
            && event["actorType"] == "service"
    }));
    assert!(auth_events.iter().any(|event| {
        event["outcome"] == "failure"
            && event["detail"]["reason"] == "token.scope"
            && event["detail"]["requiredScope"] == "tokens.read"
    }));
    assert!(auth_events
        .iter()
        .any(|event| event["outcome"] == "success"
            && event["detail"]["requiredScope"] == "events.read"));
    let auth_audit_raw = auth_audit.to_string();
    assert!(!auth_audit_raw.contains(&token1));
    assert!(!auth_audit_raw.contains(&token2));

    // 撤销即时失效；不存在的令牌 404 并记失败审计。
    let (status, _, body) = http_json(
        port,
        "DELETE",
        &format!("/api/console/integrations/tokens/{token1_id}"),
        None,
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/events",
        None,
        &[("Authorization", bearer1.as_str())],
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "token.revoked");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/tokens",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let revoked = json_body(&body)["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["tokenId"] == token1_id)
        .cloned()
        .unwrap();
    assert_eq!(revoked["status"], "revoked");
    let (status, _, body) = http_json(
        port,
        "DELETE",
        "/api/console/integrations/tokens/tok_missing",
        None,
        &admin_headers,
    );
    assert_eq!(status, 404, "{body}");
    let revoke_audit = audit_events(port, &admin_cookie, "integration.token.revoke");
    assert!(revoke_audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["outcome"] == "success" && event["targetId"] == token1_id));
    assert!(revoke_audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["outcome"] == "failure"));

    // 过期即时失效（改写状态文件时间戳模拟到期，同时保持仅哈希存储）。
    let expired_token = token3.clone();
    let mut state_json = json_body(&fs::read_to_string(&state_path).unwrap());
    for token in state_json["tokens"].as_array_mut().unwrap() {
        if token["tokenId"] == token3_id {
            token["expiresAtMs"] = json!(1);
        }
    }
    fs::write(&state_path, serde_json::to_vec(&state_json).unwrap()).unwrap();
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/events",
        None,
        &[("Authorization", bearer3.as_str())],
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "token.expired");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/tokens",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(&expired_token));
    let expired_view = json_body(&body);
    let expired_entry = expired_view["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["tokenId"] == token3_id)
        .cloned()
        .unwrap();
    assert_eq!(expired_entry["status"], "expired");
}

fn write_publisher_plugin(site: &Path) {
    let root = site.join("plugins").join(PUBLISHER_ID);
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": PUBLISHER_ID,
        "name": "自定义事件发布插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.3.0",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "运行本机动作并经宿主注入点发布已声明的自定义事件。" }
        ],
        "requires": [],
        "keeps": [PUBLISHER_ID],
        "main": "app/index.js",
        "actions": [
            {
                "id": "emit",
                "title": "发布订单事件",
                "purpose": "发布已声明的订单创建事件",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "properties": {
                        "eventId": { "type": "string" },
                        "payload": { "type": "object" }
                    },
                    "additionalProperties": false
                },
                "output": { "type": "object" },
                "sideEffect": "local-write",
                "confirm": true,
                "binding": { "entry": "app" }
            }
        ],
        "publishEvents": [
            {
                "id": "order-created",
                "title": "订单已创建",
                "purpose": "发布订单摘要元信息",
                "permission": "read-local"
            }
        ]
    });
    fs::write(
        root.join("plugin.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("app/index.js"),
        r#"function run(input) {
  var req = {};
  try { req = JSON.parse(String(input || '{}')); } catch (e) { req = {}; }
  var args = (req && req.input) || {};
  var eventId = String(args.eventId || 'order-created');
  var payload = args.payload && typeof args.payload === 'object' ? args.payload : {};
  host.publishEvent(eventId, JSON.stringify(payload));
  return { published: eventId };
}
"#,
    )
    .unwrap();
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl CapturedRequest {
    fn body_json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|error| {
            panic!(
                "请求体不是 JSON（{error}）：{}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

struct LocalReceiver {
    port: u16,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalReceiver {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = requests.clone();
        let thread_stop = stop.clone();
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).ok();
                        if let Some(request) = read_http_request(&mut stream) {
                            let fail = request.path.starts_with("/fail");
                            let status = if fail {
                                "500 Internal Server Error"
                            } else {
                                "200 OK"
                            };
                            let body = if fail { "fail" } else { "ok" };
                            let response = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.flush();
                            thread_requests.lock().unwrap().push(request);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn snapshot(&self) -> Vec<CapturedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for LocalReceiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<CapturedRequest> {
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut header_end = None;
    let mut content_length = 0usize;
    loop {
        if let Some(end) = header_end {
            if raw.len() >= end + 4 + content_length {
                break;
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => {
                raw.extend_from_slice(&chunk[..size]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                        header_end = Some(pos);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.lines().skip(1) {
                            if let Some((key, value)) = line.split_once(':') {
                                if key.eq_ignore_ascii_case("content-length") {
                                    content_length = value.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    let end = header_end?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let path = request_line.split_whitespace().nth(1)?.to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let body_start = (end + 4).min(raw.len());
    let body = raw[body_start..].to_vec();
    Some(CapturedRequest {
        path,
        headers,
        body,
    })
}

fn wait_for_request<F>(
    receiver: &LocalReceiver,
    start_index: usize,
    timeout: Duration,
    predicate: F,
) -> (usize, CapturedRequest)
where
    F: Fn(&CapturedRequest) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let requests = receiver.snapshot();
        for (index, request) in requests.iter().enumerate().skip(start_index) {
            if predicate(request) {
                return (index, request.clone());
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "等待 Webhook 请求超时（start={start_index}，已收到 {} 个请求）",
                requests.len()
            );
        }
        thread::sleep(Duration::from_millis(80));
    }
}

fn wait_for_delivery<F>(port: u16, admin_cookie: &str, timeout: Duration, predicate: F) -> Value
where
    F: Fn(&Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let (status, _, body) = http_json(
            port,
            "GET",
            "/api/console/integrations/webhooks",
            None,
            &[("Cookie", admin_cookie)],
        );
        assert_eq!(status, 200, "{body}");
        let data = json_body(&body);
        if let Some(found) = data["deliveries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| predicate(item))
        {
            return found.clone();
        }
        if Instant::now() >= deadline {
            panic!("等待 Webhook 投递状态超时：{body}");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn verify_signature(secret: &str, request: &CapturedRequest) -> bool {
    let timestamp = request
        .headers
        .get("x-hivepost-timestamp")
        .cloned()
        .unwrap_or_default();
    let provided = request
        .headers
        .get("x-hivepost-signature")
        .cloned()
        .unwrap_or_default();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(&request.body);
    let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    provided == expected
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhooks_reuse_host_and_plugin_events_sign_retry_rotate_and_audit() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 webhooks_reuse_host_and_plugin_events_sign_retry_rotate_and_audit：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    write_publisher_plugin(&site);
    let receiver = LocalReceiver::start();
    let (_guard, port) = spawn_site(&site);
    install_site(port, &db);
    let (admin_cookie, admin_csrf) = login_admin(port);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    // 安装并启用插件、授予 read-local，使插件自定义事件可用。
    for (method, path, body) in [
        (
            "POST",
            "/api/platform/admin/plugins/install",
            Some(json!({ "sourceId": PUBLISHER_ID }).to_string()),
        ),
        (
            "POST",
            &format!("/api/platform/admin/plugins/{PUBLISHER_ID}/enable"),
            Some("{}".to_string()),
        ),
        (
            "POST",
            &format!("/api/platform/admin/plugins/{PUBLISHER_ID}/permissions/read-local/grant"),
            Some("{}".to_string()),
        ),
    ] {
        let (status, _, response) = http_json(port, method, path, body.as_deref(), &admin_headers);
        assert_eq!(status, 200, "{path} 失败：{response}");
    }

    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/webhooks",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    assert_eq!(initial["webhooks"], json!([]));
    assert_eq!(initial["deliveries"], json!([]));
    let catalog = initial["eventKinds"].as_array().unwrap();
    assert!(catalog
        .iter()
        .any(|item| item["kind"] == "task.succeeded" && item["source"] == "host"));
    let plugin_kind = catalog
        .iter()
        .find(|item| item["kind"] == CUSTOM_EVENT_KIND)
        .unwrap_or_else(|| panic!("事件目录缺少插件自定义事件：{body}"));
    assert_eq!(plugin_kind["source"], "plugin");
    assert_eq!(plugin_kind["pluginId"], PUBLISHER_ID);
    assert_eq!(plugin_kind["available"], true);
    assert_eq!(initial["limits"]["maxAttempts"], 3);

    // 配置校验。
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/integrations/webhooks",
        Some(
            &json!({ "name": "x", "url": receiver.url("/hook"), "eventKinds": ["task.succeeded"] })
                .to_string(),
        ),
        &admin_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    for (payload, code) in [
        (
            json!({ "name": "bad-url", "url": "http://example.com/hook", "eventKinds": ["task.succeeded"] }),
            "webhook.url-http",
        ),
        (
            json!({ "name": "bad-scheme", "url": "ftp://example.com/hook", "eventKinds": ["task.succeeded"] }),
            "webhook.url",
        ),
        (
            json!({ "name": "bad-kind", "url": receiver.url("/hook"), "eventKinds": ["unknown.event"] }),
            "webhook.eventKinds",
        ),
        (
            json!({ "name": " ", "url": receiver.url("/hook"), "eventKinds": ["task.succeeded"] }),
            "webhook.name",
        ),
    ] {
        let (status, _, body) = http_json(
            port,
            "POST",
            "/api/console/integrations/webhooks",
            Some(&payload.to_string()),
            &admin_headers,
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], code, "{body}");
    }

    // 创建健康订阅：同时订阅宿主事件与插件自定义事件。
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/integrations/webhooks",
        Some(
            &json!({
                "name": "healthy",
                "url": receiver.url("/hook"),
                "eventKinds": ["task.succeeded", CUSTOM_EVENT_KIND],
                "enabled": true
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let created = json_body(&body);
    let healthy_id = created["webhook"]["webhookId"]
        .as_str()
        .unwrap()
        .to_string();
    let secret1 = created["secret"].as_str().unwrap().to_string();
    assert!(secret1.starts_with("whsec_"));
    assert_eq!(created["webhook"]["secretVersion"], 1);
    assert_eq!(created["webhook"]["secretHint"].as_str().unwrap().len(), 6);
    let wh_state_path = site.join("data/ops/webhooks.json");
    let wh_state = fs::read_to_string(&wh_state_path).unwrap();
    assert!(!wh_state.contains(&secret1), "状态文件不得包含密钥原文");
    assert!(wh_state.contains("secretCiphertext"));

    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/webhooks",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(&secret1), "列表接口不得回显密钥");
    assert_eq!(json_body(&body)["webhooks"].as_array().unwrap().len(), 1);

    // 创建失败订阅（/fail 返回 500）验证重试。
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/integrations/webhooks",
        Some(
            &json!({
                "name": "failing",
                "url": receiver.url("/fail"),
                "eventKinds": [CUSTOM_EVENT_KIND]
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let created_fail = json_body(&body);
    let failing_id = created_fail["webhook"]["webhookId"]
        .as_str()
        .unwrap()
        .to_string();
    let secret_fail = created_fail["secret"].as_str().unwrap().to_string();

    // 宿主事件：ops task-run 发布 task.succeeded -> worker 投递到 /hook。
    let (ok, stdout, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--task",
        "notifications.compact",
    ]);
    assert!(ok, "task-run 失败：{stderr}\n{stdout}");
    let (_, task_request) = wait_for_request(&receiver, 0, Duration::from_secs(8), |request| {
        request.path == "/hook"
            && request.body_json().get("kind").and_then(Value::as_str) == Some("task.succeeded")
    });
    assert!(verify_signature(&secret1, &task_request));
    assert!(task_request.headers.contains_key("x-hivepost-timestamp"));
    assert_eq!(
        task_request.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let task_body = task_request.body_json();
    let task_delivery_id = task_body["deliveryId"].as_str().unwrap().to_string();
    assert!(task_delivery_id.starts_with("whd_"));
    assert!(task_body["atMs"].as_u64().unwrap() > 0);
    assert!(task_body["payload"].is_object());

    let delivered = wait_for_delivery(port, &admin_cookie, Duration::from_secs(8), |item| {
        item["deliveryId"] == task_delivery_id
    });
    assert_eq!(delivered["status"], "delivered");
    assert_eq!(delivered["attempt"], 1);
    assert_eq!(delivered["lastHttpStatus"], 200);
    assert_eq!(delivered["webhookId"], healthy_id);
    assert_eq!(delivered["payloadSha256"].as_str().unwrap().len(), 64);
    assert!(delivered["payloadBytes"].as_u64().unwrap() > 0);
    assert!(delivered["attempts"][0].get("errorCode").is_none());
    assert!(!site
        .join("data/ops/webhook-payloads")
        .join(format!("{task_delivery_id}.json"))
        .exists());
    let wh_state_after_task = fs::read_to_string(&wh_state_path).unwrap();
    assert!(!wh_state_after_task.contains(&secret1));
    assert!(!wh_state_after_task.contains("task.succeeded\":{\"taskId"));

    // 插件自定义事件：经控制台代发布触发健康订阅（签名成功）与失败订阅（重试 3 次后失败）。
    let publish_body = json!({
        "pluginId": PUBLISHER_ID,
        "eventId": "order-created",
        "payload": { "orderId": "wh-42", "total": 7 }
    })
    .to_string();
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/events/publish",
        Some(&publish_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let published = json_body(&body);
    assert_eq!(published["event"]["kind"], CUSTOM_EVENT_KIND);

    let (_, plugin_request) = wait_for_request(&receiver, 0, Duration::from_secs(8), |request| {
        request.path == "/hook"
            && request.body_json().get("kind").and_then(Value::as_str) == Some(CUSTOM_EVENT_KIND)
    });
    assert!(verify_signature(&secret1, &plugin_request));
    let plugin_body = plugin_request.body_json();
    assert_eq!(plugin_body["payload"]["orderId"], "wh-42");
    let plugin_delivery_id = plugin_body["deliveryId"].as_str().unwrap().to_string();

    let (fail_pos, fail_request) =
        wait_for_request(&receiver, 0, Duration::from_secs(8), |request| {
            request.path == "/fail"
                && request.body_json().get("kind").and_then(Value::as_str)
                    == Some(CUSTOM_EVENT_KIND)
        });
    assert!(verify_signature(&secret_fail, &fail_request));

    let failed_delivery = wait_for_delivery(port, &admin_cookie, Duration::from_secs(12), |item| {
        item["eventKind"] == CUSTOM_EVENT_KIND
            && item["webhookId"] == failing_id
            && item["status"] == "failed"
    });
    assert_eq!(failed_delivery["attempt"], 3);
    assert_eq!(failed_delivery["lastHttpStatus"], 500);
    assert_eq!(failed_delivery["lastErrorCode"], "webhook.status");
    let failed_attempts = failed_delivery["attempts"].as_array().unwrap();
    assert_eq!(failed_attempts.len(), 3);
    assert_eq!(failed_attempts[0]["status"], "retrying");
    assert_eq!(failed_attempts[1]["status"], "retrying");
    assert_eq!(failed_attempts[2]["status"], "failed");
    assert!(failed_attempts
        .iter()
        .all(|attempt| attempt["httpStatus"] == 500));
    let healthy_plugin_delivery =
        wait_for_delivery(port, &admin_cookie, Duration::from_secs(8), |item| {
            item["deliveryId"] == plugin_delivery_id
        });
    assert_eq!(healthy_plugin_delivery["status"], "delivered");

    // 手动测试投递：不写事件总线，只向该订阅发送测试模板。
    let (status, _, body) = http_json(
        port,
        "POST",
        &format!("/api/console/integrations/webhooks/{healthy_id}/test"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let tested = json_body(&body);
    assert_eq!(tested["ok"], true);
    assert_eq!(tested["status"], "delivered");
    assert_eq!(tested["httpStatus"], 200);
    let test_delivery_id = tested["deliveryId"].as_str().unwrap().to_string();
    let (test_pos, test_request) =
        wait_for_request(&receiver, fail_pos + 1, Duration::from_secs(5), |request| {
            request.path == "/hook"
                && request
                    .body_json()
                    .get("payload")
                    .and_then(|payload| payload.get("test"))
                    .and_then(Value::as_bool)
                    == Some(true)
        });
    assert!(verify_signature(&secret1, &test_request));
    assert_eq!(test_request.body_json()["payload"]["test"], true);
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/webhooks",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let tested_delivery = json_body(&body)["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["deliveryId"] == test_delivery_id)
        .cloned()
        .unwrap();
    assert_eq!(tested_delivery["status"], "delivered");

    // 轮换密钥：新密钥立刻用于后续签名，状态文件不含明文。
    let (status, _, body) = http_json(
        port,
        "POST",
        &format!("/api/console/integrations/webhooks/{healthy_id}/rotate-secret"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let rotated = json_body(&body);
    let secret2 = rotated["secret"].as_str().unwrap().to_string();
    assert!(secret2.starts_with("whsec_"));
    assert_ne!(secret2, secret1);
    assert_eq!(rotated["webhook"]["secretVersion"], 2);
    let rotated_state = fs::read_to_string(&wh_state_path).unwrap();
    assert!(!rotated_state.contains(&secret2));
    assert!(!rotated_state.contains(&secret1));
    let (status, _, body) = http_json(
        port,
        "POST",
        &format!("/api/console/integrations/webhooks/{healthy_id}/test"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["ok"], true);
    let (_, rotated_request) =
        wait_for_request(&receiver, test_pos + 1, Duration::from_secs(5), |request| {
            request.path == "/hook"
                && request
                    .body_json()
                    .get("payload")
                    .and_then(|payload| payload.get("test"))
                    .and_then(Value::as_bool)
                    == Some(true)
        });
    assert!(verify_signature(&secret2, &rotated_request));
    assert!(!verify_signature(&secret1, &rotated_request));

    // 更新（停用）失败订阅并删除。
    let (status, _, body) = http_json(
        port,
        "POST",
        &format!("/api/console/integrations/webhooks/{failing_id}"),
        Some(
            &json!({
                "name": "failing-disabled",
                "enabled": false,
                "eventKinds": [CUSTOM_EVENT_KIND]
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let updated = json_body(&body);
    assert_eq!(updated["webhook"]["name"], "failing-disabled");
    assert_eq!(updated["webhook"]["enabled"], false);

    // 集成接口展示配置与投递（不泄露密钥）。
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/integrations/tokens",
        Some(
            &json!({
                "name": "webhook-reader",
                "scopes": ["events.read", "webhooks.read"],
                "expiresInSecs": 3600
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let token = json_body(&body)["token"].as_str().unwrap().to_string();
    let bearer = format!("Bearer {token}");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/webhooks",
        None,
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(&secret1) && !body.contains(&secret2) && !body.contains(&secret_fail));
    let api_webhooks = json_body(&body);
    assert_eq!(api_webhooks["webhooks"].as_array().unwrap().len(), 2);
    assert!(api_webhooks["eventKinds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == CUSTOM_EVENT_KIND));
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/webhooks/deliveries",
        None,
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let api_deliveries = json_body(&body);
    assert!(api_deliveries["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["status"] == "failed" && item["webhookId"] == failing_id));
    assert!(!body.contains("wh-42"), "投递记录不应含载荷正文");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/integrations/v1/events",
        None,
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let api_events = json_body(&body);
    assert!(api_events["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == CUSTOM_EVENT_KIND));

    let (status, _, body) = http_json(
        port,
        "DELETE",
        &format!("/api/console/integrations/webhooks/{failing_id}"),
        None,
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http_json(
        port,
        "DELETE",
        &format!("/api/console/integrations/webhooks/{failing_id}"),
        None,
        &admin_headers,
    );
    assert_eq!(status, 404, "{body}");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/integrations/webhooks",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["webhooks"].as_array().unwrap().len(), 1);

    // 审计：配置变更与测试动作有记录，且不含密钥或令牌原文。
    let audit = audit_events(port, &admin_cookie, "integration.webhook");
    let events = audit["events"].as_array().unwrap();
    for action in [
        "integration.webhook.create",
        "integration.webhook.update",
        "integration.webhook.rotate-secret",
        "integration.webhook.test",
        "integration.webhook.delete",
    ] {
        assert!(
            events
                .iter()
                .any(|event| event["action"] == action && event["outcome"] == "success"),
            "缺少 {action} 成功审计：{audit}"
        );
    }
    assert!(events.iter().any(|event| {
        event["action"] == "integration.webhook.create" && event["outcome"] == "failure"
    }));
    let audit_raw = audit.to_string();
    assert!(!audit_raw.contains(&secret1));
    assert!(!audit_raw.contains(&secret2));
    assert!(!audit_raw.contains(&secret_fail));
    assert!(!audit_raw.contains(&token));
}
