//! R3 成员侧 Agent 工作台验收（真实 PostgreSQL + 站点进程 + 本地假 OpenAI 兼容模型）：
//! `/workspace` 内工作台入口与 `/api/agent/*` 成员 API——成员本人对话/运行/流式回复/
//! 工具审批/取消重试/上下文检索可用；跨成员与管理员内容越权一律 404；控制台接口保持 403；
//! 缺 CSRF 403；受限会话 403；只读配置不可改；审计沿用 agent.* 且补齐操作者/归属、不含正文。

mod support;

use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;
use tokio_postgres::NoTls;

const ADMIN_USERNAME: &str = "member_agent_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-MemberAgent-2026";
const ADMIN_EMAIL: &str = "member_agent_owner@example.com";
const MEMBER_A_USERNAME: &str = "agent_member_a";
const MEMBER_A_PASSWORD: &str = "Cedar-Vault-Pass-MemberAgent-A-2026";
const MEMBER_B_USERNAME: &str = "agent_member_b";
const MEMBER_B_PASSWORD: &str = "Birch-Vault-Pass-MemberAgent-B-2026";
const API_KEY: &str = "sk-member-agent-secret-9f3a";

const SECRET_USER: &str = "SECRET-USER-BODY-R3";
const SECRET_REPLY: &str = "SECRET-ASSISTANT-REPLY-R3";
const SECRET_STREAM: &str = "SECRET-STREAM-BODY-R3";
const SECRET_TOOL_INPUT: &str = "SECRET-TOOL-INPUT-R3";
const SECRET_TOOL_REPLY: &str = "SECRET-TOOL-REPLY-R3";
const SECRET_CONTEXT_SNIPPET: &str = "SECRET-CONTEXT-SNIPPET-R3";
const SECRET_CANCEL_INPUT: &str = "SECRET-CANCEL-INPUT-R3";
const SECRET_RETRY_REPLY: &str = "SECRET-RETRY-REPLY-R3";
const SECRET_DENY_INPUT: &str = "SECRET-DENY-INPUT-R3";
const SECRET_DENY_REPLY: &str = "SECRET-DENY-REPLY-R3";
const SECRET_SCOPE_REPLY: &str = "SECRET-SCOPE-REPLY-R3";

/* -------------------- 假 OpenAI 兼容模型服务 -------------------- */

#[derive(Clone)]
struct FakeRequest {
    body: Value,
}

struct FakeReply {
    status: u16,
    body: Value,
}

struct FakeModelState {
    requests: Vec<FakeRequest>,
    replies: VecDeque<FakeReply>,
}

struct FakeModel {
    port: u16,
    state: Arc<Mutex<FakeModelState>>,
    stop: Arc<AtomicBool>,
}

impl FakeModel {
    fn push_reply(&self, body: Value) {
        self.state
            .lock()
            .unwrap()
            .replies
            .push_back(FakeReply { status: 200, body });
    }

    fn requests(&self) -> Vec<FakeRequest> {
        self.state.lock().unwrap().requests.clone()
    }
}

impl Drop for FakeModel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn assistant_text(content: &str) -> Value {
    json!({
        "model": "fake-model",
        "choices": [{ "message": { "role": "assistant", "content": content } }],
        "usage": { "prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8 }
    })
}

fn assistant_tool_calls(calls: &[(&str, &str, Value)]) -> Value {
    let tool_calls: Vec<Value> = calls
        .iter()
        .map(|(id, name, arguments)| {
            json!({
                "id": id,
                "type": "function",
                "function": { "name": name, "arguments": arguments.to_string() }
            })
        })
        .collect();
    json!({
        "model": "fake-model",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": tool_calls
            }
        }],
        "usage": { "prompt_tokens": 7, "completion_tokens": 4, "total_tokens": 11 }
    })
}

fn spawn_fake_model() -> FakeModel {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let state = Arc::new(Mutex::new(FakeModelState {
        requests: Vec::new(),
        replies: VecDeque::new(),
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let state_clone = state.clone();
    let stop_clone = stop.clone();
    thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    handle_fake_model(stream, &state_clone);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    FakeModel { port, state, stop }
}

fn handle_fake_model(mut stream: TcpStream, state: &Arc<Mutex<FakeModelState>>) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let _request_line = lines.next().unwrap_or("");
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body_raw = raw[header_end + 4..].to_vec();
    while body_raw.len() < content_length {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => body_raw.extend_from_slice(&buf[..n]),
        }
    }
    body_raw.truncate(content_length);
    let body: Value = serde_json::from_slice(&body_raw).unwrap_or(Value::Null);
    let reply = {
        let mut guard = state.lock().unwrap();
        guard.requests.push(FakeRequest { body });
        guard.replies.pop_front().unwrap_or(FakeReply {
            status: 500,
            body: json!({ "error": { "message": "no scripted reply" } }),
        })
    };
    let body_text = reply.body.to_string();
    let reason = if reply.status == 200 { "OK" } else { "Error" };
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        reply.status,
        reason,
        body_text.len(),
        body_text
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

/* -------------------- 站点进程与 HTTP 客户端 -------------------- */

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
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_LOG_LEVEL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_ADMIN_PATH")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_PUBLISHER_REGISTRY")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().expect("spawn hivepost-server --site-dir");
    let guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20), "hivepost-server --site-dir");
    (guard, port)
}

fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < raw.len() {
        let Some(line_end) = raw[offset..]
            .windows(2)
            .position(|window| window == b"\r\n")
        else {
            break;
        };
        let line = String::from_utf8_lossy(&raw[offset..offset + line_end]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        offset += line_end + 2;
        if size == 0 {
            break;
        }
        let end = (offset + size).min(raw.len());
        out.extend_from_slice(&raw[offset..end]);
        offset = (end + 2).min(raw.len());
    }
    out
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    let payload = body.unwrap_or("");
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
    request.push_str(payload);
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(response.len());
    let head = String::from_utf8_lossy(&response[..split]).to_string();
    let body_start = (split + 4).min(response.len());
    let raw_body = &response[body_start..];
    let body_bytes = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    let body = String::from_utf8_lossy(&body_bytes).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, body)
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

fn login(port: u16, username: &str, password: &str) -> (String, String, Value) {
    let payload = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&payload), &[]);
    assert_eq!(status, 200, "登录失败（{username}）：{body}");
    let cookie = cookie_from_head(&head);
    let parsed = json_body(&body);
    let csrf = parsed["csrfToken"].as_str().unwrap().to_string();
    (cookie, csrf, parsed)
}

fn last_run(conversation: &Value) -> &Value {
    conversation["runs"]
        .as_array()
        .and_then(|runs| runs.last())
        .expect("对话应包含运行记录")
}

fn messages_of(conversation: &Value) -> &Vec<Value> {
    conversation["messages"]
        .as_array()
        .expect("对话应包含消息数组")
}

fn ndjson_events(body: &str) -> Vec<Value> {
    body.lines()
        .filter(|line| !line.trim().is_empty())
        .map(json_body)
        .collect()
}

async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_agent_workbench_isolation_audit_and_readonly_config() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 member_agent_workbench_isolation_audit_and_readonly_config：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);
    let model = spawn_fake_model();

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "成员 Agent 站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    let (admin_cookie, admin_csrf, admin_login) = login(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert_eq!(admin_login["redirectTo"], "/console");
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    for (username, password) in [
        (MEMBER_A_USERNAME, MEMBER_A_PASSWORD),
        (MEMBER_B_USERNAME, MEMBER_B_PASSWORD),
    ] {
        let create = json!({
            "username": username,
            "password": password,
            "instanceAdmin": false,
            "workspaceRole": "workspace_viewer",
        })
        .to_string();
        let (status, _, body) = http(
            port,
            "POST",
            "/api/platform/admin/accounts",
            Some(&create),
            &admin_headers,
        );
        assert_eq!(status, 200, "创建成员失败：{body}");
    }
    let (member_a_cookie, member_a_csrf, member_a_login) =
        login(port, MEMBER_A_USERNAME, MEMBER_A_PASSWORD);
    assert_eq!(member_a_login["redirectTo"], "/space/agent_member_a");
    let member_a_id = member_a_login["user"]["id"].as_str().unwrap().to_string();
    let member_a_headers = [
        ("Cookie", member_a_cookie.as_str()),
        ("X-Hivepost-CSRF", member_a_csrf.as_str()),
    ];
    let member_a_only = [("Cookie", member_a_cookie.as_str())];
    let (member_b_cookie, member_b_csrf, member_b_login) =
        login(port, MEMBER_B_USERNAME, MEMBER_B_PASSWORD);
    assert_eq!(member_b_login["redirectTo"], "/space/agent_member_b");
    let member_b_id = member_b_login["user"]["id"].as_str().unwrap().to_string();
    let member_b_headers = [
        ("Cookie", member_b_cookie.as_str()),
        ("X-Hivepost-CSRF", member_b_csrf.as_str()),
    ];
    let member_b_only = [("Cookie", member_b_cookie.as_str())];

    // 配置模型网关（仅实例管理员可写）。
    let base_url = format!("http://127.0.0.1:{}/v1", model.port);
    let save = json!({
        "baseUrl": base_url,
        "model": "fake-model",
        "apiKey": API_KEY,
        "timeoutMs": 8000,
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/gateway",
        Some(&save),
        &admin_headers,
    );
    assert_eq!(status, 200, "保存模型网关失败：{body}");

    // 1) 入口契约：成员 Agent 工作台在 `/workspace` 内（无需新路径，登录 next 白名单不变）；
    //    未登录 `/workspace` 302 `/login?next=%2Fworkspace`，`/api/agent` 401。
    let (status, head, _) = http(port, "GET", "/workspace", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "/login?next=%2Fworkspace");
    let (status, _, body) = http(port, "GET", "/api/agent", None, &[]);
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");
    let (status, head, body) = http(port, "GET", "/workspace", None, &member_a_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(header_line(&head, "cache-control"), "no-store");
    assert!(body.contains("data-app-view=\"workspace\""), "{body}");
    assert!(body.contains("Agent 工作台"), "{body}");
    let app_js_path = body
        .split("src=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_string();
    let (status, _, app_js) = http(port, "GET", &app_js_path, None, &[]);
    assert_eq!(status, 200, "{app_js}");
    for marker in [
        "agent-workbench",
        "/api/agent",
        "/api/agent/conversations",
        "agent-workbench-title",
        "agent-conversation-list",
        "agent-message-form",
        "agent-pending-approve",
        "agent-pending-deny",
        "agent-cancel-run",
        "agent-retry-run",
        "nav-agent-view",
        "nav-agent-link",
        "agentNdjsonFetch",
        "agentNdjsonFetch(path, body || {}",
        "{ text: text }",
        "agent-cancel-stream",
        "agent-msg-actions",
        "agentJoin",
    ] {
        assert!(app_js.contains(marker), "app.js 缺少 {marker}");
    }
    for page in ["/studio", "/account"] {
        let (status, _, body) = http(port, "GET", page, None, &member_a_only);
        assert_eq!(status, 200, "{page}：{body}");
        assert!(
            body.contains("href=\"/workspace#agent-workbench\""),
            "{page} 应提供 Agent 工作台导航：{body}"
        );
        assert!(body.contains("Agent 工作台"), "{body}");
    }

    // 2) 成员 Agent 总览与只读配置：可读不可改；模型网关不泄露 API Key。
    let (status, _, body) = http(port, "GET", "/api/agent", None, &member_a_only);
    assert_eq!(status, 200, "{body}");
    let overview = json_body(&body);
    assert_eq!(overview["scope"], "member");
    assert_eq!(overview["accountId"], member_a_id.as_str());
    assert_eq!(overview["conversations"], json!([]));
    assert_eq!(overview["gateway"]["configured"], true);
    assert_eq!(overview["gateway"]["config"]["apiKeySet"], true);
    assert!(!body.contains(API_KEY), "成员总览不得包含 API Key");
    assert_eq!(overview["toolPolicy"]["mode"], "manual");
    // 最小权限：成员策略视图里可自动批准的宿主工具只剩成员安全白名单 context-search。
    assert_eq!(
        overview["toolPolicy"]["autoApprovedTools"],
        json!(["host__context-search"])
    );
    assert_eq!(overview["readOnly"]["gateway"], true);
    assert_eq!(overview["readOnly"]["toolPolicy"], true);
    assert_eq!(overview["readOnly"]["context"], true);
    assert_eq!(overview["readOnly"]["scheduledTasks"], true);
    assert_eq!(overview["readOnly"]["desktopBridge"], true);
    assert!(overview["limits"]["maxConversations"].as_u64().unwrap() >= 20);
    for path in [
        "/api/agent/gateway",
        "/api/agent/policy",
        "/api/agent/context",
        "/api/agent/tools",
        "/api/agent/scheduled",
        "/api/agent/bridge",
    ] {
        let (status, _, body) = http(port, "GET", path, None, &member_a_only);
        assert_eq!(status, 200, "{path}：{body}");
        assert!(!body.contains(API_KEY), "{path} 不得包含 API Key");
    }
    // 最小权限：成员工具目录（总览与 /api/agent/tools 一致）只暴露成员安全子集——
    // 宿主仅 host__context-search；实例级工具（system-health/audit-query/backup-status/users-list）
    // 与桌面桥能力都不出现；控制台管理员的完整目录不受影响。
    let tool_names = |value: &Value| -> Vec<String> {
        value["tools"]
            .as_array()
            .expect("应返回工具目录")
            .iter()
            .filter_map(|tool| tool["name"].as_str().map(str::to_string))
            .collect()
    };
    let member_tools = tool_names(&overview);
    assert!(
        member_tools.contains(&"host__context-search".to_string()),
        "成员工具目录应包含 host__context-search：{member_tools:?}"
    );
    for hidden in [
        "host__system-health",
        "host__audit-query",
        "host__backup-status",
        "host__users-list",
    ] {
        assert!(
            !member_tools.contains(&hidden.to_string()),
            "成员工具目录不得暴露实例级工具 {hidden}：{member_tools:?}"
        );
    }
    assert!(
        member_tools
            .iter()
            .all(|name| !name.starts_with("desktop__")),
        "成员工具目录不得暴露桌面桥能力：{member_tools:?}"
    );
    let (status, _, body) = http(port, "GET", "/api/agent/tools", None, &member_a_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(tool_names(&json_body(&body)), member_tools);
    let (status, _, body) = http(port, "GET", "/api/console/agent", None, &admin_headers);
    assert_eq!(status, 200, "{body}");
    let admin_tools = tool_names(&json_body(&body));
    for name in [
        "host__system-health",
        "host__audit-query",
        "host__backup-status",
        "host__users-list",
        "host__context-search",
    ] {
        assert!(
            admin_tools.contains(&name.to_string()),
            "控制台管理员工具目录应保留 {name}：{admin_tools:?}"
        );
    }
    for (method, path) in [
        ("POST", "/api/agent/gateway"),
        ("POST", "/api/agent/gateway/test"),
        ("POST", "/api/agent/policy"),
        ("POST", "/api/agent/context"),
        ("POST", "/api/agent/scheduled"),
        ("POST", "/api/agent/bridge/nodes"),
    ] {
        let (status, _, body) = http(
            port,
            method,
            path,
            Some(&json!({ "mode": "auto-read-host" }).to_string()),
            &member_a_headers,
        );
        assert_eq!(status, 403, "{path}：{body}");
        assert_eq!(json_body(&body)["code"], "agent.read-only", "{path}");
    }
    // 控制台接口继续 403 console.forbidden（含 /api/console/agent*）。
    for (method, path, payload) in [
        ("GET", "/api/console/agent", None),
        (
            "POST",
            "/api/console/agent/policy",
            Some(json!({ "mode": "manual" })),
        ),
        ("POST", "/api/console/agent/conversations", Some(json!({}))),
        ("GET", "/api/console/agent/gateway", None),
    ] {
        let (status, _, body) = http(
            port,
            method,
            path,
            payload.as_ref().map(|value| value.to_string()).as_deref(),
            &member_a_headers,
        );
        assert_eq!(status, 403, "{path}：{body}");
        assert_eq!(json_body(&body)["code"], "console.forbidden", "{path}");
    }
    // 成员访问 `/console` 仍被送回公开个人空间。
    let (status, head, _) = http(port, "GET", "/console", None, &member_a_only);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "/space/agent_member_a");

    // 3) 写请求需要 CSRF：缺 CSRF 403 auth.csrf。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent/conversations",
        Some("{}"),
        &member_a_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");

    // 4) 成员 A 创建对话（归属本人 account_id）、改名、发送消息（含流式）。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent/conversations",
        Some(&json!({ "title": "成员 A 的对话" }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv_a = json_body(&body)["conversation"].clone();
    let conv_a_id = conv_a["id"].as_str().unwrap().to_string();
    assert_eq!(conv_a["accountId"], member_a_id.as_str());
    assert_eq!(conv_a["title"], "成员 A 的对话");

    let rename_path = format!("/api/agent/conversations/{conv_a_id}/rename");
    let (status, _, body) = http(
        port,
        "POST",
        &rename_path,
        Some(&json!({ "title": "改名后的对话" }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["conversation"]["title"], "改名后的对话");
    let (status, _, body) = http(
        port,
        "POST",
        &rename_path,
        Some(&json!({ "title": "缺 CSRF" }).to_string()),
        &member_a_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http(
        port,
        "POST",
        &rename_path,
        Some(&json!({ "title": "   " }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.title");

    model.push_reply(assistant_text(SECRET_REPLY));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/messages"),
        Some(&json!({ "text": format!("你好 {SECRET_USER}") }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv = json_body(&body)["conversation"].clone();
    assert_eq!(last_run(&conv)["status"], "completed");
    let messages = messages_of(&conv);
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[1]["content"], SECRET_REPLY);

    // 流式端点：NDJSON start/done（假模型返回普通 JSON，走非流式回退解析）。
    model.push_reply(assistant_text("流式回复完成"));
    let (status, head, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/messages?stream=1"),
        Some(&json!({ "text": SECRET_STREAM }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        header_line(&head, "content-type").starts_with("application/x-ndjson"),
        "{head}"
    );
    let events = ndjson_events(&body);
    assert!(
        events.iter().any(|event| event["type"] == "start"),
        "{body}"
    );
    let done = events
        .iter()
        .find(|event| event["type"] == "done")
        .unwrap_or_else(|| panic!("流式响应缺少 done 事件：{body}"));
    assert_eq!(
        last_run(&done["conversation"])["status"],
        "completed",
        "{body}"
    );

    // 4.5) 上下文来源（管理员配置）：发布一篇内容并启用 content 来源，
    //      供成员可用工具 host__context-search 检索与后续运行上下文装配。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(
            &json!({
                "typeKey": "post",
                "title": "星云观测指南",
                "slug": "member-agent-context-nebula",
                "excerpt": format!("星云观测摘要 {SECRET_CONTEXT_SNIPPET}"),
                "body": "星云观测记录：观测 指南 正文",
                "fields": {},
                "termIds": [],
                "status": "published",
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/context",
        Some(&json!({ "sources": ["content"], "maxChars": 1000 }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 5) 工具审批：模型请求成员可用的宿主只读工具（context-search）→ 等待审批 →
    //    成员本人在自己对话中批准并执行 → 继续运行。
    model.push_reply(assistant_tool_calls(&[(
        "call_ctx_1",
        "host__context-search",
        json!({ "query": "星云" }),
    )]));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/messages"),
        Some(&json!({ "text": format!("检索站点内容 {SECRET_TOOL_INPUT}") }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let waiting = json_body(&body)["conversation"].clone();
    let waiting_run = last_run(&waiting);
    assert_eq!(waiting_run["status"], "waiting_approval");
    let run_id = waiting_run["runId"].as_str().unwrap().to_string();
    let pending = waiting_run["pending"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    let invocation_id = pending[0]["invocationId"].as_str().unwrap().to_string();
    assert!(
        invocation_id.starts_with("tool-"),
        "宿主工具调用编号：{invocation_id}"
    );

    // 跨成员越权：B 看不到 A 的对话，且对 A 的对话/运行/待审批调用所有动词一律 404。
    let (status, _, body) = http(port, "GET", "/api/agent", None, &member_b_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["conversations"], json!([]));
    for (method, path, payload) in [
        ("GET", format!("/api/agent/conversations/{conv_a_id}"), None),
        (
            "POST",
            format!("/api/agent/conversations/{conv_a_id}/rename"),
            Some(json!({ "title": "越权改名" }).to_string()),
        ),
        (
            "POST",
            format!("/api/agent/conversations/{conv_a_id}/messages"),
            Some(json!({ "text": "越权消息" }).to_string()),
        ),
        (
            "POST",
            format!("/api/agent/conversations/{conv_a_id}/runs/{run_id}/continue"),
            Some(json!({}).to_string()),
        ),
        (
            "POST",
            format!("/api/agent/conversations/{conv_a_id}/runs/{run_id}/cancel"),
            Some(json!({}).to_string()),
        ),
        (
            "POST",
            format!("/api/agent/conversations/{conv_a_id}/runs/{run_id}/retry"),
            Some(json!({}).to_string()),
        ),
        (
            "POST",
            format!(
                "/api/agent/conversations/{conv_a_id}/runs/{run_id}/pending/{invocation_id}/approve"
            ),
            Some(json!({}).to_string()),
        ),
        (
            "POST",
            format!(
                "/api/agent/conversations/{conv_a_id}/runs/{run_id}/pending/{invocation_id}/deny"
            ),
            Some(json!({}).to_string()),
        ),
        (
            "DELETE",
            format!("/api/agent/conversations/{conv_a_id}"),
            None,
        ),
    ] {
        let (status, _, body) = http(port, method, &path, payload.as_deref(), &member_b_headers);
        assert_eq!(status, 404, "越权 {method} {path}：{body}");
        assert_eq!(json_body(&body)["code"], "agent.not-found", "{path}");
    }

    // 成员 A 批准并执行本人待审批调用，然后继续运行。
    let (status, _, body) = http(
        port,
        "POST",
        &format!(
            "/api/agent/conversations/{conv_a_id}/runs/{run_id}/pending/{invocation_id}/approve"
        ),
        Some(&json!({}).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let approved = json_body(&body);
    assert_eq!(approved["approved"], true);
    assert_eq!(approved["executed"], true);
    assert_eq!(approved["tool"], "host__context-search");

    model.push_reply(assistant_text(SECRET_TOOL_REPLY));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/runs/{run_id}/continue"),
        Some(&json!({}).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv = json_body(&body)["conversation"].clone();
    assert_eq!(last_run(&conv)["status"], "completed");
    assert_eq!(
        messages_of(&conv).last().unwrap()["content"],
        SECRET_TOOL_REPLY
    );

    // 管理员在控制台创建的对话对成员 A 同样不可见（越权 404）。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let admin_conv_id = json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/agent/conversations/{admin_conv_id}"),
        None,
        &member_a_only,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.not-found");

    // 成员 B 创建自己的对话：归属 B，A 不可见；A 的列表不包含 B 或管理员的对话。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent/conversations",
        Some(&json!({ "title": "成员 B 的对话" }).to_string()),
        &member_b_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv_b = json_body(&body)["conversation"].clone();
    assert_eq!(conv_b["accountId"], member_b_id.as_str());
    let conv_b_id = conv_b["id"].as_str().unwrap().to_string();
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/agent/conversations/{conv_b_id}"),
        None,
        &member_a_only,
    );
    assert_eq!(status, 404, "{body}");
    let (status, _, body) = http(port, "GET", "/api/agent", None, &member_a_only);
    assert_eq!(status, 200, "{body}");
    let list = json_body(&body);
    let ids: Vec<&str> = list["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(ids, vec![conv_a_id.as_str()], "{ids:?}");
    let (status, _, body) = http(port, "GET", "/api/agent", None, &member_b_only);
    assert_eq!(status, 200, "{body}");
    let list_b = json_body(&body);
    let ids_b: Vec<&str> = list_b["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(ids_b, vec![conv_b_id.as_str()]);

    // 6) 上下文检索复用：管理员配置上下文来源后，成员运行自动装配带引用元信息的上下文；
    //    片段只进入本次模型请求，不写入对话/运行状态/审计。
    let (status, _, body) = http(port, "GET", "/api/agent/context", None, &member_a_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["sources"], json!(["content"]));

    model.push_reply(assistant_text("星云上下文已处理"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/messages"),
        Some(&json!({ "text": "帮我看看 星云 观测 指南" }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    // 上下文装配的片段只进入本次模型请求：运行记录（含上下文元信息）不含片段正文；
    // 对话消息里可见的片段只来自成员已批准执行的 host__context-search 工具结果本身。
    assert!(
        !json_body(&body)["conversation"]["runs"]
            .to_string()
            .contains(SECRET_CONTEXT_SNIPPET),
        "运行记录不得包含上下文片段正文：{body}"
    );
    let conv = json_body(&body)["conversation"].clone();
    let context_meta = &last_run(&conv)["context"];
    assert_eq!(context_meta["sources"], json!(["content"]));
    assert!(
        context_meta["items"]
            .as_array()
            .map(|items| !items.is_empty())
            .unwrap_or(false),
        "运行上下文元信息应包含引用：{context_meta}"
    );
    let requests = model.requests();
    let last_request = requests.last().expect("应至少有一次模型请求");
    let prompt_messages = last_request.body["messages"].as_array().unwrap();
    assert_eq!(prompt_messages[0]["role"], "system");
    assert!(
        prompt_messages[0]["content"]
            .as_str()
            .unwrap_or("")
            .contains(SECRET_CONTEXT_SNIPPET),
        "上下文片段应只作为临时 system 消息发给模型"
    );

    // 6.5) 成员运行生命周期复用：取消（等待审批中）、重试（已取消最近运行）与拒绝工具调用。
    model.push_reply(assistant_tool_calls(&[(
        "call_cancel_1",
        "host__context-search",
        json!({ "query": "星云" }),
    )]));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/messages"),
        Some(&json!({ "text": format!("取消运行测试 {SECRET_CANCEL_INPUT}") }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let waiting = json_body(&body)["conversation"].clone();
    let cancel_run_id = last_run(&waiting)["runId"].as_str().unwrap().to_string();
    assert_eq!(last_run(&waiting)["status"], "waiting_approval");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/runs/{cancel_run_id}/cancel"),
        Some(&json!({}).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let cancelled = json_body(&body)["conversation"].clone();
    assert_eq!(last_run(&cancelled)["status"], "cancelled");
    assert_eq!(last_run(&cancelled)["error"], "agent.cancelled");
    assert!(
        messages_of(&cancelled)
            .iter()
            .any(|msg| msg["role"] == "tool" && msg["toolName"] == "host__context-search"),
        "取消运行应补齐工具占位消息：{cancelled}"
    );

    model.push_reply(assistant_text(SECRET_RETRY_REPLY));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/runs/{cancel_run_id}/retry"),
        Some(&json!({}).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let retried = json_body(&body)["conversation"].clone();
    assert_eq!(last_run(&retried)["status"], "completed");
    assert_eq!(last_run(&retried)["retriedFrom"], cancel_run_id.as_str());
    assert_eq!(
        messages_of(&retried).last().unwrap()["content"],
        SECRET_RETRY_REPLY
    );

    model.push_reply(assistant_tool_calls(&[(
        "call_deny_1",
        "host__context-search",
        json!({ "query": "星云" }),
    )]));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/messages"),
        Some(&json!({ "text": format!("拒绝工具测试 {SECRET_DENY_INPUT}") }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let waiting = json_body(&body)["conversation"].clone();
    let deny_run_id = last_run(&waiting)["runId"].as_str().unwrap().to_string();
    let deny_invocation = last_run(&waiting)["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!(
            "/api/agent/conversations/{conv_a_id}/runs/{deny_run_id}/pending/{deny_invocation}/deny"
        ),
        Some(&json!({}).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let denied = json_body(&body);
    assert_eq!(denied["denied"], true);
    assert_eq!(denied["executed"], false);
    model.push_reply(assistant_text(SECRET_DENY_REPLY));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/runs/{deny_run_id}/continue"),
        Some(&json!({}).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let denied_conv = json_body(&body)["conversation"].clone();
    assert_eq!(last_run(&denied_conv)["status"], "completed");
    assert_eq!(
        messages_of(&denied_conv).last().unwrap()["content"],
        SECRET_DENY_REPLY
    );

    // 6.6) 最小权限：成员运行请求实例级宿主工具时，工具对其不可见即不可调用——
    //      不登记待审批、不自动批准、不产生 agent.tool.request 审计，而是即时回填「工具不存在或当前不可用」后完成运行。
    for (call_id, tool_name, args) in [
        ("call_scope_users", "host__users-list", json!({})),
        (
            "call_scope_audit",
            "host__audit-query",
            json!({ "actionPrefix": "agent." }),
        ),
        ("call_scope_backup", "host__backup-status", json!({})),
        ("call_scope_health", "host__system-health", json!({})),
    ] {
        model.push_reply(assistant_tool_calls(&[(call_id, tool_name, args)]));
        model.push_reply(assistant_text(SECRET_SCOPE_REPLY));
        let (status, _, body) = http(
            port,
            "POST",
            &format!("/api/agent/conversations/{conv_a_id}/messages"),
            Some(&json!({ "text": format!("尝试调用实例级工具 {tool_name}") }).to_string()),
            &member_a_headers,
        );
        assert_eq!(status, 200, "{tool_name}：{body}");
        let conv = json_body(&body)["conversation"].clone();
        assert_eq!(
            last_run(&conv)["status"],
            "completed",
            "{tool_name} 不应因实例级工具中断运行：{conv}"
        );
        assert!(
            last_run(&conv)["pending"]
                .as_array()
                .map(|items| items.is_empty())
                .unwrap_or(true),
            "{tool_name} 不得登记为待审批调用：{conv}"
        );
        let tool_message = messages_of(&conv)
            .iter()
            .rev()
            .find(|msg| msg["role"] == "tool" && msg["toolName"] == tool_name)
            .unwrap_or_else(|| panic!("{tool_name} 应回填工具不可用消息：{conv}"));
        assert!(
            tool_message["content"]
                .as_str()
                .unwrap_or("")
                .contains("工具不存在或当前不可用"),
            "{tool_name} 应即时回填工具不可用：{tool_message}"
        );
        assert_eq!(
            messages_of(&conv).last().unwrap()["content"],
            SECRET_SCOPE_REPLY,
            "{tool_name} 回填错误后运行应继续完成：{conv}"
        );
    }

    // 6.7) 纵深防御：即便对话里存在伪造/遗留的实例级待审批调用（把待审批工具名改成 host__users-list），
    //      成员批准或拒绝一律 403 agent.tool-forbidden 并记失败审计、执行标记为 false；
    //      还原为成员安全工具后，成员仍可正常批准并执行。
    model.push_reply(assistant_tool_calls(&[(
        "call_tamper_1",
        "host__context-search",
        json!({ "query": "星云" }),
    )]));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/messages"),
        Some(&json!({ "text": "审批越权校验" }).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let waiting = json_body(&body)["conversation"].clone();
    assert_eq!(last_run(&waiting)["status"], "waiting_approval");
    let tamper_run_id = last_run(&waiting)["runId"].as_str().unwrap().to_string();
    let tamper_invocation = last_run(&waiting)["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let state_path = site.join("data/ops/agent.json");
    let rewrite_pending_tool = |tool_name: &str| {
        let raw = std::fs::read_to_string(&state_path).expect("读取 agent.json");
        let mut state: Value = serde_json::from_str(&raw).expect("解析 agent.json");
        let conversation = state["conversations"]
            .as_array_mut()
            .expect("agent.json 应包含 conversations")
            .iter_mut()
            .find(|conv| conv["id"] == conv_a_id.as_str())
            .expect("agent.json 应包含成员对话");
        let run = conversation["runs"]
            .as_array_mut()
            .expect("对话应包含 runs")
            .iter_mut()
            .find(|run| run["runId"] == tamper_run_id.as_str())
            .expect("对话应包含待审批运行");
        let pending = run["pending"]
            .as_array_mut()
            .expect("运行应包含 pending")
            .iter_mut()
            .find(|item| item["invocationId"] == tamper_invocation.as_str())
            .expect("运行应包含待审批调用");
        pending["toolName"] = json!(tool_name);
        std::fs::write(&state_path, serde_json::to_string(&state).unwrap())
            .expect("写回 agent.json");
    };
    rewrite_pending_tool("host__users-list");
    for suffix in ["approve", "deny"] {
        let (status, _, body) = http(
            port,
            "POST",
            &format!(
                "/api/agent/conversations/{conv_a_id}/runs/{tamper_run_id}/pending/{tamper_invocation}/{suffix}"
            ),
            Some(&json!({}).to_string()),
            &member_a_headers,
        );
        assert_eq!(status, 403, "伪造实例级工具 {suffix}：{body}");
        assert_eq!(json_body(&body)["code"], "agent.tool-forbidden", "{body}");
    }
    rewrite_pending_tool("host__context-search");
    let (status, _, body) = http(
        port,
        "POST",
        &format!(
            "/api/agent/conversations/{conv_a_id}/runs/{tamper_run_id}/pending/{tamper_invocation}/approve"
        ),
        Some(&json!({}).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "还原为成员安全工具后应可批准：{body}");
    let approved = json_body(&body);
    assert_eq!(approved["approved"], true);
    assert_eq!(approved["executed"], true);
    assert_eq!(approved["tool"], "host__context-search");
    model.push_reply(assistant_text("越权校验后继续完成"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent/conversations/{conv_a_id}/runs/{tamper_run_id}/continue"),
        Some(&json!({}).to_string()),
        &member_a_headers,
    );
    assert_eq!(status, 200, "{body}");
    let tamper_done = json_body(&body)["conversation"].clone();
    assert_eq!(last_run(&tamper_done)["status"], "completed");

    // 7) 审计：沿用 agent.* 动作，补齐操作者/归属，只记元信息、不记消息/回复/工具输入输出/上下文片段。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=agent.&limit=100",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let events = audit["events"].as_array().unwrap();
    for expected in [
        "agent.conversation.create",
        "agent.conversation.rename",
        "agent.message.send",
        "agent.run.completed",
        "agent.tool.request",
        "agent.tool.approve",
        "agent.tool.deny",
        "agent.run.cancelled",
        "agent.run.retry",
        "agent.context.assemble",
        "agent.context.update",
    ] {
        assert!(
            events.iter().any(|event| event["action"] == expected),
            "审计缺少 {expected}"
        );
    }
    let member_events: Vec<&Value> = events
        .iter()
        .filter(|event| {
            event["detail"]["ownerAccountId"] == member_a_id.as_str()
                || event["detail"]["actorAccountId"] == member_a_id.as_str()
        })
        .collect();
    assert!(!member_events.is_empty(), "应记录成员操作者/归属审计");
    assert!(
        member_events.iter().any(|event| {
            event["action"] == "agent.message.send"
                && event["detail"]["ownerAccountId"] == member_a_id.as_str()
                && event["detail"]["actorAccountId"] == member_a_id.as_str()
        }),
        "成员消息发送审计应带操作者与归属：{member_events:?}"
    );
    assert!(
        member_events.iter().any(|event| {
            event["action"] == "agent.tool.approve"
                && event["detail"]["ownerAccountId"] == member_a_id.as_str()
                && event["detail"]["tool"] == "host__context-search"
        }),
        "成员工具审批审计应带操作者与归属：{member_events:?}"
    );
    // 最小权限审计：实例级宿主工具从未被登记为待审批调用（无 agent.tool.request）；
    // 伪造的 host__users-list 审批尝试只留下失败审计（reason=agent.tool-forbidden，不执行）。
    let instance_tools = [
        "host__system-health",
        "host__audit-query",
        "host__backup-status",
        "host__users-list",
    ];
    for event in events {
        if event["action"] == "agent.tool.request" {
            let tool = event["detail"]["tool"].as_str().unwrap_or("");
            assert!(
                !instance_tools.contains(&tool),
                "成员对话不应为实例级工具登记待审批调用：{event}"
            );
        }
    }
    assert!(
        !events.iter().any(|event| {
            event["action"] != "agent.tool.approve"
                && event["action"] != "agent.tool.deny"
                && instance_tools.contains(&event["detail"]["tool"].as_str().unwrap_or(""))
        }),
        "实例级工具只应出现在被拒绝的审批/拒绝尝试审计里"
    );
    let forbidden_events: Vec<&Value> = events
        .iter()
        .filter(|event| {
            (event["action"] == "agent.tool.approve" || event["action"] == "agent.tool.deny")
                && event["detail"]["tool"] == "host__users-list"
        })
        .collect();
    assert_eq!(
        forbidden_events.len(),
        2,
        "伪造实例级工具的批准与拒绝尝试都应记录审计：{forbidden_events:?}"
    );
    assert!(
        forbidden_events.iter().all(|event| {
            event["outcome"] == "failure"
                && event["detail"]["reason"] == "agent.tool-forbidden"
                && event["detail"]["result"] == "forbidden"
                && event["detail"]["ownerAccountId"] == member_a_id.as_str()
        }),
        "伪造实例级工具的审批尝试应记录失败审计：{forbidden_events:?}"
    );
    for secret in [
        API_KEY,
        SECRET_USER,
        SECRET_REPLY,
        SECRET_STREAM,
        SECRET_TOOL_INPUT,
        SECRET_TOOL_REPLY,
        SECRET_CONTEXT_SNIPPET,
        SECRET_CANCEL_INPUT,
        SECRET_RETRY_REPLY,
        SECRET_DENY_INPUT,
        SECRET_DENY_REPLY,
        SECRET_SCOPE_REPLY,
    ] {
        assert!(!body.contains(secret), "审计不得包含正文或密钥（{secret}）");
    }
    // 落盘状态归属：agent.json 中的对话带 accountId；状态文件不含 API Key。
    let state_text = std::fs::read_to_string(site.join("data/ops/agent.json")).unwrap_or_default();
    assert!(
        state_text.contains(&format!("\"accountId\":\"{member_a_id}\"")),
        "agent.json 应记录对话归属：{state_text}"
    );
    assert!(!state_text.contains(API_KEY));

    // 8) 成员删除本人对话成功；再读 404。
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/agent/conversations/{conv_b_id}"),
        None,
        &member_b_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["deleted"], true);
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/agent/conversations/{conv_b_id}"),
        None,
        &member_b_only,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.not-found");

    // 9) SQL 归属表：成员对话在 `agent_conversations` 落库 account_id；删除对话同步清理归属行。
    let client = connect(db.app_url()).await;
    let owner_row: Option<String> = client
        .query_opt(
            "SELECT account_id FROM hivepost_platform.agent_conversations WHERE id = $1",
            &[&conv_a_id],
        )
        .await
        .unwrap()
        .map(|row| row.get(0));
    assert_eq!(owner_row.as_deref(), Some(member_a_id.as_str()));
    let deleted_row = client
        .query_opt(
            "SELECT 1 FROM hivepost_platform.agent_conversations WHERE id = $1",
            &[&conv_b_id],
        )
        .await
        .unwrap();
    assert!(deleted_row.is_none(), "删除对话应同步清理归属行");

    // 10) 受限会话（既有实例管理员需先改密）：`/workspace` 页面可打开，但 `/api/agent*` 一律 403
    //    `auth.password-change-required`（与既有受限会话守卫一致）；成员 API 也覆盖该会话类型。
    let updated = client
        .execute(
            "UPDATE hivepost_platform.accounts SET password_policy_version = 0 WHERE username = $1",
            &[&ADMIN_USERNAME],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1);
    let (restricted_cookie, restricted_csrf, restricted_login) =
        login(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert_eq!(restricted_login["passwordChangeRequired"], true);
    assert_eq!(
        restricted_login["redirectTo"],
        "/account?onboarding=password"
    );
    let restricted_headers = [
        ("Cookie", restricted_cookie.as_str()),
        ("X-Hivepost-CSRF", restricted_csrf.as_str()),
    ];
    let (status, _, body) = http(port, "GET", "/workspace", None, &restricted_headers);
    assert_eq!(status, 200, "{body}");
    for (method, path, payload) in [
        ("GET", "/api/agent", None),
        (
            "POST",
            "/api/agent/conversations",
            Some(json!({}).to_string()),
        ),
        (
            "GET",
            &format!("/api/agent/conversations/{conv_a_id}") as &str,
            None,
        ),
    ] {
        let (status, _, body) = http(port, method, path, payload.as_deref(), &restricted_headers);
        assert_eq!(status, 403, "{path}：{body}");
        assert_eq!(
            json_body(&body)["code"],
            "auth.password-change-required",
            "{path}"
        );
    }
}
