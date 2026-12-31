//! Agent 站点上下文检索最小闭环集成测试（真实 PostgreSQL + 站点进程 + 本地假模型服务）：
//! 上下文来源配置（仅实例管理员 + CSRF、校验、持久化与审计）→ 运行装配（只读、脱敏、带来源引用、
//! 长度上限截断）→ 片段只随模型请求发送、不落对话/运行记录/审计/事件 → 宿主只读工具
//! `host__context-search` 复用统一能力面审批与审计 → 成员与缺 CSRF 拒绝。

mod support;

use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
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

const ADMIN_USERNAME: &str = "ctx_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Context-2026";
const ADMIN_EMAIL: &str = "ctx_owner@example.com";
const MEMBER_USERNAME: &str = "ctx_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Context-2026";
const API_KEY: &str = "sk-context-secret-key-4b28";
const EXCERPT_UNIQUE: &str = "EXCERPT-CONTEXT-UNIQUE";
const BUDGET_UNIQUE: &str = "BUDGET-CONTEXT-UNIQUE";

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
    fn push_reply(&self, status: u16, body: Value) {
        self.state
            .lock()
            .unwrap()
            .replies
            .push_back(FakeReply { status, body });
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
    let mut headers = HashMap::new();
    for line in head.split("\r\n").skip(1) {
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

fn http(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let (status, head, bytes) = http_raw(
        port,
        method,
        path,
        body.map(str::as_bytes),
        body.map(|_| "application/json"),
        headers,
    );
    (status, head, String::from_utf8_lossy(&bytes).to_string())
}

fn http_raw(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    content_type: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    let payload = body.unwrap_or(&[]);
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(value) = content_type {
        request.push_str(&format!("Content-Type: {value}\r\n"));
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

fn json_body(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("响应不是 JSON（{e}）：{body}"))
}

fn cookie_from_head(head: &str) -> String {
    head.split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
        .expect("响应应带会话 Cookie")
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

fn create_entry(
    port: u16,
    headers: &[(&str, &str)],
    title: &str,
    slug: &str,
    excerpt: &str,
    body: &str,
    status: &str,
) -> Value {
    let payload = json!({
        "typeKey": "post",
        "title": title,
        "slug": slug,
        "excerpt": excerpt,
        "body": body,
        "status": status,
    })
    .to_string();
    let (status_code, _, response) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&payload),
        headers,
    );
    assert_eq!(status_code, 200, "创建内容失败：{response}");
    json_body(&response)["entry"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_context_configuration_assembly_and_audit_boundaries() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 agent_context_configuration_assembly_and_audit_boundaries：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    let (_guard, port) = spawn_site(&site);
    let model = spawn_fake_model();

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "Agent 上下文测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    // 种子站点数据：已发布内容、草稿、媒体元数据、系统提醒。
    create_entry(
        port,
        &admin_headers,
        "Site Guide",
        "site-guide",
        &format!("Public excerpt {EXCERPT_UNIQUE} NebulaToken context sample"),
        "## Section\nBody text with NebulaToken details.",
        "published",
    );
    create_entry(
        port,
        &admin_headers,
        "Secret Draft",
        "secret-draft",
        "SecretDraftToken confidential draft",
        "Draft body must never be retrieved.",
        "draft",
    );
    let media_body = b"plain text media asset for context";
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=brand-notes.txt&alt=BrandMediaAlt",
        Some(media_body),
        Some("application/octet-stream"),
        &admin_headers,
    );
    assert_eq!(
        status,
        200,
        "上传媒体失败：{}",
        String::from_utf8_lossy(&bytes)
    );
    let media_sha = json_body(&String::from_utf8_lossy(&bytes))["asset"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let notices_dir = site.join("data/ops");
    fs::create_dir_all(&notices_dir).unwrap();
    fs::write(
        notices_dir.join("system-notices.json"),
        json!({
            "schema": 1,
            "nextSeq": 1,
            "notices": [{
                "id": "notice-000001",
                "atMs": 1_700_000_000_000u64,
                "kind": "system.upgrade.succeeded",
                "title": "Upgrade notice",
                "detail": "Upgrade summary StarNoticeKey details",
                "read": false
            }]
        })
        .to_string(),
    )
    .unwrap();

    // 1) 初始状态：上下文默认未启用，目录 3 个来源，宿主工具包含 context-search 且可自动批准。
    let (status, _, body) = http(port, "GET", "/api/console/agent", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    assert_eq!(initial["context"]["sources"], json!([]));
    assert_eq!(initial["context"]["configured"], false);
    assert_eq!(initial["context"]["maxChars"], 4000);
    let catalog: Vec<&str> = initial["context"]["catalog"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(catalog, vec!["content", "media", "notices"]);
    assert_eq!(initial["context"]["limits"]["maxItems"], 8);
    let tool_names: Vec<String> = initial["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(tool_names.iter().any(|name| name == "host__context-search"));
    let auto_tools: Vec<String> = initial["toolPolicy"]["autoApprovedTools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap_or("").to_string())
        .collect();
    assert!(auto_tools.iter().any(|name| name == "host__context-search"));

    // 2) 权限边界：普通成员 403，管理员缺 CSRF 403。
    let member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&member),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let member_login =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&member_login), &[]);
    assert_eq!(status, 200, "{body}");
    let member_cookie = cookie_from_head(&head);
    let member_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/context",
        Some(&json!({ "sources": ["content"] }).to_string()),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/context",
        Some(&json!({ "sources": ["content"] }).to_string()),
        &admin_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");

    // 3) 配置校验：未知来源 / 重复来源 / 越界长度一律 400 agent.context。
    for bad in [
        json!({ "sources": ["secret"] }),
        json!({ "sources": ["content", "content"] }),
        json!({ "sources": ["content"], "maxChars": 100 }),
        json!({ "sources": ["content"], "maxChars": 20000 }),
    ] {
        let (status, _, body) = http(
            port,
            "POST",
            "/api/console/agent/context",
            Some(&bad.to_string()),
            &admin_headers,
        );
        assert_eq!(status, 400, "{bad} → {body}");
        assert_eq!(json_body(&body)["code"], "agent.context");
    }

    // 4) 保存上下文配置（三来源 + 1200 字符上限），返回视图与 agent.json 落盘。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/context",
        Some(&json!({ "sources": ["content", "media", "notices"], "maxChars": 1200 }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let saved = json_body(&body);
    assert_eq!(saved["sources"], json!(["content", "media", "notices"]));
    assert_eq!(saved["configured"], true);
    assert_eq!(saved["maxChars"], 1200);
    let (status, _, body) = http(port, "GET", "/api/console/agent", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["context"]["sources"],
        json!(["content", "media", "notices"])
    );

    // 配置审计只含来源元信息。
    let (status, _, audit_body) = http(
        port,
        "GET",
        "/api/console/audit?action=agent.context&limit=50",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{audit_body}");
    assert!(audit_body.contains("agent.context.update"), "{audit_body}");
    assert!(audit_body.contains("content"), "{audit_body}");
    assert!(!audit_body.contains(EXCERPT_UNIQUE), "{audit_body}");

    // 5) 配置模型网关。
    let base_url = format!("http://127.0.0.1:{}/v1", model.port);
    let save_gateway = json!({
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
        Some(&save_gateway),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 6) 一次启用上下文的运行：模型请求首条为 system 上下文块（含三来源引用与片段），
    //    对话本身不保存上下文消息，运行记录只保存引用元信息与摘要，草稿不泄露。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some(&json!({ "title": "上下文检索" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv1 = json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(200, assistant_text("已根据站点上下文回答。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages"),
        Some(&json!({ "text": "请介绍 NebulaToken StarNoticeKey BrandMediaAlt" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    assert_eq!(last_run(conversation)["status"], "completed");
    let messages = messages_of(conversation);
    let roles: Vec<&str> = messages
        .iter()
        .map(|message| message["role"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(roles, vec!["user", "assistant"]);
    let conversation_text = conversation.to_string();
    assert!(
        !conversation_text.contains("站点上下文（只读检索结果"),
        "上下文块不得写入对话消息：{conversation_text}"
    );
    assert!(
        !conversation_text.contains(EXCERPT_UNIQUE),
        "对话不得保存上下文片段正文：{conversation_text}"
    );
    let requests = model.requests();
    let request = requests.last().expect("应调用模型");
    let sent = request.body["messages"].as_array().unwrap();
    assert_eq!(sent[0]["role"], "system");
    let system_text = sent[0]["content"].as_str().unwrap();
    assert!(
        system_text.contains("站点上下文（只读检索结果"),
        "{system_text}"
    );
    assert!(
        system_text.contains("[1] content:post/site-guide · Site Guide"),
        "{system_text}"
    );
    assert!(
        system_text.contains("content:post/site-guide") && system_text.contains(EXCERPT_UNIQUE),
        "system 上下文应含来源引用与片段：{system_text}"
    );
    assert!(
        system_text.contains("notice:notice-000001") && system_text.contains("StarNoticeKey"),
        "system 上下文应含系统提醒来源：{system_text}"
    );
    assert!(
        system_text.contains(&format!("media:{media_sha}")),
        "system 上下文应含媒体元数据来源：{system_text}"
    );
    assert!(system_text.chars().count() <= 1200, "超过长度上限");
    assert!(
        !system_text.contains("Secret Draft") && !system_text.contains("SecretDraftToken"),
        "草稿不得进入上下文：{system_text}"
    );
    assert_eq!(sent[1]["role"], "user");
    assert_eq!(sent[1]["content"], messages[0]["content"]);

    let run = last_run(conversation);
    let ctx = &run["context"];
    assert_eq!(ctx["sources"], json!(["content", "media", "notices"]));
    assert_eq!(ctx["truncated"], false);
    assert_eq!(ctx["chars"], system_text.chars().count() as u64);
    assert_eq!(ctx["digest"].as_str().unwrap().len(), 64);
    let items = ctx["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "{ctx}");
    let refs: Vec<String> = items
        .iter()
        .map(|item| item["ref"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        refs.contains(&"content:post/site-guide".to_string()),
        "{refs:?}"
    );
    assert!(
        refs.contains(&"notice:notice-000001".to_string()),
        "{refs:?}"
    );
    assert!(refs.contains(&format!("media:{media_sha}")), "{refs:?}");
    let meta_text = ctx.to_string();
    assert!(
        !meta_text.contains(EXCERPT_UNIQUE)
            && !meta_text.contains("StarNoticeKey")
            && !meta_text.contains("text/plain")
            && !meta_text.contains("字节")
            && !meta_text.contains("Upgrade summary"),
        "运行上下文元信息只留引用与摘要，不得落片段正文：{meta_text}"
    );
    assert!(items.iter().all(|item| {
        item["snippetSha256"]
            .as_str()
            .map(|s| s.len() == 64)
            .unwrap_or(false)
            && item["snippetChars"].as_u64().unwrap_or(0) > 0
    }));

    // 状态文件、审计与事件均不含上下文片段正文。
    let agent_state = fs::read_to_string(site.join("data/ops/agent.json")).unwrap();
    assert!(agent_state.contains("\"contextSources\""), "{agent_state}");
    assert!(agent_state.contains("\"contextMaxChars\""), "{agent_state}");
    assert!(
        !agent_state.contains(EXCERPT_UNIQUE)
            && !agent_state.contains("站点上下文（只读检索结果")
            && !agent_state.contains("Upgrade summary StarNoticeKey"),
        "agent.json 不得保存上下文片段正文"
    );
    let (status, _, audit_body) = http(
        port,
        "GET",
        "/api/console/audit?action=agent.context&limit=50",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{audit_body}");
    assert!(
        audit_body.contains("agent.context.assemble"),
        "{audit_body}"
    );
    assert!(
        audit_body.contains("content:post/site-guide"),
        "{audit_body}"
    );
    assert!(
        !audit_body.contains(EXCERPT_UNIQUE)
            && !audit_body.contains("站点上下文（只读检索结果")
            && !audit_body.contains("Upgrade summary StarNoticeKey"),
        "上下文审计只留元信息与摘要，不得落片段正文：{audit_body}"
    );
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap_or_default();
    assert!(
        !events_log.contains("站点上下文（只读检索结果") && !events_log.contains(EXCERPT_UNIQUE),
        "事件载荷不得包含上下文片段正文：{events_log}"
    );

    // 7) 长度上限截断：创建 3 条带长摘要的已发布内容，500 字符上限下截断并标记 truncated。
    for index in 1..=3 {
        let excerpt = format!(
            "BudgetKey {index} {BUDGET_UNIQUE} {}",
            "填充内容".repeat(30)
        );
        create_entry(
            port,
            &admin_headers,
            &format!("Budget doc {index}"),
            &format!("budget-{index}"),
            &excerpt,
            "Budget body",
            "published",
        );
    }
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/context",
        Some(&json!({ "sources": ["content"], "maxChars": 500 }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["sources"], json!(["content"]));
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv2 = json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(200, assistant_text("截断测试完成。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv2}/messages"),
        Some(&json!({ "text": "查找 BudgetKey 内容" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let run = last_run(&detail["conversation"]);
    assert_eq!(run["status"], "completed");
    let ctx = &run["context"];
    assert_eq!(ctx["sources"], json!(["content"]));
    assert_eq!(ctx["truncated"], true, "{ctx}");
    let chars = ctx["chars"].as_u64().unwrap() as usize;
    assert!(chars > 0 && chars <= 500, "chars={chars}");
    let system_text = model.requests().last().unwrap().body["messages"][0]["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(system_text.chars().count(), chars);
    assert!(
        system_text.contains("content:post/budget-"),
        "{system_text}"
    );
    let meta_text = ctx.to_string();
    assert!(!meta_text.contains(BUDGET_UNIQUE), "{meta_text}");

    // 8) 宿主只读工具复用统一能力面：auto-read-host 自动批准 host__context-search 并回填结果引用。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/context",
        Some(&json!({ "sources": ["content", "notices"], "maxChars": 1200 }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/policy",
        Some(&json!({ "mode": "auto-read-host" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv3 = json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(
        200,
        assistant_tool_calls(&[(
            "call_ctx_1",
            "host__context-search",
            json!({ "query": "NebulaToken", "source": "content", "limit": 2 }),
        )]),
    );
    model.push_reply(200, assistant_text("检索完成。"));
    let requests_before = model.requests().len();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv3}/messages"),
        Some(&json!({ "text": "用工具检索 NebulaToken" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    assert_eq!(last_run(conversation)["status"], "completed");
    let tool_message = messages_of(conversation)
        .iter()
        .find(|message| message["role"] == "tool" && message["toolCallId"] == "call_ctx_1")
        .expect("应有工具结果消息");
    let tool_text = tool_message["content"].as_str().unwrap();
    assert!(tool_text.contains("content:post/site-guide"), "{tool_text}");
    assert!(tool_text.contains(EXCERPT_UNIQUE), "{tool_text}");
    let requests = model.requests();
    assert_eq!(requests.len(), requests_before + 2);
    let second = &requests.last().unwrap().body["messages"]
        .as_array()
        .unwrap();
    let tool_feedback = second
        .iter()
        .find(|message| message["role"] == "tool" && message["tool_call_id"] == "call_ctx_1")
        .expect("第二次模型调用应回填工具结果");
    assert!(tool_feedback["content"]
        .as_str()
        .unwrap()
        .contains("content:post/site-guide"));
    let (status, _, body) = http(port, "GET", "/api/console/capabilities", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    let invocation = json_body(&body)["invocations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["actionId"] == "context-search" && item["caller"]["client"] == "agent")
        .cloned()
        .unwrap_or_else(|| panic!("能力面应有 context-search 调用记录：{body}"));
    assert_eq!(invocation["status"], "executed");
    assert_eq!(invocation["caller"]["source"], "model");
    assert_eq!(invocation["decidedBy"], "agent-policy");
    let (status, _, audit_body) = http(
        port,
        "GET",
        "/api/console/audit?action=agent.tool&limit=50",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{audit_body}");
    assert!(
        audit_body.contains("agent.tool.auto_approved"),
        "{audit_body}"
    );
    assert!(
        !audit_body.contains(EXCERPT_UNIQUE),
        "工具自动批准审计不得包含输出正文：{audit_body}"
    );

    // 9) 来源边界：未启用的来源不可通过工具检索；未启用任何来源时返回 context.disabled。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/context",
        Some(&json!({ "sources": ["content"] }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/capabilities/request",
        Some(
            &json!({
                "pluginId": "host",
                "actionId": "context-search",
                "input": { "query": "BrandMediaAlt", "source": "media" },
                "reason": "测试未启用来源"
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let inv_id = json_body(&body)["invocation"]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv_id}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv_id}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "context.source-disabled");
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/capabilities/invocations/{inv_id}"),
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["invocation"]["status"], "failed");
    assert_eq!(
        json_body(&body)["invocation"]["failure"],
        "context.source-disabled"
    );

    // 清空配置后禁用上下文：工具返回 context.disabled，且后续运行不注入 system 上下文。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/context",
        Some(&json!({ "sources": [] }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["configured"], false);
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/capabilities/request",
        Some(
            &json!({
                "pluginId": "host",
                "actionId": "context-search",
                "input": { "query": "NebulaToken" },
                "reason": "测试未启用上下文"
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let inv2 = json_body(&body)["invocation"]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv2}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv2}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "context.disabled");

    // 未启用上下文时保持既有行为：不注入 system 消息，运行无 context 字段。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/policy",
        Some(&json!({ "mode": "manual" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv4 = json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(200, assistant_text("无上下文运行完成。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv4}/messages"),
        Some(&json!({ "text": "普通问题" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    assert!(last_run(&detail["conversation"]).get("context").is_none());
    let sent = model.requests().last().unwrap().body["messages"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["role"], "user");
    assert_eq!(sent[0]["content"], "普通问题");
}
