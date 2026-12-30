//! Agent 桌面桥契约 v1 集成测试（真实 PostgreSQL + 本地假 OpenAI 兼容模型服务 + 假桌面节点）：
//! 节点配对令牌只回显一次/仅存哈希 → 节点 register 声明本地能力（含保险柜能力）→ Agent 工具目录出现
//! `desktop__<nodeId>__<capability>` → 模型请求保险柜能力 → 桥任务待确认 → 控制台批准 → 节点 poll 领取 →
//! 节点提交脱敏摘要对象（服务端强制 vault 结果为对象）→ 继续运行回填模型完成 → 拒绝路径 →
//! 撤销节点后令牌失效、工具消失、调用已撤销工具即时回填错误 → 审计与状态不含令牌/明文/结果正文。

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

const ADMIN_USERNAME: &str = "bridge_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Bridge-2026";
const ADMIN_EMAIL: &str = "bridge_owner@example.com";
const MEMBER_USERNAME: &str = "bridge_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Bridge-2026";
const API_KEY: &str = "sk-bridge-secret-key-3f21";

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
    let text = String::from_utf8_lossy(&response).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_desktop_bridge_contract_end_to_end() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 agent_desktop_bridge_contract_end_to_end：未配置 PostgreSQL 测试环境");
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
        "siteName": "桌面桥测试站",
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

    // 1) 初始桌面桥视图：契约 v1、无节点无任务。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent/bridge",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    assert_eq!(initial["contractVersion"], 1);
    assert_eq!(initial["nodes"], json!([]));
    assert_eq!(initial["jobs"], json!([]));
    assert_eq!(initial["endpoints"]["poll"], "/api/agent-bridge/v1/poll");

    // 2) 配对节点：令牌只回显一次，状态文件与后续视图不含令牌明文。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/bridge/nodes",
        Some(&json!({ "name": "设计师的 MacBook" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let created = json_body(&body);
    let node_id = created["node"]["nodeId"].as_str().unwrap().to_string();
    assert_eq!(node_id, "node-000001");
    let node_token = created["token"].as_str().unwrap().to_string();
    assert!(node_token.starts_with("hbnode_"), "{node_token}");
    assert!(created["tokenNotice"].is_string());
    assert!(!fs::read_to_string(site.join("data/ops/agent-bridge.json"))
        .unwrap_or_default()
        .contains(&node_token));
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent/bridge",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(&node_token), "桥视图不得回显节点令牌");
    assert_eq!(json_body(&body)["nodes"][0]["registered"], false);

    // 3) 节点注册：缺/错令牌 401，有效令牌声明本地能力（含保险柜能力）。
    let register_body = json!({
        "capabilities": [
            {
                "id": "vault-note",
                "title": "写入保险柜笔记",
                "purpose": "在桌面本地保险柜记录一条笔记并只回传脱敏摘要",
                "sideEffect": "local-write",
                "vault": true,
                "input": {
                    "type": "object",
                    "required": ["text"],
                    "additionalProperties": false,
                    "properties": { "text": { "type": "string", "minLength": 1, "maxLength": 40 } }
                }
            },
            {
                "id": "open-dir",
                "title": "读取本机目录摘要",
                "purpose": "读取本机目录名称摘要（不含文件内容）",
                "sideEffect": "read",
                "vault": false,
                "input": { "type": "object", "properties": {}, "additionalProperties": false }
            }
        ]
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent-bridge/v1/register",
        Some(&register_body),
        &[],
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "bridge.auth");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent-bridge/v1/register",
        Some(&register_body),
        &[("Authorization", "Bearer wrong-token")],
    );
    assert_eq!(status, 401, "{body}");
    let bearer = format!("Bearer {node_token}");
    let node_auth = [("Authorization", bearer.as_str())];
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent-bridge/v1/register",
        Some(&register_body),
        &node_auth,
    );
    assert_eq!(status, 200, "{body}");
    let registered = json_body(&body);
    assert_eq!(registered["ok"], true);
    assert_eq!(registered["nodeId"], node_id.as_str());
    assert_eq!(registered["capabilities"], 2);

    // 4) Agent 工具目录出现桌面能力工具（desktop__<nodeId>__<capabilityId>）。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let agent_view = json_body(&body);
    let tool_names: Vec<String> = agent_view["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        tool_names.contains(&"desktop__node-000001__vault-note".to_string()),
        "{tool_names:?}"
    );
    assert!(tool_names.contains(&"desktop__node-000001__open-dir".to_string()));
    let bridge_tool = agent_view["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "desktop__node-000001__vault-note")
        .unwrap();
    assert_eq!(bridge_tool["bridge"], true);
    assert_eq!(bridge_tool["vault"], true);
    assert_eq!(bridge_tool["sourceType"], "desktop");
    assert_eq!(agent_view["toolPolicy"]["mode"], "manual");

    // 配置模型网关。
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

    // 5) 模型请求保险柜能力 → 桥任务待确认（不立即领取），运行等待审批。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv1 = json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(
        200,
        assistant_tool_calls(&[(
            "call_1",
            "desktop__node-000001__vault-note",
            json!({ "text": "机密内容" }),
        )]),
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages"),
        Some(&json!({ "text": "把这条记到保险柜" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    let run = last_run(conversation);
    assert_eq!(run["status"], "waiting_approval");
    let job_id = run["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(job_id.starts_with("bridge-"), "{job_id}");
    assert_eq!(
        run["pending"][0]["toolName"],
        "desktop__node-000001__vault-note"
    );
    let run_id = run["runId"].as_str().unwrap().to_string();
    let requests = model.requests();
    let tool_defs = requests[0].body["tools"].as_array().unwrap();
    let vault_tool = tool_defs
        .iter()
        .find(|tool| tool["function"]["name"] == "desktop__node-000001__vault-note")
        .expect("模型工具定义应包含桌面保险柜能力");
    assert!(vault_tool["function"]["description"]
        .as_str()
        .unwrap()
        .contains("保险柜能力"));

    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/agent/bridge/jobs/{job_id}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let job_detail = json_body(&body);
    assert_eq!(job_detail["job"]["status"], "pending_confirmation");
    assert_eq!(job_detail["job"]["vault"], true);
    assert_eq!(job_detail["input"], json!({ "text": "机密内容" }));

    // 未批准前节点 poll 领取不到任务。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent-bridge/v1/poll",
        Some("{}"),
        &node_auth,
    );
    assert_eq!(status, 200, "{body}");
    assert!(json_body(&body)["job"].is_null(), "{body}");

    // 等待期间不允许向同一对话发送新消息。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages"),
        Some(&json!({ "text": "再发一条" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.run-active");

    // 6) 控制台批准 → 节点领取 → 提交脱敏摘要（保险柜结果必须是对象）。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/bridge/jobs/{job_id}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["job"]["status"], "queued");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/bridge/jobs/{job_id}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "bridge.state");

    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent-bridge/v1/poll",
        Some("{}"),
        &node_auth,
    );
    assert_eq!(status, 200, "{body}");
    let polled = json_body(&body);
    let job = &polled["job"];
    assert_eq!(job["jobId"], job_id.as_str());
    assert_eq!(job["capabilityId"], "vault-note");
    assert_eq!(job["vault"], true);
    assert_eq!(job["input"], json!({ "text": "机密内容" }));
    assert!(job["resultEndpoint"].as_str().unwrap().contains(&job_id));

    // 保险柜能力回传非对象结果被服务端拒绝。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent-bridge/v1/jobs/{job_id}/result"),
        Some(&json!({ "status": "completed", "result": "明文泄露" }).to_string()),
        &node_auth,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "bridge.result");
    // 回传脱敏摘要对象（明文留在桌面）。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent-bridge/v1/jobs/{job_id}/result"),
        Some(
            &json!({
                "status": "completed",
                "result": { "ok": true, "summary": "已在本机保险柜记录 1 条笔记" }
            })
            .to_string(),
        ),
        &node_auth,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["status"], "completed");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/agent-bridge/v1/jobs/{job_id}/result"),
        Some(&json!({ "status": "completed", "result": { "ok": true } }).to_string()),
        &node_auth,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "bridge.state");

    // 7) 继续运行把摘要回填模型并完成；任务输入已清理，只保留结果哈希/字节数。
    model.push_reply(200, assistant_text("笔记已记下。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/runs/{run_id}/continue"),
        Some("{}"),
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
    assert_eq!(roles, vec!["user", "assistant", "tool", "assistant"]);
    let tool_content = messages[2]["content"].as_str().unwrap();
    assert!(
        tool_content.contains("已在本机保险柜记录"),
        "{tool_content}"
    );
    assert_eq!(messages[3]["content"], "笔记已记下。");
    let requests = model.requests();
    let followup = requests.last().unwrap().body["messages"]
        .as_array()
        .unwrap();
    let followup_tool = followup
        .iter()
        .find(|message| message["role"] == "tool" && message["tool_call_id"] == "call_1")
        .expect("继续运行应回填桌面节点结果");
    let followup_payload: Value =
        serde_json::from_str(followup_tool["content"].as_str().unwrap()).unwrap();
    assert_eq!(followup_payload["summary"], "已在本机保险柜记录 1 条笔记");
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/agent/bridge/jobs/{job_id}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let completed_job = json_body(&body);
    assert_eq!(completed_job["job"]["status"], "completed");
    assert!(completed_job["job"]["resultBytes"].as_u64().unwrap() > 0);
    assert_eq!(
        completed_job["job"]["resultSha256"].as_str().unwrap().len(),
        64
    );
    assert!(completed_job.get("input").is_none(), "完成后应清理输入载荷");

    // 8) 拒绝路径：新对话请求普通桌面能力 → 控制台拒绝 → 继续运行回填 capability.denied。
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
    model.push_reply(
        200,
        assistant_tool_calls(&[("call_2", "desktop__node-000001__open-dir", json!({}))]),
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv2}/messages"),
        Some(&json!({ "text": "看下本机目录" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let run = last_run(&detail["conversation"]).clone();
    assert_eq!(run["status"], "waiting_approval");
    let denied_job = run["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let denied_run = run["runId"].as_str().unwrap().to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/bridge/jobs/{denied_job}/deny"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["job"]["status"], "denied");
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/agent/bridge/jobs/{denied_job}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        json_body(&body).get("input").is_none(),
        "拒绝后应清理输入载荷"
    );
    model.push_reply(200, assistant_text("已取消。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv2}/runs/{denied_run}/continue"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    assert_eq!(last_run(conversation)["status"], "completed");
    let denied_tool = messages_of(conversation)
        .iter()
        .find(|message| message["toolCallId"] == "call_2")
        .expect("拒绝后应回填工具结果");
    assert!(denied_tool["content"]
        .as_str()
        .unwrap()
        .contains("capability.denied"));

    // 9) 撤销节点：令牌立即失效、工具从目录消失、调用已撤销工具即时回填 capability.not-found。
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/agent/bridge/nodes/{node_id}"),
        None,
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["deleted"], true);
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent-bridge/v1/poll",
        Some("{}"),
        &node_auth,
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "bridge.auth");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let tools_after: Vec<Value> = json_body(&body)["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|tool| tool["name"].as_str().unwrap_or("").starts_with("desktop__"))
        .cloned()
        .collect();
    assert!(tools_after.is_empty(), "撤销后工具应消失：{tools_after:?}");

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
        assistant_tool_calls(&[("call_3", "desktop__node-000001__open-dir", json!({}))]),
    );
    model.push_reply(200, assistant_text("桌面节点已撤销。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv3}/messages"),
        Some(&json!({ "text": "再试桌面工具" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    assert_eq!(last_run(conversation)["status"], "completed");
    let revoked_tool = messages_of(conversation)
        .iter()
        .find(|message| message["toolCallId"] == "call_3")
        .expect("已撤销工具应即时回填错误");
    assert!(revoked_tool["content"]
        .as_str()
        .unwrap()
        .contains("capability.not-found"));

    // 10) 审计与状态文件：只记元信息，不含令牌、输入明文与结果正文。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=agent.bridge.&limit=50",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let actions: Vec<String> = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["action"].as_str().unwrap_or("").to_string())
        .collect();
    for expected in [
        "agent.bridge.node.create",
        "agent.bridge.node.register",
        "agent.bridge.approve",
        "agent.bridge.deny",
        "agent.bridge.node.delete",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "审计缺少 {expected}：{actions:?}"
        );
    }
    assert!(!body.contains(&node_token), "审计不得包含节点令牌");
    assert!(!body.contains("机密内容"), "审计不得包含桥任务输入正文");
    assert!(
        !body.contains("已在本机保险柜记录"),
        "审计不得包含桌面节点结果正文"
    );
    let bridge_state = fs::read_to_string(site.join("data/ops/agent-bridge.json")).unwrap();
    assert_eq!(json_body(&bridge_state)["schema"], 1);
    assert!(!bridge_state.contains(&node_token));
    assert!(!bridge_state.contains("机密内容"));
    assert!(!bridge_state.contains("已在本机保险柜记录"));

    // 11) 普通成员 403；缺 CSRF 403；节点路由无会话也可用令牌访问（此处已撤销节点返回 401）。
    let create_member = json!({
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
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let member_login =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&member_login), &[]);
    assert_eq!(status, 200, "{body}");
    let member_cookie = cookie_from_head(&head);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent/bridge",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, _) = http(
        port,
        "POST",
        "/api/console/agent/bridge/nodes",
        Some(&json!({ "name": "x" }).to_string()),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "缺少 CSRF 应被拒绝");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/agent-bridge/v1/poll",
        Some("{}"),
        &[("Authorization", "Bearer hbnode_unknown")],
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "bridge.auth");
}
