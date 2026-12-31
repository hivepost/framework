//! Agent 第一方系统应用最小闭环集成测试（真实 PostgreSQL + 本地假 OpenAI 兼容模型服务）：
//! 模型网关配置（密钥只写不回显）/测试连接 → 对话发送 → 模型返回工具调用 → 宿主登记待确认
//! （调用方 model/agent）→ 控制台批准并执行 → 继续运行回填工具结果 → 模型给出最终回复；
//! 覆盖未知工具自动把错误回填给模型的循环、拒绝路径、模型鉴权失败、审计不含正文/密钥、
//! 非管理员 403 与缺 CSRF 403。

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

const ADMIN_USERNAME: &str = "agent_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Agent-2026";
const ADMIN_EMAIL: &str = "agent_owner@example.com";
const MEMBER_USERNAME: &str = "agent_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Agent-2026";
const API_KEY: &str = "sk-agent-secret-key-7c91";
const PLUGIN_ID: &str = "agent-demo";

/* -------------------- 假 OpenAI 兼容模型服务 -------------------- */

#[derive(Clone)]
struct FakeRequest {
    path: String,
    authorization: Option<String>,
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
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("").to_string();
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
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
        guard.requests.push(FakeRequest {
            path,
            authorization: headers.get("authorization").cloned(),
            body,
        });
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
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().expect("spawn hivepost-server --site-dir");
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

fn write_agent_demo_plugin(site: &Path) {
    let root: PathBuf = site.join("plugins").join(PLUGIN_ID);
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": PLUGIN_ID,
        "name": "Agent 演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.3.0",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "回显文本与读取 Agent 运行事件信封生成回执。" }
        ],
        "requires": [],
        "keeps": [],
        "main": "app/index.js",
        "actions": [
            {
                "id": "echo",
                "title": "回显文本",
                "purpose": "把输入文本原样回显并给出大写形式",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "required": ["text"],
                    "additionalProperties": false,
                    "properties": {
                        "text": { "type": "string", "minLength": 1, "maxLength": 40 }
                    }
                },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false,
                "binding": { "entry": "app" }
            },
            {
                "id": "on-event",
                "title": "运行完成回执",
                "purpose": "读取 Agent 运行完成事件信封并返回摘要",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "required": ["kind", "atMs", "payload"],
                    "additionalProperties": false,
                    "properties": {
                        "kind": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "atMs": { "type": "integer", "minimum": 0 },
                        "payload": { "type": "object" }
                    }
                },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false,
                "binding": { "entry": "app" }
            }
        ],
        "events": [
            {
                "id": "run-completed",
                "event": "agent.run.completed",
                "action": "on-event",
                "title": "运行完成回执",
                "purpose": "Agent 运行完成事件生成回执摘要"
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
  var action = req && req.action;
  var data = (req && req.input) || {};
  if (action === 'echo') {
    var text = String(data.text || '');
    return { echo: text, upper: text.toUpperCase(), action: 'echo' };
  }
  if (action === 'on-event') {
    var payload = data.payload && typeof data.payload === 'object' ? data.payload : {};
    return {
      handled: String(data.kind || ''),
      runId: String(payload.runId || ''),
      digest: host.sha256(String(data.kind || '') + '|' + String(payload.runId || ''))
    };
  }
  return { raw: String(input || '') };
}
"#,
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_gateway_and_tool_loop_end_to_end() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 agent_gateway_and_tool_loop_end_to_end：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    write_agent_demo_plugin(&site);
    let (_guard, port) = spawn_site(&site);
    let model = spawn_fake_model();

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "Agent 测试站",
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

    // 安装并启用演示插件，授予 read-local：提供插件动作 echo 与 agent.run.completed 只读订阅。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&json!({ "sourceId": PLUGIN_ID }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "安装插件失败：{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/enable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "启用插件失败：{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/read-local/grant"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "授予权限失败：{body}");

    // 1) 初始状态：网关未配置、宿主内置工具进入工具目录、暂无对话。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    assert_eq!(initial["gateway"]["configured"], false);
    assert_eq!(initial["gateway"]["config"]["apiKeySet"], false);
    assert_eq!(initial["toolPolicy"]["mode"], "manual");
    assert_eq!(initial["toolPolicy"]["modes"].as_array().unwrap().len(), 2);
    let auto_tools: Vec<&str> = initial["toolPolicy"]["autoApprovedTools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item.as_str())
        .collect();
    assert!(auto_tools.contains(&"host__system-health"));
    assert!(auto_tools.contains(&"host__backup-status"));
    assert!(!auto_tools.contains(&"agent-demo__echo"));
    assert_eq!(initial["conversations"], json!([]));
    let tool_names: Vec<String> = initial["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap_or("").to_string())
        .collect();
    for expected in [
        "host__system-health",
        "host__audit-query",
        "host__backup-status",
        "host__users-list",
        "agent-demo__echo",
    ] {
        assert!(
            tool_names.iter().any(|name| name == expected),
            "缺少 {expected}：{tool_names:?}"
        );
    }

    // 2) 未配置网关：可建对话，但发消息返回 409 agent.gateway-unconfigured；测试连接同样 409。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/gateway/test",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.gateway-unconfigured");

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
    assert!(conv1.starts_with("conv-"), "{conv1}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages"),
        Some(&json!({ "text": "你好" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.gateway-unconfigured");

    // 3) 保存模型网关（API Key 只写不回显；留空保持原值），测试连接携带 Bearer 令牌。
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
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(API_KEY), "保存响应不得回显 API Key：{body}");
    let saved = json_body(&body);
    assert_eq!(saved["configured"], true);
    assert_eq!(saved["config"]["apiKeySet"], true);
    assert_eq!(saved["config"]["baseUrl"], base_url);
    assert_eq!(saved["config"]["model"], "fake-model");
    assert_eq!(saved["config"]["timeoutMs"], 8000);

    let keep_key = json!({
        "baseUrl": base_url,
        "model": "fake-model",
        "apiKey": "",
        "timeoutMs": 8000,
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/gateway",
        Some(&keep_key),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["config"]["apiKeySet"], true);
    assert!(!body.contains(API_KEY));

    model.push_reply(200, assistant_text("OK"));
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/gateway/test",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let probe = json_body(&body);
    assert_eq!(probe["ok"], true);
    assert_eq!(probe["model"], "fake-model");
    let requests = model.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/v1/chat/completions");
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some(format!("Bearer {API_KEY}").as_str())
    );
    assert_eq!(requests[0].body["model"], "fake-model");
    assert_eq!(requests[0].body["messages"].as_array().unwrap().len(), 2);
    assert!(requests[0].body.get("tools").is_none());

    // 4) 发送消息：模型请求 host__system-health → 运行进入 waiting_approval，登记待确认调用。
    model.push_reply(
        200,
        assistant_tool_calls(&[("call_1", "host__system-health", json!({}))]),
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages"),
        Some(&json!({ "text": "请检查站点健康" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    assert_eq!(conversation["title"], "请检查站点健康");
    let messages = messages_of(conversation);
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[1]["role"], "assistant");
    assert_eq!(messages[1]["toolCalls"][0]["name"], "host__system-health");
    let run = last_run(conversation);
    assert_eq!(run["status"], "waiting_approval");
    assert_eq!(run["turns"], 1);
    let invocation_id = run["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(invocation_id.starts_with("tool-"), "{invocation_id}");
    let run_id = run["runId"].as_str().unwrap().to_string();

    let requests = model.requests();
    assert_eq!(requests.len(), 2);
    let tools = requests[1].body["tools"]
        .as_array()
        .expect("应携带工具定义");
    let health_tool = tools
        .iter()
        .find(|tool| tool["function"]["name"] == "host__system-health")
        .expect("工具定义应包含 host__system-health");
    assert_eq!(health_tool["type"], "function");
    assert_eq!(health_tool["function"]["parameters"]["type"], "object");
    assert_eq!(requests[1].body["messages"][0]["content"], "请检查站点健康");

    // 待确认调用出现在统一能力面，调用方为模型/Agent。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/capabilities",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let capabilities = json_body(&body);
    let pending = capabilities["invocations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["invocationId"] == invocation_id.as_str())
        .unwrap_or_else(|| panic!("能力面缺少待确认调用：{body}"));
    assert_eq!(pending["status"], "pending_confirmation");
    assert_eq!(pending["caller"]["client"], "agent");
    assert_eq!(pending["caller"]["source"], "model");
    assert_eq!(pending["caller"]["userId"], ADMIN_USERNAME);

    // 等待审批期间：再次发送被拒；未审批先 continue 仍等待且不会调用模型。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages"),
        Some(&json!({ "text": "再试一次" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.run-active");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/runs/{run_id}/continue"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        last_run(&json_body(&body)["conversation"])["status"],
        "waiting_approval"
    );
    assert_eq!(model.requests().len(), 2);

    // 5) 控制台批准并执行 → 继续运行把工具结果回填给模型 → 模型给出最终回复。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{invocation_id}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{invocation_id}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert!(json_body(&body)["output"]["checks"].is_array());

    model.push_reply(200, assistant_text("站点健康正常，所有检查通过。"));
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
    let run = last_run(conversation);
    assert_eq!(run["status"], "completed");
    assert_eq!(run["turns"], 2);
    assert_eq!(run["usage"]["totalTokens"], 19);
    let messages = messages_of(conversation);
    let roles: Vec<&str> = messages
        .iter()
        .map(|message| message["role"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(roles, vec!["user", "assistant", "tool", "assistant"]);
    assert_eq!(messages[2]["toolCallId"], "call_1");
    assert_eq!(messages[2]["toolName"], "host__system-health");
    assert!(messages[2]["content"]
        .as_str()
        .unwrap()
        .contains("\"checks\""));
    assert_eq!(messages[3]["content"], "站点健康正常，所有检查通过。");

    let requests = model.requests();
    assert_eq!(requests.len(), 3);
    let followup = requests[2].body["messages"].as_array().unwrap();
    let tool_message = followup
        .iter()
        .find(|message| message["role"] == "tool")
        .expect("继续运行应回填工具结果");
    assert_eq!(tool_message["tool_call_id"], "call_1");
    let tool_payload: Value =
        serde_json::from_str(tool_message["content"].as_str().unwrap()).unwrap();
    assert!(tool_payload["checks"].is_array());

    // 6) 未知工具：宿主立即把错误作为工具结果回填，同一次运行内自动继续下一轮模型调用。
    model.push_reply(
        200,
        assistant_tool_calls(&[("call_2", "host__does-not-exist", json!({}))]),
    );
    model.push_reply(200, assistant_text("该工具不可用。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages"),
        Some(&json!({ "text": "试试未知工具" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    let run = last_run(conversation);
    assert_eq!(run["status"], "completed");
    assert_eq!(run["turns"], 2);
    let messages = messages_of(conversation);
    let tool_error = messages
        .iter()
        .find(|message| message["toolCallId"] == "call_2")
        .expect("应写入未知工具的即时错误结果");
    assert!(tool_error["content"]
        .as_str()
        .unwrap()
        .contains("capability.not-found"));
    assert_eq!(messages.last().unwrap()["content"], "该工具不可用。");
    assert_eq!(model.requests().len(), 5);

    // 7) 拒绝路径：新对话 → 模型请求 host__audit-query → 拒绝 → 继续运行回填 capability.denied。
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
        assistant_tool_calls(&[("call_3", "host__audit-query", json!({ "limit": 5 }))]),
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv2}/messages"),
        Some(&json!({ "text": "查最近审计" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let run = last_run(&detail["conversation"]).clone();
    assert_eq!(run["status"], "waiting_approval");
    let denied_id = run["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let denied_run = run["runId"].as_str().unwrap().to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{denied_id}/deny"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    model.push_reply(200, assistant_text("已取消查询。"));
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
        .find(|message| message["toolCallId"] == "call_3")
        .expect("拒绝后应回填工具结果");
    assert!(denied_tool["content"]
        .as_str()
        .unwrap()
        .contains("capability.denied"));
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/capabilities/invocations/{denied_id}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let denied_detail = json_body(&body);
    assert_eq!(denied_detail["invocation"]["status"], "denied");
    assert!(denied_detail.get("input").is_none(), "拒绝后应清理输入载荷");

    // 8) 模型鉴权失败：运行标记 failed（错误码固定、不含密钥），不产生待确认调用。
    model.push_reply(401, json!({ "error": { "message": "invalid api key" } }));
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
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv3}/messages"),
        Some(&json!({ "text": "触发鉴权失败" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let run = last_run(&detail["conversation"]);
    assert_eq!(run["status"], "failed");
    assert_eq!(run["error"], "model.auth");
    assert!(run["pending"].as_array().unwrap().is_empty());
    assert!(!body.contains(API_KEY), "失败响应不得包含 API Key：{body}");
    assert!(
        !body.contains("invalid api key"),
        "失败响应不得回显模型服务正文：{body}"
    );

    // 8b) 工具审批策略：非法模式 400；切到 auto-read-host 只自动批准宿主内置只读工具。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/policy",
        Some(&json!({ "mode": "auto-all" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.policy");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/policy",
        Some(&json!({ "mode": "auto-read-host" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let policy = json_body(&body);
    assert_eq!(policy["mode"], "auto-read-host");
    assert_eq!(policy["modes"].as_array().unwrap().len(), 2);
    assert!(policy["autoApprovedTools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item == "host__backup-status"));

    // 8c) 自动批准宿主只读工具：模型请求 host__backup-status → 宿主登记后立即批准执行 → 结果回填，运行直接完成。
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
    let requests_before_auto = model.requests().len();
    model.push_reply(
        200,
        assistant_tool_calls(&[("call_4", "host__backup-status", json!({ "limit": 3 }))]),
    );
    model.push_reply(200, assistant_text("备份状态正常。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv4}/messages"),
        Some(&json!({ "text": "查备份状态" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    let run = last_run(conversation);
    assert_eq!(run["status"], "completed");
    assert_eq!(run["turns"], 2);
    assert!(run["pending"].as_array().unwrap().is_empty());
    let messages = messages_of(conversation);
    let roles: Vec<&str> = messages
        .iter()
        .map(|message| message["role"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(roles, vec!["user", "assistant", "tool", "assistant"]);
    assert_eq!(messages[2]["toolCallId"], "call_4");
    assert!(messages[2]["content"]
        .as_str()
        .unwrap()
        .contains("\"backups\""));
    assert_eq!(messages[3]["content"], "备份状态正常。");
    let requests = model.requests();
    assert_eq!(requests.len(), requests_before_auto + 2);
    let auto_tool_msg = requests.last().unwrap().body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|message| message["role"] == "tool" && message["tool_call_id"] == "call_4")
        .expect("自动批准后应回填工具结果");
    let auto_payload: Value =
        serde_json::from_str(auto_tool_msg["content"].as_str().unwrap()).unwrap();
    assert!(auto_payload["backups"].is_array());

    // 统一能力面仍保留调用记录：调用方模型/Agent，决定者为策略 agent-policy，状态 executed。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/capabilities",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let auto_inv = json_body(&body)["invocations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| {
            item["caller"]["client"] == "agent"
                && item["actionId"] == "backup-status"
                && item["status"] == "executed"
        })
        .cloned()
        .unwrap_or_else(|| panic!("能力面缺少自动批准的 backup-status 调用记录：{body}"));
    assert_eq!(auto_inv["caller"]["source"], "model");
    assert_eq!(auto_inv["decidedBy"], "agent-policy");

    // 8d) 插件动作在 auto-read-host 下仍须人工批准；批准执行后结果回填并完成。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv5 = json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(
        200,
        assistant_tool_calls(&[("call_5", "agent-demo__echo", json!({ "text": "hi" }))]),
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv5}/messages"),
        Some(&json!({ "text": "回显 hi" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let run = last_run(&detail["conversation"]).clone();
    assert_eq!(run["status"], "waiting_approval");
    assert_eq!(run["pending"].as_array().unwrap().len(), 1);
    assert_eq!(run["pending"][0]["toolName"], "agent-demo__echo");
    let plugin_inv = run["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let plugin_run = run["runId"].as_str().unwrap().to_string();
    assert!(
        !plugin_inv.starts_with("tool-"),
        "插件动作不应使用宿主内置工具编号：{plugin_inv}"
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{plugin_inv}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{plugin_inv}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    model.push_reply(200, assistant_text("回显完成。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv5}/runs/{plugin_run}/continue"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    assert_eq!(last_run(conversation)["status"], "completed");
    let plugin_tool_msg = messages_of(conversation)
        .iter()
        .find(|message| message["toolCallId"] == "call_5")
        .expect("应回填插件动作结果");
    let plugin_content = plugin_tool_msg["content"].as_str().unwrap();
    assert!(plugin_content.contains("\"echo\""), "{plugin_content}");
    assert!(plugin_content.contains("hi"), "{plugin_content}");

    // 8e) Agent 事件发布与插件订阅投递：agent.run.completed / waiting_approval 写事件日志，
    // 已授权订阅动作收到只读投递；事件载荷不含模型回复正文。
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap_or_default();
    assert!(
        events_log.contains("\"agent.run.completed\""),
        "{events_log}"
    );
    assert!(
        events_log.contains("\"agent.run.waiting_approval\""),
        "{events_log}"
    );
    assert!(
        !events_log.contains("备份状态正常"),
        "事件载荷不得包含模型回复正文：{events_log}"
    );
    let deliveries_path = site.join("data/ops/event-deliveries.json");
    let stored: Value =
        serde_json::from_str(&fs::read_to_string(&deliveries_path).expect("应写入事件投递记录"))
            .unwrap();
    let deliveries = stored["deliveries"].as_array().unwrap();
    let completed_delivery = deliveries
        .iter()
        .find(|item| {
            item["eventKind"] == "agent.run.completed" && item["subscriptionId"] == "run-completed"
        })
        .unwrap_or_else(|| panic!("缺少 Agent 完成事件投递：{stored}"));
    assert_eq!(completed_delivery["pluginId"], PLUGIN_ID);
    assert_eq!(completed_delivery["actionId"], "on-event");
    assert_eq!(completed_delivery["status"], "ok");

    // 切回 manual，策略可随时恢复为全人工批准。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/policy",
        Some(&json!({ "mode": "manual" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["mode"], "manual");

    // 8f) 取消等待审批的运行：待确认调用被拒绝、对话补齐取消占位、事件与审计记录；随后可重试。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv6 = json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(
        200,
        assistant_tool_calls(&[("call_6", "host__audit-query", json!({ "limit": 3 }))]),
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv6}/messages"),
        Some(&json!({ "text": "查审计并取消" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let run = last_run(&detail["conversation"]).clone();
    assert_eq!(run["status"], "waiting_approval");
    let cancelled_run = run["runId"].as_str().unwrap().to_string();
    let cancelled_inv = run["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv6}/runs/{cancelled_run}/cancel"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    let run = last_run(conversation);
    assert_eq!(run["status"], "cancelled");
    assert_eq!(run["error"], "agent.cancelled");
    assert!(run["pending"].as_array().unwrap().is_empty());
    let cancelled_tool = messages_of(conversation)
        .iter()
        .find(|message| message["toolCallId"] == "call_6")
        .expect("取消后应补齐工具取消占位");
    assert!(cancelled_tool["content"]
        .as_str()
        .unwrap()
        .contains("agent.cancelled"));
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/capabilities/invocations/{cancelled_inv}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["invocation"]["status"], "denied");
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap_or_default();
    assert!(
        events_log.contains("\"agent.run.cancelled\""),
        "{events_log}"
    );

    // 已取消的运行可以重试：生成新运行（retriedFrom 指向旧运行）并完成。
    model.push_reply(200, assistant_text("取消后重试成功。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv6}/runs/{cancelled_run}/retry"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    let run = last_run(conversation);
    assert_eq!(run["status"], "completed");
    assert_eq!(run["retriedFrom"], cancelled_run);
    assert_eq!(
        messages_of(conversation).last().unwrap()["content"],
        "取消后重试成功。"
    );
    let completed_run = run["runId"].as_str().unwrap().to_string();
    // 已完成运行不可取消或重试。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv6}/runs/{completed_run}/cancel"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.run-state");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv6}/runs/{completed_run}/retry"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.run-state");

    // 失败运行可重试（conv3 的模型鉴权失败运行）。
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/agent/conversations/{conv3}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let failed_run = json_body(&body)["conversation"]["runs"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["runId"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(200, assistant_text("鉴权恢复后的回复。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv3}/runs/{failed_run}/retry"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    let run = last_run(conversation);
    assert_eq!(run["status"], "completed");
    assert_eq!(run["retriedFrom"], failed_run);
    assert_eq!(
        messages_of(conversation).last().unwrap()["content"],
        "鉴权恢复后的回复。"
    );

    // 8g) Agent 定时任务：创建/校验/立即执行（专属对话）/调度器（ops task-run）执行到期任务/更新/删除。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/scheduled",
        Some(
            &json!({
                "title": "",
                "prompt": "检查站点健康",
                "intervalHours": 6,
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.scheduled");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/scheduled",
        Some(
            &json!({
                "title": "健康播报",
                "prompt": "检查站点健康并总结",
                "intervalHours": 6,
                "enabled": true,
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let created = json_body(&body);
    assert_eq!(created["scheduledTasks"].as_array().unwrap().len(), 1);
    let task_a = created["scheduledTasks"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(task_a.starts_with("stask-"), "{task_a}");
    assert_eq!(created["scheduledTasks"][0]["due"], true);
    assert_eq!(created["scheduledTasks"][0]["prompt"], "检查站点健康并总结");

    // 立即执行：在专属对话中追加提示词并完成一轮运行。
    model.push_reply(200, assistant_text("健康播报完成。"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/scheduled/{task_a}/run"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    assert_eq!(conversation["title"], "健康播报");
    assert_eq!(
        messages_of(conversation)[0]["content"],
        "检查站点健康并总结"
    );
    assert_eq!(last_run(conversation)["status"], "completed");
    assert_eq!(
        messages_of(conversation).last().unwrap()["content"],
        "健康播报完成。"
    );
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    let task_a_view = view["scheduledTasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == task_a.as_str())
        .unwrap();
    assert_eq!(task_a_view["due"], false);
    assert_eq!(task_a_view["lastStatus"], "completed");
    assert!(task_a_view["conversationId"].is_string());

    // 第二个定时任务交由外部定时器（ops task-run --task agent.scheduled）执行。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/scheduled",
        Some(
            &json!({
                "title": "备份巡检",
                "prompt": "汇总备份状态",
                "intervalHours": 24,
                "enabled": true,
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let task_b = json_body(&body)["scheduledTasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["title"] == "备份巡检")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    model.push_reply(200, assistant_text("调度器执行完成。"));
    let site_str = site.to_str().unwrap().to_string();
    let (ok, stdout, stderr) = run_ops(&[
        "task-run",
        "--task",
        "agent.scheduled",
        "--site-dir",
        &site_str,
    ]);
    assert!(ok, "ops task-run agent.scheduled 失败：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    let task_report = &report["tasks"][0];
    assert_eq!(task_report["taskId"], "agent.scheduled");
    assert_eq!(task_report["ran"], true);
    assert_eq!(task_report["ok"], true, "{stdout}");
    let ops_tasks = task_report["detail"]["tasks"].as_array().unwrap();
    assert_eq!(ops_tasks.len(), 1, "{stdout}");
    assert_eq!(ops_tasks[0]["taskId"], task_b.as_str());
    assert_eq!(ops_tasks[0]["status"], "completed", "{stdout}");
    let scheduled_conv = ops_tasks[0]["conversationId"].as_str().unwrap().to_string();
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/agent/conversations/{scheduled_conv}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    let conversation = &detail["conversation"];
    assert_eq!(conversation["title"], "备份巡检");
    assert_eq!(messages_of(conversation)[0]["content"], "汇总备份状态");
    assert_eq!(
        messages_of(conversation).last().unwrap()["content"],
        "调度器执行完成。"
    );
    // 再次运行调度器：没有到期任务，不会调用模型。
    let requests_before = model.requests().len();
    let (ok, stdout, stderr) = run_ops(&[
        "task-run",
        "--task",
        "agent.scheduled",
        "--site-dir",
        &site_str,
    ]);
    assert!(ok, "ops task-run 二次执行失败：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(report["ok"], true);
    assert_eq!(report["tasks"][0]["detail"]["ran"], 0, "{stdout}");
    assert_eq!(model.requests().len(), requests_before);

    // 控制台任务页包含 agent.scheduled；停用后宿主任务不再启用；更新/删除定时任务。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/tasks",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let tasks_view = json_body(&body);
    let agent_task_view = tasks_view["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "agent.scheduled")
        .unwrap_or_else(|| panic!("控制台任务视图缺少 agent.scheduled：{body}"));
    assert_eq!(agent_task_view["enabled"], true);
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/scheduled/{task_b}"),
        Some(
            &json!({
                "title": "备份巡检",
                "prompt": "汇总备份状态",
                "intervalHours": 12,
                "enabled": false,
            })
            .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let updated = json_body(&body);
    let task_b_view = updated["scheduledTasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == task_b.as_str())
        .unwrap();
    assert_eq!(task_b_view["enabled"], false);
    assert_eq!(task_b_view["intervalHours"], 12);
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/agent/scheduled/{task_a}"),
        None,
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["scheduledTasks"].as_array().unwrap().len(),
        1
    );
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/agent/scheduled/{task_a}"),
        None,
        &admin_headers,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.not-found");

    // 8.5) 会话重命名：去除首尾空白、校验标题、持久化并写审计（不记标题正文）。
    let renamed_title = "季度巡检归档";
    let rename_path = format!("/api/console/agent/conversations/{conv2}/rename");
    let (status, _, body) = http(
        port,
        "POST",
        &rename_path,
        Some(&json!({ "title": format!("  {renamed_title}  ") }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let renamed = json_body(&body);
    assert_eq!(renamed["conversation"]["id"], conv2.as_str());
    assert_eq!(renamed["conversation"]["title"], renamed_title);
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/agent/conversations/{conv2}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["conversation"]["title"], renamed_title);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let list = json_body(&body);
    let listed = list["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == conv2.as_str())
        .expect("对话列表应包含被重命名对话");
    assert_eq!(listed["title"], renamed_title);
    for bad_title in [
        String::new(),
        "   ".to_string(),
        "长".repeat(41),
        "坏\u{0007}标题".to_string(),
    ] {
        let (status, _, body) = http(
            port,
            "POST",
            &rename_path,
            Some(&json!({ "title": bad_title }).to_string()),
            &admin_headers,
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], "agent.title");
    }
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations/conv-999999/rename",
        Some(&json!({ "title": "不存在" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.not-found");
    let (status, _, _) = http(
        port,
        "POST",
        &rename_path,
        Some(&json!({ "title": "无 CSRF" }).to_string()),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "缺少 CSRF 的重命名应被拒绝");

    // 9) 平台审计：记录 Agent 元信息动作，不包含消息正文、模型输出与 API Key。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=agent.&limit=50",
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
        "agent.gateway.update",
        "agent.gateway.test",
        "agent.conversation.create",
        "agent.conversation.rename",
        "agent.message.send",
        "agent.tool.request",
        "agent.run.completed",
        "agent.run.continue",
        "agent.run.failed",
        "agent.policy.update",
        "agent.tool.auto_approved",
        "agent.run.cancelled",
        "agent.run.retry",
        "agent.scheduled.create",
        "agent.scheduled.update",
        "agent.scheduled.delete",
        "agent.scheduled.run",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "审计缺少 {expected}：{actions:?}"
        );
    }
    assert!(!body.contains(API_KEY), "审计不得包含 API Key");
    assert!(!body.contains(renamed_title), "审计不得包含对话标题正文");
    assert!(!body.contains("请检查站点健康"), "审计不得包含用户消息正文");
    assert!(!body.contains("站点健康正常"), "审计不得包含模型回复正文");
    assert!(
        !body.contains("备份状态正常"),
        "审计不得包含自动批准运行的回复正文"
    );
    assert!(
        !body.contains("检查站点健康并总结"),
        "审计不得包含定时任务提示词正文"
    );
    assert!(
        !body.contains("健康播报完成"),
        "审计不得包含定时任务运行回复正文"
    );

    // 10) 删除对话（已结束可删），删除后读取 404。
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/agent/conversations/{conv3}"),
        None,
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["deleted"], true);
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/agent/conversations/{conv3}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "agent.not-found");

    // 11) 状态文件落盘：Agent 状态不保存 API Key；网关配置在控制台设置文件里。
    let agent_state = fs::read_to_string(site.join("data/ops/agent.json")).unwrap_or_default();
    assert!(
        agent_state.contains(&conv1),
        "Agent 状态应落盘：{agent_state}"
    );
    assert!(
        agent_state.contains(renamed_title),
        "重命名后的标题应落盘：{agent_state}"
    );
    assert!(!agent_state.contains(API_KEY));
    let settings = fs::read_to_string(site.join("data/console/settings.json")).unwrap();
    assert!(settings.contains("fake-model"));

    // 12) 普通成员 403；缺 CSRF 403。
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
    let member_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let member_cookie = cookie_from_head(&head);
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
        &rename_path,
        Some(&json!({ "title": "成员改名" }).to_string()),
        &[
            ("Cookie", member_cookie.as_str()),
            ("X-Hivepost-CSRF", member_csrf.as_str()),
        ],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, _) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "缺少 CSRF 应被拒绝");
}
