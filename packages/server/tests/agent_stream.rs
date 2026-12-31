//! Agent 流式输出最小闭环集成测试（真实 PostgreSQL + 站点进程 + 本地假模型服务）：
//! `?stream=1` 返回 NDJSON（start / delta / done / error）：SSE 文本增量顺序拼接、跨分片工具调用参数
//! 汇总、非 SSE JSON 响应与流式 HTTP 错误回退非流式、审批后继续运行流式、中途取消保留取消状态、
//! 审计与事件不含模型/用户正文、成员 403 与缺 CSRF 403。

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

const ADMIN_USERNAME: &str = "stream_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Stream-2026";
const ADMIN_EMAIL: &str = "stream_owner@example.com";
const MEMBER_USERNAME: &str = "stream_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Stream-2026";
const API_KEY: &str = "sk-stream-secret-key-9d17";

/* -------------------- 假 OpenAI 兼容模型服务 -------------------- */

#[derive(Clone)]
struct FakeRequest {
    body: Value,
}

enum FakeReply {
    Json(Value),
    Status(u16, Value),
    /// (延迟毫秒, `data:` 行 JSON 或 `[DONE]`)。
    Stream(Vec<(u64, String)>),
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
    fn push_reply(&self, reply: FakeReply) {
        self.state.lock().unwrap().replies.push_back(reply);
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

fn sse_content(text: &str) -> String {
    json!({
        "model": "fake-model",
        "choices": [{ "delta": { "content": text } }]
    })
    .to_string()
}

fn sse_tool_call(
    index: u64,
    id: Option<&str>,
    name: Option<&str>,
    arguments: Option<&str>,
) -> String {
    let mut function = serde_json::Map::new();
    if let Some(name) = name {
        function.insert("name".into(), json!(name));
    }
    if let Some(arguments) = arguments {
        function.insert("arguments".into(), json!(arguments));
    }
    let mut call = serde_json::Map::new();
    call.insert("index".into(), json!(index));
    if let Some(id) = id {
        call.insert("id".into(), json!(id));
    }
    if !function.is_empty() {
        call.insert("function".into(), Value::Object(function));
    }
    json!({
        "model": "fake-model",
        "choices": [{ "delta": { "tool_calls": [Value::Object(call)] } }]
    })
    .to_string()
}

fn sse_usage(prompt: u64, completion: u64, total: u64) -> String {
    json!({
        "choices": [],
        "usage": {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": total
        }
    })
    .to_string()
}

fn stream_reply(events: Vec<(u64, String)>) -> FakeReply {
    FakeReply::Stream(events)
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
                    let state_conn = state_clone.clone();
                    thread::spawn(move || handle_fake_model(stream, &state_conn));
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
        guard.replies.pop_front()
    };
    let Some(reply) = reply else {
        let body = json!({ "error": { "message": "no scripted reply" } }).to_string();
        let response = format!(
            "HTTP/1.1 500 Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        return;
    };
    match reply {
        FakeReply::Json(value) => {
            let body = value.to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
        FakeReply::Status(status, value) => {
            let body = value.to_string();
            let response = format!(
                "HTTP/1.1 {} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
        FakeReply::Stream(events) => {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            if stream.write_all(head.as_bytes()).is_err() {
                return;
            }
            let _ = stream.flush();
            for (delay_ms, data) in events {
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                let payload = format!("data: {data}\n\n");
                if stream
                    .write_all(format!("{:x}\r\n", payload.len()).as_bytes())
                    .is_err()
                {
                    return;
                }
                if stream.write_all(payload.as_bytes()).is_err() {
                    return;
                }
                if stream.write_all(b"\r\n").is_err() || stream.flush().is_err() {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n");
            let _ = stream.flush();
        }
    }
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

/// 读取 NDJSON 流式响应（解码 HTTP chunked 响应体），逐行回调并返回事件列表。
fn stream_ndjson(
    port: u16,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
    mut on_event: impl FnMut(&Value),
) -> (u16, String, Vec<Value>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut buf).expect("read response head");
        assert!(n > 0, "响应头提前结束");
        raw.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let mut wire = raw[header_end + 4..].to_vec();
    let mut decoded: Vec<u8> = Vec::new();
    let mut events: Vec<Value> = Vec::new();
    let mut line_buf = String::new();
    let mut chunk_done = false;

    fn drain_lines(
        line_buf: &mut String,
        events: &mut Vec<Value>,
        on_event: &mut impl FnMut(&Value),
    ) {
        while let Some(idx) = line_buf.find('\n') {
            let line = line_buf[..idx].trim().to_string();
            line_buf.drain(..=idx);
            if line.is_empty() {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<Value>(&line) {
                on_event(&value);
                events.push(value);
            }
        }
    }

    loop {
        if chunked {
            let mut pos = 0usize;
            while let Some(rel) = wire[pos..].windows(2).position(|window| window == b"\r\n") {
                let line_end = pos + rel;
                let line = String::from_utf8_lossy(&wire[pos..line_end]).to_string();
                let size = usize::from_str_radix(line.trim(), 16).expect("chunk size");
                let data_start = line_end + 2;
                if size == 0 {
                    chunk_done = true;
                    pos = data_start + 2;
                    break;
                }
                if wire.len() < data_start + size + 2 {
                    break;
                }
                decoded.extend_from_slice(&wire[data_start..data_start + size]);
                pos = data_start + size + 2;
            }
            if pos > 0 {
                wire.drain(..pos);
            }
            if !decoded.is_empty() {
                line_buf.push_str(&String::from_utf8_lossy(&decoded));
                decoded.clear();
                drain_lines(&mut line_buf, &mut events, &mut on_event);
            }
            if chunk_done {
                break;
            }
        } else {
            if !wire.is_empty() {
                line_buf.push_str(&String::from_utf8_lossy(&wire));
                wire.clear();
                drain_lines(&mut line_buf, &mut events, &mut on_event);
            }
        }
        let n = match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        wire.extend_from_slice(&buf[..n]);
    }
    if !line_buf.trim().is_empty() {
        if let Ok(value) = serde_json::from_str::<Value>(line_buf.trim()) {
            on_event(&value);
            events.push(value);
        }
    }
    (status, head, events)
}

fn event_types(events: &[Value]) -> Vec<String> {
    events
        .iter()
        .map(|event| event["type"].as_str().unwrap_or("").to_string())
        .collect()
}

fn delta_texts(events: &[Value]) -> Vec<String> {
    events
        .iter()
        .filter(|event| event["type"] == "delta")
        .map(|event| event["text"].as_str().unwrap_or("").to_string())
        .collect()
}

fn done_conversation(events: &[Value]) -> &Value {
    events
        .iter()
        .rev()
        .find(|event| event["type"] == "done")
        .and_then(|event| event.get("conversation"))
        .expect("流式响应应以 done 事件结束并带对话")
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

async fn create_conversation(port: u16, headers: &[(&str, &str)]) -> String {
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/conversations",
        Some("{}"),
        headers,
    );
    assert_eq!(status, 200, "{body}");
    json_body(&body)["conversation"]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_streaming_loop_and_boundaries() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 agent_streaming_loop_and_boundaries：未配置 PostgreSQL 测试环境");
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
        "siteName": "Agent 流式测试站",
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

    // 1) 普通流式回复：start → delta 顺序拼接 → done（最终消息只落一条）。
    let conv1 = create_conversation(port, &admin_headers).await;
    model.push_reply(stream_reply(vec![
        (0, sse_content("你好")),
        (40, sse_content("，流式")),
        (0, sse_usage(9, 5, 14)),
        (0, "[DONE]".to_string()),
    ]));
    let (status, head, events) = stream_ndjson(
        port,
        &format!("/api/console/agent/conversations/{conv1}/messages?stream=1"),
        &json!({ "text": "打个招呼" }).to_string(),
        &admin_headers,
        |_| {},
    );
    assert_eq!(status, 200);
    let lower_head = head.to_ascii_lowercase();
    assert!(
        lower_head.contains("content-type: application/x-ndjson; charset=utf-8"),
        "{head}"
    );
    assert!(lower_head.contains("cache-control: no-store"), "{head}");
    assert_eq!(
        event_types(&events),
        vec!["start", "delta", "delta", "done"],
        "{events:?}"
    );
    assert_eq!(delta_texts(&events), vec!["你好", "，流式"]);
    assert_eq!(events[0]["conversationId"], conv1.as_str());
    let run_id = events[0]["runId"].as_str().unwrap().to_string();
    assert!(run_id.starts_with("run-"), "{run_id}");
    let conversation = done_conversation(&events);
    assert_eq!(last_run(conversation)["status"], "completed");
    assert_eq!(last_run(conversation)["turns"], 1);
    assert_eq!(last_run(conversation)["usage"]["totalTokens"], 14);
    let messages = messages_of(conversation);
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[1]["role"], "assistant");
    assert_eq!(messages[1]["content"], "你好，流式");
    let requests = model.requests();
    let stream_request = requests.last().unwrap();
    assert_eq!(stream_request.body["stream"], true);
    assert_eq!(stream_request.body["messages"][0]["content"], "打个招呼");

    // 审计与事件不含用户/模型正文；agent.json 不保存流式增量事件。
    let (status, _, audit_body) = http(
        port,
        "GET",
        "/api/console/audit?action=agent.&limit=50",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{audit_body}");
    assert!(audit_body.contains("agent.message.send"), "{audit_body}");
    assert!(audit_body.contains("agent.run.completed"), "{audit_body}");
    assert!(
        !audit_body.contains("你好，流式") && !audit_body.contains("打个招呼"),
        "审计不得包含对话/模型正文：{audit_body}"
    );
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap_or_default();
    assert!(
        !events_log.contains("你好，流式") && !events_log.contains("打个招呼"),
        "事件载荷不得包含对话/模型正文：{events_log}"
    );
    let agent_state = fs::read_to_string(site.join("data/ops/agent.json")).unwrap();
    assert!(
        !agent_state.contains("\"delta\"") && !agent_state.contains("\"type\":\"start\""),
        "agent.json 不应保存流式事件：{agent_state}"
    );

    // 2) 跨分片工具调用：名称与参数分散在多个 SSE delta 中，审批执行后继续运行也走流式。
    let conv2 = create_conversation(port, &admin_headers).await;
    model.push_reply(stream_reply(vec![
        (
            0,
            sse_tool_call(0, Some("call_s1"), Some("host__system-"), None),
        ),
        (0, sse_tool_call(0, None, Some("health"), Some("{"))),
        (0, sse_tool_call(0, None, None, Some("}"))),
        (0, "[DONE]".to_string()),
    ]));
    let (status, _, events) = stream_ndjson(
        port,
        &format!("/api/console/agent/conversations/{conv2}/messages?stream=1"),
        &json!({ "text": "检查站点健康" }).to_string(),
        &admin_headers,
        |_| {},
    );
    assert_eq!(status, 200);
    assert_eq!(event_types(&events), vec!["start", "done"], "{events:?}");
    let conversation = done_conversation(&events).clone();
    let run = last_run(&conversation);
    assert_eq!(run["status"], "waiting_approval");
    assert_eq!(run["pending"][0]["toolName"], "host__system-health");
    let invocation_id = run["pending"][0]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let run_id2 = run["runId"].as_str().unwrap().to_string();
    let assistant = &messages_of(&conversation)[1];
    assert_eq!(assistant["toolCalls"][0]["name"], "host__system-health");
    assert_eq!(assistant["toolCalls"][0]["arguments"], "{}");
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/capabilities/invocations/{invocation_id}"),
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["input"], json!({}));

    // 批准并执行后继续运行（流式）。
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
    model.push_reply(stream_reply(vec![
        (0, sse_content("工具结果已回填。")),
        (0, "[DONE]".to_string()),
    ]));
    let (status, _, events) = stream_ndjson(
        port,
        &format!("/api/console/agent/conversations/{conv2}/runs/{run_id2}/continue?stream=1"),
        "{}",
        &admin_headers,
        |_| {},
    );
    assert_eq!(status, 200);
    assert_eq!(
        event_types(&events),
        vec!["start", "delta", "done"],
        "{events:?}"
    );
    assert_eq!(delta_texts(&events), vec!["工具结果已回填。"]);
    let conversation = done_conversation(&events).clone();
    assert_eq!(last_run(&conversation)["status"], "completed");
    let roles: Vec<&str> = messages_of(&conversation)
        .iter()
        .map(|message| message["role"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(roles, vec!["user", "assistant", "tool", "assistant"]);
    assert_eq!(
        messages_of(&conversation).last().unwrap()["content"],
        "工具结果已回填。"
    );

    // 3) 服务端忽略 stream 返回普通 JSON：网关按非流式响应解析，不重复请求。
    let conv3 = create_conversation(port, &admin_headers).await;
    let requests_before = model.requests().len();
    model.push_reply(FakeReply::Json(assistant_text("普通 JSON 回退解析。")));
    let (status, _, events) = stream_ndjson(
        port,
        &format!("/api/console/agent/conversations/{conv3}/messages?stream=1"),
        &json!({ "text": "直接返回 JSON" }).to_string(),
        &admin_headers,
        |_| {},
    );
    assert_eq!(status, 200);
    assert_eq!(event_types(&events), vec!["start", "done"], "{events:?}");
    assert_eq!(delta_texts(&events), Vec::<String>::new());
    let conversation = done_conversation(&events).clone();
    assert_eq!(last_run(&conversation)["status"], "completed");
    assert_eq!(
        messages_of(&conversation).last().unwrap()["content"],
        "普通 JSON 回退解析。"
    );
    let requests = model.requests();
    assert_eq!(requests.len(), requests_before + 1);
    assert_eq!(requests.last().unwrap().body["stream"], true);

    // 4) 流式请求返回 HTTP 400 且未产生增量：自动回退一次非流式请求并成功。
    let conv4 = create_conversation(port, &admin_headers).await;
    let requests_before = model.requests().len();
    model.push_reply(FakeReply::Status(
        400,
        json!({ "error": { "message": "stream unsupported" } }),
    ));
    model.push_reply(FakeReply::Json(assistant_text("非流式回退成功。")));
    let (status, _, events) = stream_ndjson(
        port,
        &format!("/api/console/agent/conversations/{conv4}/messages?stream=1"),
        &json!({ "text": "触发回退" }).to_string(),
        &admin_headers,
        |_| {},
    );
    assert_eq!(status, 200);
    assert_eq!(event_types(&events), vec!["start", "done"], "{events:?}");
    let conversation = done_conversation(&events).clone();
    assert_eq!(last_run(&conversation)["status"], "completed");
    assert_eq!(
        messages_of(&conversation).last().unwrap()["content"],
        "非流式回退成功。"
    );
    let requests = model.requests();
    assert_eq!(requests.len(), requests_before + 2);
    assert_eq!(requests[requests_before].body["stream"], true);
    assert_eq!(requests[requests_before + 1].body["stream"], false);

    // 5) 流式超时：模型在超时时间内未完成流式响应，运行失败为固定错误码 model.timeout，
    //    不产生增量文本也不落半截助手消息。
    let timeout_gateway = json!({
        "baseUrl": base_url,
        "model": "fake-model",
        "apiKey": "",
        "timeoutMs": 1000,
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/agent/gateway",
        Some(&timeout_gateway),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let conv_timeout = create_conversation(port, &admin_headers).await;
    model.push_reply(stream_reply(vec![
        (1400, sse_content("太晚了")),
        (0, "[DONE]".to_string()),
    ]));
    let (status, _, events) = stream_ndjson(
        port,
        &format!("/api/console/agent/conversations/{conv_timeout}/messages?stream=1"),
        &json!({ "text": "等待超时" }).to_string(),
        &admin_headers,
        |_| {},
    );
    assert_eq!(status, 200);
    assert_eq!(event_types(&events), vec!["start", "done"], "{events:?}");
    let conversation = done_conversation(&events).clone();
    assert_eq!(last_run(&conversation)["status"], "failed");
    assert_eq!(last_run(&conversation)["error"], "model.timeout");
    assert_eq!(
        messages_of(&conversation)
            .iter()
            .filter(|message| message["role"] == "assistant")
            .count(),
        0
    );
    // 恢复较长超时供后续用例使用。
    let restore_gateway = json!({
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
        Some(&restore_gateway),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 6) 中途取消：收到首段增量后取消运行，流式读取中止、后续增量不再推送、状态为 cancelled
    //    且不写入半截助手消息。
    let conv5 = create_conversation(port, &admin_headers).await;
    model.push_reply(stream_reply(vec![
        (0, sse_content("第一段")),
        (900, sse_content("第二段不应出现")),
        (0, sse_usage(1, 2, 3)),
        (0, "[DONE]".to_string()),
    ]));
    let mut cancelled_run = String::new();
    let mut cancelled_once = false;
    let (status, _, events) = stream_ndjson(
        port,
        &format!("/api/console/agent/conversations/{conv5}/messages?stream=1"),
        &json!({ "text": "生成长文本" }).to_string(),
        &admin_headers,
        |event| {
            if event["type"] == "start" {
                cancelled_run = event["runId"].as_str().unwrap_or("").to_string();
            }
            if event["type"] == "delta" && !cancelled_once {
                cancelled_once = true;
                let (cancel_status, _, cancel_body) = http(
                    port,
                    "POST",
                    &format!(
                        "/api/console/agent/conversations/{conv5}/runs/{cancelled_run}/cancel"
                    ),
                    Some("{}"),
                    &admin_headers,
                );
                assert_eq!(cancel_status, 200, "取消失败：{cancel_body}");
            }
        },
    );
    assert_eq!(status, 200);
    assert!(cancelled_once, "应收到首段增量并触发取消");
    assert_eq!(
        delta_texts(&events),
        vec!["第一段".to_string()],
        "取消后不应继续推送后续增量：{events:?}"
    );
    let conversation = done_conversation(&events).clone();
    let run = last_run(&conversation);
    assert_eq!(run["status"], "cancelled");
    assert_eq!(run["error"], "agent.cancelled");
    let roles: Vec<&str> = messages_of(&conversation)
        .iter()
        .map(|message| message["role"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(roles, vec!["user"], "取消后不应保存半截助手消息");

    // 7) 权限边界：普通成员 403，管理员缺 CSRF 403。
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
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages?stream=1"),
        Some(&json!({ "text": "越权" }).to_string()),
        &[
            ("Cookie", member_cookie.as_str()),
            ("X-Hivepost-CSRF", member_csrf.as_str()),
        ],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/agent/conversations/{conv1}/messages?stream=1"),
        Some(&json!({ "text": "缺 CSRF" }).to_string()),
        &admin_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
}
