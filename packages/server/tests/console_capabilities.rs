//! 控制台工具能力面 + MCP HTTP 端点集成测试：
//! 自定义插件声明动作 → 安装/启用/授权 → 控制台目录与权限门控 → `/mcp` Bearer 鉴权与
//! `tools/list` / `tools/call` 待确认 → 控制台批准并执行输出回显 → 并发等待确认后自动执行 →
//! 控制台登记/拒绝/执行 → 平台审计 → 非管理员与缺 CSRF 拒绝。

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

const ADMIN_USERNAME: &str = "caps_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Caps-2026";
const ADMIN_EMAIL: &str = "caps_owner@example.com";
const MEMBER_USERNAME: &str = "caps_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Caps-2026";
const MCP_TOKEN: &str = "Mcp-Test-Token-9f3a7c";
const PLUGIN_ID: &str = "cap-demo";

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

fn spawn_site(site: &Path, mcp_token: Option<&str>) -> (ServerGuard, u16) {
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
    if let Some(token) = mcp_token {
        command.env("HIVEPOST_MCP_TOKEN", token);
    }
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

fn write_capability_plugin(site: &Path) {
    let root: PathBuf = site.join("plugins").join(PLUGIN_ID);
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": PLUGIN_ID,
        "name": "能力演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.3.0",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "只读输入文本用于回显与摘要，不访问网络或文件。" }
        ],
        "requires": [],
        "keeps": ["caps"],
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
                        "text": { "type": "string", "minLength": 1, "maxLength": 40 },
                        "shout": { "type": "boolean" }
                    }
                },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false,
                "binding": { "entry": "app" }
            },
            {
                "id": "declare-only",
                "title": "仅声明动作",
                "purpose": "只声明能力契约，不绑定执行入口",
                "input": { "type": "object" },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false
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
  const text = String(input || '');
  let req = null;
  try { req = JSON.parse(text); } catch (e) { req = null; }
  if (req && req.action === 'echo') {
    const t = String((req.input && req.input.text) || '');
    const upper = t.toUpperCase();
    return { echo: t, upper: (req.input && req.input.shout) ? upper + '!' : upper, action: 'echo' };
  }
  return { raw: text };
}
"#,
    )
    .unwrap();
}

fn mcp_call(
    port: u16,
    token: Option<&str>,
    body: &Value,
    wait_ms: Option<u64>,
) -> (u16, String, Value) {
    let auth = token.map(|value| format!("Bearer {value}"));
    let wait = wait_ms.map(|value| value.to_string());
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(value) = auth.as_deref() {
        headers.push(("Authorization", value));
    }
    if let Some(value) = wait.as_deref() {
        headers.push(("x-hivepost-wait-ms", value));
    }
    let (status, _, raw) = http(port, "POST", "/mcp", Some(&body.to_string()), &headers);
    let parsed = if raw.trim_start().starts_with('{') {
        serde_json::from_str(&raw).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    (status, raw, parsed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capabilities_console_and_mcp_tools_end_to_end() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 capabilities_console_and_mcp_tools_end_to_end：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    write_capability_plugin(&site);
    let (_guard, port) = spawn_site(&site, Some(MCP_TOKEN));

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "工具测试站",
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

    // 1) 未安装插件：只有宿主内置工具，MCP 鉴权拒绝缺/错令牌。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/capabilities",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    assert!(initial["actions"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["pluginId"] == "host"));
    assert_eq!(initial["invocations"], json!([]));
    assert_eq!(initial["mcpEnabled"], true);
    assert_eq!(initial["mcpEndpoint"], "/mcp");

    let init_msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
    let (status, _, _) = mcp_call(port, None, &init_msg, None);
    assert_eq!(status, 401);
    let (status, _, parsed) = mcp_call(port, Some("wrong-token"), &init_msg, None);
    assert_eq!(status, 401);
    assert_eq!(parsed["code"], "auth.mcp-token");
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &init_msg, None);
    assert_eq!(status, 200, "{parsed}");
    assert_eq!(parsed["result"]["serverInfo"]["name"], "hivepost");

    // 2) 安装并启用自定义动作插件；授权前动作不可用且 MCP 不暴露。
    let install_plugin = json!({ "sourceId": PLUGIN_ID }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&install_plugin),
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
        "GET",
        "/api/console/capabilities",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let before_grant = json_body(&body);
    let echo_before = before_grant["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["actionId"] == "echo")
        .unwrap_or_else(|| panic!("缺少 echo 动作：{body}"));
    assert_eq!(echo_before["available"], false);
    assert_eq!(echo_before["unavailableReason"], "missing-permissions");
    assert_eq!(echo_before["missingPermissions"], json!(["read-local"]));
    assert_eq!(echo_before["sideEffect"], "read");
    assert_eq!(echo_before["bindingEntry"], "app");
    assert!(before_grant["actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["actionId"] == "declare-only" && item["available"] == false));
    let tools_msg = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &tools_msg, None);
    assert_eq!(status, 200);
    assert!(parsed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .all(
            |tool| tool["name"].as_str().unwrap_or("").starts_with("host__")
                && tool["name"] != "cap-demo__echo"
        ));

    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/read-local/grant"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "授予权限失败：{body}");

    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/capabilities",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let after_grant = json_body(&body);
    let echo_after = after_grant["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["actionId"] == "echo")
        .unwrap();
    assert_eq!(echo_after["available"], true);
    assert_eq!(echo_after["executable"], true);

    // 3) MCP tools/list 只暴露可执行且可用的动作。
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &tools_msg, None);
    assert_eq!(status, 200);
    let tools = parsed["result"]["tools"].as_array().unwrap();
    let echo_tool = tools
        .iter()
        .find(|tool| tool["name"] == "cap-demo__echo")
        .unwrap_or_else(|| panic!("缺少 cap-demo__echo：{parsed}"));
    assert_eq!(echo_tool["inputSchema"]["required"], json!(["text"]));
    assert_eq!(echo_tool["annotations"]["readOnlyHint"], true);
    assert_eq!(echo_tool["_meta"]["hivepost/requiresConfirmation"], true);

    // 4) MCP tools/call 只登记待确认（短等待超时返回 pending）；控制台查看输入并批准执行。
    let call_msg = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "cap-demo__echo", "arguments": { "text": "hello", "shout": true } }
    });
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &call_msg, Some(120));
    assert_eq!(status, 200, "{parsed}");
    let structured = &parsed["result"]["structuredContent"];
    assert_eq!(structured["status"], "pending_confirmation", "{parsed}");
    assert_eq!(parsed["result"]["isError"], false);
    let inv1 = structured["invocationId"].as_str().unwrap().to_string();
    assert!(inv1.starts_with("cap-"), "{inv1}");

    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/capabilities/invocations/{inv1}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    assert_eq!(detail["invocation"]["status"], "pending_confirmation");
    assert_eq!(detail["input"], json!({ "text": "hello", "shout": true }));
    assert!(detail.get("output").is_none());

    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv1}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "批准失败：{body}");
    assert_eq!(json_body(&body)["invocation"]["status"], "approved");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv1}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "执行失败：{body}");
    let executed = json_body(&body);
    assert_eq!(executed["invocation"]["status"], "executed");
    assert_eq!(
        executed["output"],
        json!({ "echo": "hello", "upper": "HELLO!", "action": "echo" })
    );
    assert!(executed["outputSha256"].as_str().unwrap().len() == 64);

    // 5) 并发等确认：MCP 长等待期间由控制台批准，MCP 响应带执行输出。
    let wait_msg = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "cap-demo__echo", "arguments": { "text": "waiter" } }
    });
    let waiter = thread::spawn(move || mcp_call(port, Some(MCP_TOKEN), &wait_msg, Some(8000)));
    let mut pending_id: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let (_, _, body) = http(
            port,
            "GET",
            "/api/console/capabilities",
            None,
            &[("Cookie", admin_cookie.as_str())],
        );
        let view = json_body(&body);
        if let Some(item) = view["invocations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["status"] == "pending_confirmation")
        {
            pending_id = item["invocationId"].as_str().map(str::to_string);
            if pending_id.is_some() {
                break;
            }
        }
        thread::sleep(Duration::from_millis(60));
    }
    let inv2 = pending_id.expect("应出现 MCP 登记的待确认调用");
    assert_ne!(inv2, inv1);
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv2}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "批准等待中的调用失败：{body}");
    let (status, _, parsed) = waiter.join().expect("MCP 等待线程异常");
    assert_eq!(status, 200, "{parsed}");
    let structured = &parsed["result"]["structuredContent"];
    assert_eq!(structured["status"], "executed", "{parsed}");
    assert_eq!(structured["invocationId"], inv2);
    assert_eq!(
        structured["output"],
        json!({ "echo": "waiter", "upper": "WAITER", "action": "echo" })
    );

    // 6) 控制台登记调用：校验输入、批准并执行、拒绝后清理输入、状态错误返回码。
    let bad_input =
        json!({ "pluginId": PLUGIN_ID, "actionId": "echo", "input": { "text": "" } }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/capabilities/request",
        Some(&bad_input),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    let req_body = json!({ "pluginId": PLUGIN_ID, "actionId": "echo", "input": { "text": "console" }, "reason": "验证控制台试运行" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/capabilities/request",
        Some(&req_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "控制台登记失败：{body}");
    let inv3 = json_body(&body)["invocation"]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(json_body(&body)["invocation"]["caller"]["source"], "user");
    // 未批准时执行被拒。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv3}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "capability.state");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv3}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv3}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["output"]["echo"], "console");

    let deny_req =
        json!({ "pluginId": PLUGIN_ID, "actionId": "echo", "input": { "text": "deny-me" } })
            .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/capabilities/request",
        Some(&deny_req),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let inv4 = json_body(&body)["invocation"]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv4}/deny"),
        Some("{\"note\":\"不需要\"}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["invocation"]["status"], "denied");
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/capabilities/invocations/{inv4}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let denied = json_body(&body);
    assert_eq!(denied["invocation"]["status"], "denied");
    assert!(
        denied.get("input").is_none(),
        "拒绝后应清理输入载荷：{body}"
    );

    // 7) 平台审计记录（只记元信息，不含输入/输出正文）。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=capability.",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let events = audit["events"].as_array().unwrap();
    for action in [
        "capability.request",
        "capability.approve",
        "capability.deny",
        "capability.execute",
    ] {
        assert!(
            events.iter().any(|event| event["action"] == action),
            "缺少审计动作 {action}：{body}"
        );
    }
    assert!(!body.contains("hello"), "审计不得包含输入正文：{body}");
    assert!(!body.contains("HELLO!"), "审计不得包含输出正文：{body}");

    // 8) 成员无权访问工具面；写接口缺 CSRF 被拒。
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
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/capabilities",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv1}/approve"),
        Some("{}"),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{inv1}/approve"),
        Some("{}"),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_endpoint_disabled_without_token_env() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 mcp_endpoint_disabled_without_token_env：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    let (_guard, port) = spawn_site(&site, None);
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "无令牌站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let init_msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &init_msg, None);
    assert_eq!(status, 403, "{parsed}");
    assert_eq!(parsed["code"], "mcp.disabled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_builtin_tools_end_to_end() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 host_builtin_tools_end_to_end：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    let (_guard, port) = spawn_site(&site, Some(MCP_TOKEN));
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "宿主工具测试站",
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

    // 1) 工具目录包含宿主内置只读工具；MCP tools/list 合并暴露。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/capabilities",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    let actions = view["actions"].as_array().unwrap();
    for id in [
        "system-health",
        "audit-query",
        "backup-status",
        "users-list",
    ] {
        let item = actions
            .iter()
            .find(|item| item["pluginId"] == "host" && item["actionId"] == id)
            .unwrap_or_else(|| panic!("缺少宿主工具 {id}：{body}"));
        assert_eq!(item["available"], true);
        assert_eq!(item["sideEffect"], "read");
        assert_eq!(item["requiresConfirmation"], true);
        assert_eq!(item["sourceType"], "builtin");
    }
    assert_eq!(view["invocations"], json!([]));

    let tools_msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &tools_msg, None);
    assert_eq!(status, 200);
    let tools = parsed["result"]["tools"].as_array().unwrap();
    for name in [
        "host__system-health",
        "host__audit-query",
        "host__backup-status",
        "host__users-list",
    ] {
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("MCP tools/list 缺少 {name}：{parsed}"));
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["_meta"]["hivepost/pluginId"], "host");
    }

    // 2) MCP 调用 system-health：短等待返回待确认 → 控制台查看输入并批准执行。
    let health_call = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "host__system-health", "arguments": {} }
    });
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &health_call, Some(100));
    assert_eq!(status, 200, "{parsed}");
    assert_eq!(
        parsed["result"]["structuredContent"]["status"],
        "pending_confirmation"
    );
    let health_id = parsed["result"]["structuredContent"]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(health_id.starts_with("tool-"), "{health_id}");
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/capabilities/invocations/{health_id}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    assert_eq!(detail["invocation"]["pluginId"], "host");
    assert_eq!(detail["invocation"]["actionId"], "system-health");
    assert_eq!(detail["input"], json!({}));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{health_id}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{health_id}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "执行宿主工具失败：{body}");
    let executed = json_body(&body);
    assert_eq!(executed["invocation"]["status"], "executed");
    assert_eq!(executed["invocation"]["actionId"], "system-health");
    let output = &executed["output"];
    assert!(
        output["status"] == "ok" || output["status"] == "warning",
        "{body}"
    );
    let check_ids: Vec<&str> = output["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["id"].as_str().unwrap())
        .collect();
    for id in ["database", "disk", "smtp", "backup", "maintenance"] {
        assert!(check_ids.contains(&id), "健康输出缺少检查项 {id}：{body}");
    }

    // 3) MCP 长等待 audit-query：控制台批准后 MCP 响应带执行输出。
    let audit_wait = json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "host__audit-query", "arguments": { "actionPrefix": "capability.", "limit": 5 } }
    });
    let waiter = thread::spawn(move || mcp_call(port, Some(MCP_TOKEN), &audit_wait, Some(8000)));
    let mut audit_id: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let (_, _, body) = http(
            port,
            "GET",
            "/api/console/capabilities",
            None,
            &[("Cookie", admin_cookie.as_str())],
        );
        let current = json_body(&body);
        if let Some(item) = current["invocations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| {
                item["pluginId"] == "host"
                    && item["actionId"] == "audit-query"
                    && item["status"] == "pending_confirmation"
            })
        {
            audit_id = item["invocationId"].as_str().map(str::to_string);
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }
    let audit_id = audit_id.expect("应出现 audit-query 的待确认调用");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{audit_id}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, parsed) = waiter.join().expect("MCP 等待线程异常");
    assert_eq!(status, 200, "{parsed}");
    let structured = &parsed["result"]["structuredContent"];
    assert_eq!(structured["status"], "executed", "{parsed}");
    let events = structured["output"]["events"].as_array().unwrap();
    assert!(!events.is_empty(), "{parsed}");
    assert!(structured["output"]["hasMore"].is_boolean());
    for event in events {
        assert!(event["action"].as_str().unwrap().starts_with("capability."));
    }

    // 4) 控制台登记 users-list / backup-status：批准并执行，输出可用。
    let users_req =
        json!({ "pluginId": "host", "actionId": "users-list", "input": {}, "reason": "核对账号" })
            .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/capabilities/request",
        Some(&users_req),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let users_view = json_body(&body);
    let users_id = users_view["invocation"]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(users_view["invocation"]["caller"]["source"], "user");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{users_id}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{users_id}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let users_out = json_body(&body);
    assert!(users_out["output"]["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|account| account["username"] == ADMIN_USERNAME));

    let backup_req =
        json!({ "pluginId": "host", "actionId": "backup-status", "input": { "limit": 5 } })
            .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/capabilities/request",
        Some(&backup_req),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let backup_id = json_body(&body)["invocation"]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{backup_id}/approve"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{backup_id}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let backup_out = json_body(&body);
    assert!(backup_out["output"]["status"].is_object(), "{body}");
    assert!(backup_out["output"]["backups"].is_array(), "{body}");

    // 5) MCP 短等待后控制台拒绝：输入清理，后续执行被拒。
    let deny_call = json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": { "name": "host__backup-status", "arguments": { "limit": 3 } }
    });
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &deny_call, Some(80));
    assert_eq!(status, 200, "{parsed}");
    let deny_id = parsed["result"]["structuredContent"]["invocationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{deny_id}/deny"),
        Some("{\"note\":\"不需要\"}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["invocation"]["status"], "denied");
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/capabilities/invocations/{deny_id}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let denied = json_body(&body);
    assert!(denied.get("input").is_none(), "拒绝后应清理输入：{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/capabilities/invocations/{deny_id}/execute"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "capability.state");

    // 6) 非法输入被 schema 拒绝；未知宿主工具返回 JSON-RPC 错误。
    let bad_input =
        json!({ "pluginId": "host", "actionId": "audit-query", "input": { "limit": 999 } })
            .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/capabilities/request",
        Some(&bad_input),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "capability.input-invalid");
    let unknown_call = json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": { "name": "host__nope", "arguments": {} }
    });
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &unknown_call, Some(50));
    assert_eq!(status, 200, "{parsed}");
    assert_eq!(parsed["error"]["code"], -32602, "{parsed}");

    // 7) MCP 资源读取宿主工具调用状态与已执行输出。
    let resource_msg = json!({
        "jsonrpc": "2.0", "id": 6, "method": "resources/read",
        "params": { "uri": format!("hivepost://invocations/{health_id}") }
    });
    let (status, _, parsed) = mcp_call(port, Some(MCP_TOKEN), &resource_msg, None);
    assert_eq!(status, 200, "{parsed}");
    let text = parsed["result"]["contents"][0]["text"].as_str().unwrap();
    let body: Value = serde_json::from_str(text).unwrap();
    assert_eq!(body["invocation"]["invocationId"], health_id);
    assert_eq!(body["invocation"]["status"], "executed");
    assert!(body["output"]["checks"].is_array(), "{text}");

    // 8) 平台审计包含宿主工具的请求/批准/拒绝/执行记录，且不含输入输出正文。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=capability.",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let events = audit["events"].as_array().unwrap();
    for action in [
        "capability.request",
        "capability.approve",
        "capability.deny",
        "capability.execute",
    ] {
        assert!(
            events
                .iter()
                .any(|event| event["action"] == action && event["detail"]["pluginId"] == "host"),
            "缺少宿主工具审计动作 {action}：{body}"
        );
    }
    assert!(
        !body.contains("核对账号"),
        "审计不得包含调用说明正文：{body}"
    );
    let invocations_file = site.join("data/ops/host-tool-invocations.json");
    assert!(invocations_file.is_file(), "宿主工具调用状态应持久化");
    let stored = std::fs::read_to_string(&invocations_file).unwrap();
    assert!(stored.contains("system-health"));
}
