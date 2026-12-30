//! 事件订阅契约集成测试（真实 PostgreSQL + 站点进程 + ops CLI）：
//! 插件清单 `events[]` 订阅声明 → 控制台事件页目录/权限门控 → `task-run` 发布 `task.succeeded`
//! → 已启用且已授权的只读订阅动作被投递（成功/输入校验失败/执行失败三类结果记录在
//! `data/ops/event-deliveries.json`，只记元信息与输出摘要）→ 只读投递不改写内核事实日志
//! → 停用/撤销权限后不投递、恢复后继续投递。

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

const ADMIN_USERNAME: &str = "event_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Event-2026";
const ADMIN_EMAIL: &str = "event_owner@example.com";
const PLUGIN_ID: &str = "event-demo";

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

fn write_event_demo_plugin(site: &Path) {
    let root: PathBuf = site.join("plugins").join(PLUGIN_ID);
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": PLUGIN_ID,
        "name": "事件演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.3.0",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "事件订阅动作：只读取宿主投递的事件信封并生成摘要。" }
        ],
        "requires": [],
        "keeps": [],
        "main": "app/index.js",
        "actions": [
            {
                "id": "on-task",
                "title": "任务回执",
                "purpose": "读取任务事件信封并返回摘要",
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
            },
            {
                "id": "bad-input",
                "title": "坏输入动作",
                "purpose": "输入 schema 不接收事件信封，用于验证投递失败记录",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "required": ["expectedField"],
                    "additionalProperties": false,
                    "properties": { "expectedField": { "type": "string" } }
                },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false,
                "binding": { "entry": "app" }
            },
            {
                "id": "boom",
                "title": "抛错动作",
                "purpose": "运行即抛错，用于验证执行失败记录",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "required": ["kind", "atMs", "payload"],
                    "additionalProperties": false,
                    "properties": {
                        "kind": { "type": "string" },
                        "atMs": { "type": "integer" },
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
                "id": "task-ok",
                "event": "task.succeeded",
                "action": "on-task",
                "title": "任务成功回执",
                "purpose": "任务成功事件生成回执摘要"
            },
            {
                "id": "task-bad",
                "event": "task.succeeded",
                "action": "bad-input",
                "title": "坏输入订阅",
                "purpose": "验证输入 schema 不通过时的失败投递"
            },
            {
                "id": "task-boom",
                "event": "task.succeeded",
                "action": "boom",
                "title": "抛错订阅",
                "purpose": "验证动作执行失败时的失败投递"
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
  if (req && req.action === 'on-task') {
    var ev = (req && req.input) || {};
    var payload = ev.payload && typeof ev.payload === 'object' ? ev.payload : {};
    var taskId = payload.taskId ? String(payload.taskId) : '';
    return {
      handled: String(ev.kind || ''),
      taskId: taskId,
      atMs: Number(ev.atMs || 0),
      digest: host.sha256(String(ev.kind || '') + '|' + taskId)
    };
  }
  if (req && req.action === 'boom') {
    throw new Error('boom');
  }
  return { raw: String(input || '') };
}
"#,
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_event_subscriptions_dispatch_and_console_catalog_end_to_end() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 plugin_event_subscriptions_dispatch_and_console_catalog_end_to_end：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    write_event_demo_plugin(&site);
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "事件测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    // 未登录访问事件页接口被拒绝；登录后可看到宿主事件白名单，尚无订阅与投递。
    let (status, _, _) = http(port, "GET", "/api/console/events", None, &[]);
    assert_eq!(status, 401);
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/events",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    let host_events = initial["hostEvents"].as_array().unwrap();
    assert_eq!(host_events.len(), 14, "{body}");
    assert!(host_events
        .iter()
        .any(|item| item["kind"] == "extension.update.succeeded"));
    assert!(host_events
        .iter()
        .any(|item| item["kind"] == "extension.update.failed"));
    assert!(host_events
        .iter()
        .any(|item| item["kind"] == "task.succeeded" && item["title"] == "任务执行成功"));
    assert!(host_events
        .iter()
        .any(|item| item["kind"] == "backup.scheduled.failed"));
    for kind in [
        "agent.run.waiting_approval",
        "agent.run.completed",
        "agent.run.failed",
        "agent.run.cancelled",
    ] {
        assert!(
            host_events.iter().any(|item| item["kind"] == kind),
            "宿主事件白名单缺少 {kind}：{body}"
        );
    }
    assert_eq!(initial["subscriptions"], json!([]));
    assert_eq!(initial["deliveries"], json!([]));

    // 安装并启用插件；授权前订阅目录可见但不可用（缺 read-local）。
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
        "/api/console/events",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let before_grant = json_body(&body);
    let subscriptions = before_grant["subscriptions"].as_array().unwrap();
    assert_eq!(subscriptions.len(), 3);
    let task_ok = subscriptions
        .iter()
        .find(|item| item["subscriptionId"] == "task-ok")
        .unwrap_or_else(|| panic!("缺少 task-ok 订阅：{body}"));
    assert_eq!(task_ok["event"], "task.succeeded");
    assert_eq!(task_ok["actionId"], "on-task");
    assert_eq!(task_ok["available"], false);
    assert_eq!(task_ok["unavailableReason"], "missing-permissions");
    assert_eq!(task_ok["requiresPermissions"], json!(["read-local"]));
    assert_eq!(task_ok["missingPermissions"], json!(["read-local"]));

    // 授权后订阅可用。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/read-local/grant"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "授予 read-local 失败：{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/events",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let after_grant = json_body(&body);
    assert!(after_grant["subscriptions"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["available"] == true));

    // 通过 ops CLI 执行任务触发 task.succeeded 事件；投递在 ops 进程内以只读投影执行。
    let facts_path = site.join("data/facts.jsonl");
    let facts_before = fs::read(&facts_path).unwrap();
    let (ok, stdout, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--task",
        "notifications.compact",
    ]);
    assert!(ok, "task-run 失败：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(report["ok"], true, "{stdout}");
    assert_eq!(
        fs::read(&facts_path).unwrap(),
        facts_before,
        "只读事件投递不得改写内核事实日志"
    );

    let deliveries_path = site.join("data/ops/event-deliveries.json");
    assert!(deliveries_path.is_file(), "应写入事件投递记录");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&deliveries_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "事件投递记录应为 0600");
    }
    let stored: Value =
        serde_json::from_str(&fs::read_to_string(&deliveries_path).unwrap()).unwrap();
    assert_eq!(stored["schema"], 1);
    let records = stored["deliveries"].as_array().unwrap();
    assert_eq!(records.len(), 3, "{stored}");
    let ok_record = records
        .iter()
        .find(|item| item["subscriptionId"] == "task-ok")
        .unwrap_or_else(|| panic!("缺少 task-ok 投递记录：{stored}"));
    assert_eq!(ok_record["eventKind"], "task.succeeded");
    assert_eq!(ok_record["pluginId"], PLUGIN_ID);
    assert_eq!(ok_record["actionId"], "on-task");
    assert_eq!(ok_record["status"], "ok");
    assert!(ok_record.get("errorCode").is_none());
    assert!(ok_record["outputBytes"].as_u64().unwrap() > 0);
    assert!(ok_record["outputSha256"]
        .as_str()
        .unwrap()
        .chars()
        .all(|ch| ch.is_ascii_hexdigit()));
    assert_eq!(ok_record["outputSha256"].as_str().unwrap().len(), 64);
    let bad_record = records
        .iter()
        .find(|item| item["subscriptionId"] == "task-bad")
        .unwrap();
    assert_eq!(bad_record["status"], "failed");
    assert_eq!(bad_record["errorCode"], "event.input-invalid");
    let boom_record = records
        .iter()
        .find(|item| item["subscriptionId"] == "task-boom")
        .unwrap();
    assert_eq!(boom_record["status"], "failed");
    assert_eq!(boom_record["errorCode"], "event.execution-failed");
    assert!(records
        .iter()
        .all(|item| item["atMs"].as_u64().unwrap() > 0 && item["durationMs"].is_number()));

    // 控制台事件页返回最近投递（最新在前）与可用订阅。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/events",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    let recent = view["deliveries"].as_array().unwrap();
    assert_eq!(recent.len(), 3, "{body}");
    assert_eq!(recent[0]["subscriptionId"], "task-ok");
    assert_eq!(recent[0]["status"], "ok");
    assert!(
        !body.contains("notifications.compact|"),
        "投递记录不应含输出正文：{body}"
    );

    // 停用插件后事件继续发布，但不再产生投递。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/disable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "停用插件失败（内核事实写入应正常）：{body}");
    let (ok, _, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--task",
        "notifications.compact",
    ]);
    assert!(ok, "停用后 task-run 失败：{stderr}");
    let stored: Value =
        serde_json::from_str(&fs::read_to_string(&deliveries_path).unwrap()).unwrap();
    assert_eq!(stored["deliveries"].as_array().unwrap().len(), 3);

    // 重新启用但撤销权限后同样不投递；重新授权后恢复投递。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/enable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "重新启用失败：{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/read-local/revoke"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "撤销权限失败：{body}");
    let (ok, _, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--task",
        "notifications.compact",
    ]);
    assert!(ok, "撤销权限后 task-run 失败：{stderr}");
    let stored: Value =
        serde_json::from_str(&fs::read_to_string(&deliveries_path).unwrap()).unwrap();
    assert_eq!(stored["deliveries"].as_array().unwrap().len(), 3);

    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/read-local/grant"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "重新授权失败：{body}");
    let (ok, _, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--task",
        "notifications.compact",
    ]);
    assert!(ok, "重新授权后 task-run 失败：{stderr}");
    let stored: Value =
        serde_json::from_str(&fs::read_to_string(&deliveries_path).unwrap()).unwrap();
    assert_eq!(stored["deliveries"].as_array().unwrap().len(), 6);
}
