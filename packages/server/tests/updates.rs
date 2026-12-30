//! 升级系统 · 更新契约与兼容门控集成测试（真实 PostgreSQL + 本地假官方更新源）：
//! 验签/错签名/篡改拒绝 → 通道与平台门控 → 降级拒绝 → 最低来源版本拒绝 → schema 区间与超前拒绝 →
//! 兼容扩展阻断（已安装插件 hostVersion 不允许目标版本）→ 卸载后可用并发布
//! `system.upgrade.available`（同版本只公告一次）→ 官方源拉取（含 chunked）→ 通道切换与持久化 →
//! 审计 `system.update.check` 不含清单正文 → 成员 403 与缺 CSRF 403。

mod support;

use hivepost_core::publisher::PublisherSigner;
use serde_json::{json, Value};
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

const ADMIN_USERNAME: &str = "update_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Update-2026";
const ADMIN_EMAIL: &str = "update_owner@example.com";
const MEMBER_USERNAME: &str = "update_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Update-2026";
const PLUGIN_ID: &str = "pin-host";
const NOTES_MARKER: &str = "稳定性改进与安全修复-审计正文标记";
const PACKAGE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/* -------------------- 假官方更新源（HTTP） -------------------- */

struct FeedState {
    status: u16,
    body: Vec<u8>,
    chunked: bool,
    requests: Vec<String>,
}

struct FakeFeed {
    port: u16,
    state: Arc<Mutex<FeedState>>,
    stop: Arc<AtomicBool>,
}

impl FakeFeed {
    fn set(&self, status: u16, body: &Value, chunked: bool) {
        let mut guard = self.state.lock().unwrap();
        guard.status = status;
        guard.body = serde_json::to_vec(body).unwrap();
        guard.chunked = chunked;
    }

    fn requests(&self) -> usize {
        self.state.lock().unwrap().requests.len()
    }
}

impl Drop for FakeFeed {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn spawn_fake_feed() -> FakeFeed {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let state = Arc::new(Mutex::new(FeedState {
        status: 200,
        body: b"{}".to_vec(),
        chunked: false,
        requests: Vec::new(),
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let state_clone = state.clone();
    let stop_clone = stop.clone();
    thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    handle_feed(stream, &state_clone);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    FakeFeed { port, state, stop }
}

fn handle_feed(mut stream: TcpStream, state: &Arc<Mutex<FeedState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let request_line = String::from_utf8_lossy(&raw)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let (status, body, chunked) = {
        let mut guard = state.lock().unwrap();
        guard.requests.push(request_line);
        (guard.status, guard.body.clone(), guard.chunked)
    };
    let head = if chunked {
        format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
    };
    let _ = stream.write_all(head.as_bytes());
    if chunked {
        if !body.is_empty() {
            let _ = stream.write_all(format!("{:x}\r\n", body.len()).as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.write_all(b"\r\n");
        }
        let _ = stream.write_all(b"0\r\n\r\n");
    } else {
        let _ = stream.write_all(&body);
    }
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

fn spawn_site(site: &Path, update_key: &str, feed_url: &str) -> (ServerGuard, u16) {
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
        .env("HIVEPOST_UPDATE_PUBLIC_KEY", update_key)
        .env("HIVEPOST_UPDATE_FEED_URL", feed_url)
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

fn write_pinned_plugin(site: &Path) {
    let root = site.join("plugins").join(PLUGIN_ID);
    fs::create_dir_all(&root).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": PLUGIN_ID,
        "name": "锁定宿主的演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": "^0.4.0",
        "needs": {},
        "data": { "where": "local-vault", "operator": null },
        "permissions": [],
        "requires": [],
        "keeps": []
    });
    fs::write(
        root.join("plugin.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

fn manifest_body(version: &str, channel: &str, min_from: Option<&str>, schema: Value) -> Value {
    json!({
        "schema": 1,
        "channel": channel,
        "version": version,
        "minFromVersion": min_from,
        "schemaRange": schema,
        "package": {
            "sha256": PACKAGE_SHA,
            "sizeBytes": 1048576,
            "url": "https://example.com/hivepost-server.zip"
        },
        "releaseNotes": NOTES_MARKER,
        "publishedAt": "2026-12-30T10:00:00Z",
        "platforms": ["linux-x64", "windows-x64", "macos-arm64"]
    })
}

fn signed_manifest(signer: &PublisherSigner, body: Value) -> Value {
    let mut value = body;
    let signature = signer.sign(&value).unwrap();
    value["signature"] = json!(signature);
    value
}

fn check_offline(
    port: u16,
    admin_headers: &[(&str, &str)],
    manifest: &Value,
) -> (u16, Value, String) {
    let payload = json!({ "manifest": manifest }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/check",
        Some(&payload),
        admin_headers,
    );
    let parsed = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
    (status, parsed, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_contract_verification_and_compatibility_gates_end_to_end() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 update_contract_verification_and_compatibility_gates_end_to_end：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    write_pinned_plugin(&site);

    let official = PublisherSigner::generate();
    let attacker = PublisherSigner::generate();
    let feed = spawn_fake_feed();
    let feed_url = format!("http://127.0.0.1:{}/manifest.json", feed.port);
    let (_guard, port) = spawn_site(&site, official.public_key_spki(), &feed_url);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "更新测试站",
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

    let current = env!("CARGO_PKG_VERSION").to_string();

    // 1) 初始更新视图：当前版本、信任根已配置（公钥只以指纹呈现）、通道默认 stable、无检查记录。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["currentVersion"], current);
    assert_eq!(view["channel"], "stable");
    assert_eq!(view["trustRoot"]["configured"], true);
    assert_eq!(view["trustRoot"]["keyCount"], 1);
    assert_eq!(view["trustRoot"]["fingerprints"][0], official.fingerprint());
    assert!(
        !body.contains(official.public_key_spki()),
        "视图不得回显公钥原文"
    );
    assert_eq!(view["feed"]["configured"], true);
    assert_eq!(view["installSupported"], false);
    assert_eq!(view["autoUpdate"]["supported"], true);
    assert_eq!(view["autoUpdate"]["enabled"], false);
    assert_eq!(view["settings"]["autoSecurityEnabled"], false);
    assert_eq!(view["settings"]["maintenanceWindow"]["enabled"], false);
    assert_eq!(view["window"]["enabled"], false);
    assert_eq!(view["window"]["allowedNow"], true);
    assert!(view["lastCheck"].is_null());
    assert!(view["lastError"].is_null());

    // 1a) 更新徽标（仅实例管理员）：初始无可用/阻断更新与待切换事务；总览内嵌同一徽标。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/badge",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let badge = json_body(&body);
    assert_eq!(badge["available"], false);
    assert_eq!(badge["blocked"], false);
    assert_eq!(badge["blockedCount"], 0);
    assert_eq!(badge["pendingSwitch"], false);
    assert_eq!(badge["pendingRestart"], false);
    assert_eq!(badge["switchRequested"], false);
    assert_eq!(badge["upgradeInProgress"], false);
    assert_eq!(badge["count"], 0);
    assert_eq!(badge["tone"], "muted");
    assert!(!body.contains(official.public_key_spki()));
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["updateBadge"]["count"],
        0,
        "总览应内嵌更新徽标：{body}"
    );

    // 1b) 更新设置：默认关闭自动安全更新；非法通道/窗口拒绝；实例管理员显式保存并审计。
    let bad_channel = json!({
        "channel": "nightly",
        "autoSecurityEnabled": true,
        "maintenanceWindow": { "enabled": false, "weekdays": [1], "startMinute": 0, "durationMinutes": 60 },
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/settings",
        Some(&bad_channel),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "update.channel");
    let bad_window = json!({
        "channel": "stable",
        "autoSecurityEnabled": true,
        "maintenanceWindow": { "enabled": true, "weekdays": [0], "startMinute": 0, "durationMinutes": 60 },
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/settings",
        Some(&bad_window),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "update.window");
    let auto_settings = json!({
        "channel": "stable",
        "autoSecurityEnabled": true,
        "maintenanceWindow": { "enabled": true, "weekdays": [1, 3, 5], "startMinute": 1080, "durationMinutes": 120 },
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/settings",
        Some(&auto_settings),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "保存更新设置必须携带 CSRF：{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/settings",
        Some(&auto_settings),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let saved = json_body(&body);
    assert_eq!(saved["settings"]["autoSecurityEnabled"], true, "{body}");
    assert_eq!(saved["autoUpdate"]["enabled"], true, "{body}");
    assert_eq!(saved["window"]["enabled"], true, "{body}");
    assert_eq!(saved["window"]["timezone"], "UTC", "{body}");
    assert_eq!(saved["window"]["inWindow"], saved["window"]["allowedNow"]);
    assert_eq!(
        saved["settings"]["maintenanceWindow"]["weekdays"],
        json!([1, 3, 5])
    );
    assert_eq!(saved["settings"]["maintenanceWindow"]["startMinute"], 1080);
    assert_eq!(
        saved["settings"]["maintenanceWindow"]["durationMinutes"],
        120
    );
    let settings_file = fs::read_to_string(site.join("data/console/settings.json")).unwrap();
    assert!(
        settings_file.contains("\"autoSecurityEnabled\": true"),
        "{settings_file}"
    );
    assert!(
        settings_file.contains("\"durationMinutes\": 120"),
        "{settings_file}"
    );
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.update.settings",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let settings_audit = json_body(&body);
    let settings_events = settings_audit["events"].as_array().unwrap();
    assert_eq!(settings_events.len(), 1, "{body}");
    assert_eq!(settings_events[0]["outcome"], "success");
    assert_eq!(settings_events[0]["detail"]["autoSecurityEnabled"], true);
    assert_eq!(settings_events[0]["detail"]["windowEnabled"], true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = site.join("data/console/settings.json");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 2) 非信任密钥签名 → 400 update.signature；篡改已签名字段同样拒绝。
    let forged = signed_manifest(
        &attacker,
        manifest_body("0.5.0", "stable", Some("0.3.0"), json!({"min":1,"max":1})),
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &forged);
    assert_eq!(status, 400, "{body}");
    assert_eq!(parsed["code"], "update.signature");

    let mut tampered = signed_manifest(
        &official,
        manifest_body("0.5.0", "stable", Some("0.3.0"), json!({"min":1,"max":1})),
    );
    tampered["version"] = json!("0.5.1");
    let (status, parsed, body) = check_offline(port, &admin_headers, &tampered);
    assert_eq!(status, 400, "{body}");
    assert_eq!(parsed["code"], "update.signature");

    // 失败写入 lastError，且不发布可用事件。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["lastError"]["code"], "update.signature");
    assert!(view["lastCheck"].is_null());
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap_or_default();
    assert!(
        !events_log.contains("system.upgrade.available"),
        "验签失败的检查不得发布可用事件"
    );

    // 3) 降级拒绝、最低来源版本拒绝、schema 区间拒绝、schema 超前拒绝。
    let downgrade = signed_manifest(
        &official,
        manifest_body("0.1.0", "stable", None, json!({"min":1,"max":1})),
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &downgrade);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "update.downgrade");

    let too_old = signed_manifest(
        &official,
        manifest_body("0.5.0", "stable", Some("0.4.5"), json!({"min":1,"max":1})),
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &too_old);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "update.source-too-old");

    let schema_range = signed_manifest(
        &official,
        manifest_body("0.5.0", "stable", Some("0.3.0"), json!({"min":2,"max":3})),
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &schema_range);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "update.schema-range");

    // 4) 同版本 → up-to-date（不执行扩展校验、不发布事件）。
    let up_to_date = signed_manifest(
        &official,
        manifest_body(&current, "stable", Some("0.3.0"), json!({"min":1,"max":1})),
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &up_to_date);
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["status"], "up-to-date");
    assert_eq!(parsed["lastCheck"]["blockers"], json!([]));

    // 5) 安装锁定宿主插件的扩展（hostVersion ^0.4.0）→ 目标 0.5.0 被阻断。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&json!({ "sourceId": PLUGIN_ID }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "安装插件失败：{body}");
    let available = signed_manifest(
        &official,
        manifest_body("0.5.0", "stable", Some("0.3.0"), json!({"min":1,"max":1})),
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &available);
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["status"], "blocked");
    assert_eq!(parsed["lastCheck"]["compatible"], false);
    let blockers = parsed["lastCheck"]["blockers"].as_array().unwrap();
    assert_eq!(blockers.len(), 1, "{blockers:?}");
    assert_eq!(blockers[0]["kind"], "plugin");
    assert_eq!(blockers[0]["id"], PLUGIN_ID);
    assert_eq!(blockers[0]["requirement"], "^0.4.0");
    let checks = parsed["lastCheck"]["checks"].as_array().unwrap();
    let extension_check = checks
        .iter()
        .find(|item| item["id"] == "extensions")
        .unwrap();
    assert_eq!(extension_check["ok"], false);
    assert!(parsed["lastCheck"]["keyFingerprint"] == official.fingerprint());
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/badge",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let badge = json_body(&body);
    assert_eq!(badge["blocked"], true, "{body}");
    assert_eq!(badge["blockedCount"], 1, "{body}");
    assert_eq!(badge["available"], false, "{body}");
    assert_eq!(badge["count"], 1, "{body}");
    assert_eq!(badge["tone"], "warn", "{body}");
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap_or_default();
    assert!(
        !events_log.contains("system.upgrade.available"),
        "被阻断的更新不得发布可用事件"
    );

    // 6) 卸载阻断插件后同一清单可用，并发布 system.upgrade.available（同版本仅公告一次）。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/uninstall"),
        Some("{}"),
        &admin_headers,
    );
    assert!(
        status == 200 || status == 204,
        "卸载插件失败：{status} {body}"
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &available);
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["status"], "available");
    assert_eq!(parsed["lastCheck"]["compatible"], true);
    assert_eq!(parsed["lastCheck"]["blockers"], json!([]));
    assert_eq!(parsed["lastCheck"]["manifest"]["version"], "0.5.0");
    assert_eq!(
        parsed["lastCheck"]["manifest"]["package"]["sha256"],
        PACKAGE_SHA
    );
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/badge",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let badge = json_body(&body);
    assert_eq!(badge["available"], true, "{body}");
    assert_eq!(badge["availableVersion"], "0.5.0", "{body}");
    assert_eq!(badge["blocked"], false, "{body}");
    assert_eq!(badge["count"], 1, "{body}");
    assert_eq!(badge["tone"], "danger", "{body}");
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap();
    let available_events = events_log
        .lines()
        .filter(|line| line.contains("\"kind\":\"system.upgrade.available\""))
        .count();
    assert_eq!(available_events, 1, "{events_log}");
    assert!(events_log.contains("\"version\":\"0.5.0\""), "{events_log}");
    // 再次检查同版本：不重复公告。
    let (status, parsed, body) = check_offline(port, &admin_headers, &available);
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["status"], "available");
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap();
    let available_events = events_log
        .lines()
        .filter(|line| line.contains("\"kind\":\"system.upgrade.available\""))
        .count();
    assert_eq!(available_events, 1, "同一版本只公告一次");

    // 6b) 更新可用同时写入站内提醒与更新通知视图；Agent 视图可见并可标记已读。
    let notices_file = site.join("data/ops/system-notices.json");
    let notices_raw = fs::read_to_string(&notices_file).unwrap();
    assert!(
        notices_raw.contains("system.upgrade.available"),
        "{notices_raw}"
    );
    assert!(notices_raw.contains("有可用更新"), "{notices_raw}");
    assert!(notices_raw.contains("v0.5.0"), "{notices_raw}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert!(view["notices"]["unread"].as_u64().unwrap() >= 1, "{body}");
    assert_eq!(
        view["notices"]["notices"][0]["kind"],
        "system.upgrade.available"
    );
    let notifications = view["notifications"].as_array().unwrap();
    assert!(
        notifications
            .iter()
            .any(|item| item["kind"] == "system.upgrade.available"
                && item["status"] == "skipped"
                && item["reason"] == "smtp.unconfigured"),
        "更新通知应记录事件总线投递结果：{body}"
    );
    let notice_id = view["notices"]["notices"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/agent",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let agent_view = json_body(&body);
    assert!(
        agent_view["notices"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == notice_id.as_str() && item["read"] == false),
        "Agent 视图应显示系统提醒：{body}"
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/notices/{notice_id}/read"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let after_read = json_body(&body);
    assert_eq!(after_read["unread"], 0, "{body}");
    assert_eq!(after_read["notices"][0]["read"], true, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/notices/notice-999999/read",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "notice.not-found");
    let (status, _, _) = http(
        port,
        "POST",
        "/api/console/notices/read-all",
        Some("{}"),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "站内提醒写操作必须携带 CSRF");

    // 7) 官方源拉取（chunked 响应）与通道门控：通道不一致 409；切换到 security 后可用并持久化。
    let feed_manifest = signed_manifest(
        &official,
        manifest_body("0.5.1", "stable", Some("0.3.0"), json!({"min":1,"max":1})),
    );
    feed.set(200, &feed_manifest, true);
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/check",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["lastCheck"]["source"], "feed");
    assert_eq!(parsed["lastCheck"]["status"], "available");
    assert_eq!(parsed["lastCheck"]["manifest"]["version"], "0.5.1");
    assert_eq!(feed.requests(), 1);

    let security_manifest = signed_manifest(
        &official,
        manifest_body("0.5.2", "security", Some("0.3.0"), json!({"min":1,"max":1})),
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &security_manifest);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "update.channel");
    let payload = json!({ "channel": "security", "manifest": security_manifest }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/check",
        Some(&payload),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["channel"], "security");
    assert_eq!(parsed["lastCheck"]["status"], "available");
    // 通道持久化到控制台设置。
    let settings_raw = fs::read_to_string(site.join("data/console/settings.json")).unwrap();
    assert!(settings_raw.contains("\"channel\""), "{settings_raw}");
    assert!(settings_raw.contains("security"), "{settings_raw}");
    // 通道切换保留自动安全更新开关与维护窗口设置。
    assert!(
        settings_raw.contains("\"autoSecurityEnabled\": true"),
        "{settings_raw}"
    );
    assert!(
        settings_raw.contains("\"durationMinutes\": 120"),
        "{settings_raw}"
    );

    // 8) 站点数据 schema 超前：写入 schema 2 的站点状态后拒绝（fail-closed），恢复后可用。
    let state_path = site.join("data/site-state.json");
    let original_state = fs::read_to_string(&state_path).unwrap();
    let mut ahead: Value = serde_json::from_str(&original_state).unwrap();
    ahead["schema"] = json!(2);
    fs::write(&state_path, serde_json::to_string_pretty(&ahead).unwrap()).unwrap();
    // 当前通道已切到 security：用 security 通道清单触发 schema 超前门控。
    let ahead_manifest = signed_manifest(
        &official,
        manifest_body("0.5.3", "security", Some("0.3.0"), json!({"min":1,"max":1})),
    );
    let (status, parsed, body) = check_offline(port, &admin_headers, &ahead_manifest);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "update.state-ahead");
    fs::write(&state_path, &original_state).unwrap();

    // 9) 官方源异常：HTTP 500 → 502 update.fetch；非 JSON → 400 update.manifest。
    feed.set(500, &json!({ "error": "boom" }), false);
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/check",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 502, "{body}");
    assert_eq!(json_body(&body)["code"], "update.fetch");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/check",
        Some("{\"unknownField\":1}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "update.request");

    // 10) 审计 system.update.check：成功与失败均有记录，且不含清单正文；状态文件落盘。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.update.check",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let events = audit["events"].as_array().unwrap();
    assert!(events.len() >= 8, "审计应有多次更新检查记录：{body}");
    assert!(
        events
            .iter()
            .any(|event| event["detail"]["status"] == "blocked"),
        "{body}"
    );
    assert!(
        events
            .iter()
            .any(|event| event["detail"]["status"] == "available"),
        "{body}"
    );
    assert!(
        events
            .iter()
            .any(|event| event["detail"]["code"] == "update.signature"),
        "{body}"
    );
    assert!(!body.contains(NOTES_MARKER), "审计不得包含更新日志正文");

    let state_file = site.join("data/ops/update-state.json");
    let state_raw = fs::read_to_string(&state_file).unwrap();
    assert_eq!(json_body(&state_raw)["schema"], 1);
    assert!(state_raw.contains("lastCheck"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&state_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "更新状态文件应为 0600");
    }

    // 11) 成员 403、缺 CSRF 403。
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
        "/api/console/updates",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/badge",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "普通成员不得读取更新徽标：{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "普通成员不得访问控制台总览：{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/check",
        Some("{}"),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/notices/read-all",
        Some("{}"),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/settings",
        Some(&auto_settings),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/check",
        Some("{}"),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
}
