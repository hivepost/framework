//! 升级系统 4F-3 · 自动安全更新任务（`update.auto`）集成测试（真实 PostgreSQL + 真实服务端/ops 二进制）：
//! 默认关闭 → 显式开启 → 仅 security 通道（stable 清单跳过）→ 验签失败拒绝且无副作用 →
//! 维护窗口外跳过 → 维护窗口内只经官方源自动完成门控/回滚点/暂存/解包/应用（applied，待管理员切换发布）
//! → 事务、回滚点、系统身份审计、事件与站内提醒 → 已有事务时跳过。

mod support;

use hivepost_core::publisher::PublisherSigner;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "auto_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Auto-2026";
const ADMIN_EMAIL: &str = "auto_owner@example.com";

fn server_binary_name() -> &'static str {
    if cfg!(windows) {
        "hivepost-server.exe"
    } else {
        "hivepost-server"
    }
}

struct StaticServer {
    port: u16,
    state: Arc<Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
}

impl StaticServer {
    fn set(&self, body: Vec<u8>) {
        *self.state.lock().unwrap() = body;
    }
}

impl Drop for StaticServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn spawn_static_server() -> StaticServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let state = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let state_clone = state.clone();
    let stop_clone = stop.clone();
    thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                raw.extend_from_slice(&buf[..n]);
                                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let body = state_clone.lock().unwrap().clone();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&body);
                    let _ = stream.flush();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    StaticServer { port, state, stop }
}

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

fn wait_tcp(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(60));
    }
    true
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
        .env_remove("INVOCATION_ID")
        .env_remove("JOURNAL_STREAM")
        .env("HIVEPOST_DEPLOYMENT", "site")
        .env("HIVEPOST_UPDATE_PUBLIC_KEY", update_key)
        .env("HIVEPOST_UPDATE_FEED_URL", feed_url)
        // 该用例只验证自动应用到 applied（待管理员确认），关闭 watcher 避免服务端抢先切换重启。
        .env("HIVEPOST_SWITCH_REQUEST_POLL_MS", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hivepost-server");
    let guard = ServerGuard { child };
    assert!(wait_tcp(port, Duration::from_secs(20)), "server 未启动");
    (guard, port)
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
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
    let _ = stream.read_to_end(&mut response);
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

fn login_raw(port: u16, username: &str, password: &str) -> (String, String) {
    let body = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&body), &[]);
    assert_eq!(status, 200, "登录失败：{body}");
    let csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let cookie = head
        .split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
        .expect("缺少 Cookie");
    (cookie, csrf)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let nb = name.as_bytes();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(nb);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&[0; 4]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(nb);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn release_package(version: &str) -> Vec<u8> {
    let version_file = format!("hivepost-server {version} test-target\n");
    let server_name = server_binary_name().to_string();
    make_zip(&[
        (server_name.as_str(), b"fake-server-auto"),
        ("README.txt", b"readme-auto"),
        ("VERSION", version_file.as_bytes()),
        (
            "config/hivepost.example.json",
            b"{\"listen\":\"127.0.0.1:8787\"}",
        ),
        ("themes/demo/theme.json", b"{\"schema\":1}"),
    ])
}

fn signed_manifest(
    signer: &PublisherSigner,
    channel: &str,
    version: &str,
    package: &[u8],
    url: &str,
) -> Value {
    let mut value = json!({
        "schema": 1,
        "channel": channel,
        "version": version,
        "minFromVersion": "0.3.0",
        "schemaRange": { "min": 1, "max": 1 },
        "package": {
            "sha256": sha256_hex(package),
            "sizeBytes": package.len(),
            "url": url
        },
        "releaseNotes": "自动安全更新测试",
        "publishedAt": "2026-12-30T10:00:00Z",
        "platforms": ["linux-x64", "windows-x64", "macos-arm64"]
    });
    value["signature"] = json!(signer.sign(&value).unwrap());
    value
}

fn run_auto_task(site: &Path, update_key: &str, feed_url: &str) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_hivepost-server-ops"))
        .arg("task-run")
        .arg("--task")
        .arg("update.auto")
        .arg("--site-dir")
        .arg(site)
        .env_remove("HIVEPOST_PUBLISHER_REGISTRY")
        .env_remove("INVOCATION_ID")
        .env_remove("JOURNAL_STREAM")
        .env("HIVEPOST_DEPLOYMENT", "site")
        .env("HIVEPOST_UPDATE_PUBLIC_KEY", update_key)
        .env("HIVEPOST_UPDATE_FEED_URL", feed_url)
        .output()
        .expect("run hivepost-server-ops");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_security_update_runs_only_security_channel_with_gates_and_rollback_point() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 auto_security_update 测试：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    let signer = PublisherSigner::generate();
    let attacker = PublisherSigner::generate();
    let pkg_server = spawn_static_server();
    let feed_server = spawn_static_server();
    let pkg_url = format!("http://127.0.0.1:{}/package.zip", pkg_server.port);
    let feed_url = format!("http://127.0.0.1:{}/feed.json", feed_server.port);
    let key = signer.public_key_spki();
    let (_guard, port) = spawn_site(&site, key, &feed_url);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "自动安全更新测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "{body}");
    let (cookie, csrf) = login_raw(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    let headers = [
        ("Cookie", cookie.as_str()),
        ("X-Hivepost-CSRF", csrf.as_str()),
    ];
    let http_get = |path: &str| {
        let (status, _, body) = http(port, "GET", path, None, &[("Cookie", cookie.as_str())]);
        assert_eq!(status, 200, "{path}: {body}");
        json_body(&body)
    };

    let pkg = release_package("0.5.0");
    pkg_server.set(pkg.clone());
    let tx_path = site.join("data/ops/upgrade-transaction.json");
    let switch_request_path = site.join("data/ops/upgrade-switch-request.json");

    // 1) 默认关闭：任务视图默认不启用，ops task-run 跳过且无任何副作用。
    let tasks_view = http_get("/api/console/tasks");
    let task = tasks_view["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "update.auto")
        .expect("任务视图应包含 update.auto");
    assert_eq!(task["enabled"], false);
    assert_eq!(task["intervalHours"], 1);
    let feed_manifest = signed_manifest(&signer, "security", "0.5.0", &pkg, &pkg_url);
    feed_server.set(serde_json::to_vec(&feed_manifest).unwrap());
    let (ok, stdout, stderr) = run_auto_task(&site, key, &feed_url);
    assert!(ok, "未开启时任务应跳过：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(report["tasks"][0]["taskId"], "update.auto");
    assert_eq!(report["tasks"][0]["ran"], false);
    assert_eq!(report["tasks"][0]["skippedReason"], "disabled");
    assert!(!tx_path.exists());
    assert!(
        !switch_request_path.exists(),
        "自动安全更新关闭时不应产生切换请求"
    );

    // 2) 实例管理员显式开启（窗口未启用 = 不限时间）。
    let enable = json!({
        "channel": "stable",
        "autoSecurityEnabled": true,
        "maintenanceWindow": { "enabled": false, "weekdays": [1, 2, 3, 4, 5, 6, 7], "startMinute": 0, "durationMinutes": 60 },
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/settings",
        Some(&enable),
        &headers,
    );
    assert_eq!(status, 200, "{body}");

    // 3) 只自动安装 security 通道：官方源返回 stable 清单 → 跳过，不准备、不建回滚点、不开维护。
    let stable_manifest = signed_manifest(&signer, "stable", "0.5.0", &pkg, &pkg_url);
    feed_server.set(serde_json::to_vec(&stable_manifest).unwrap());
    let (ok, stdout, stderr) = run_auto_task(&site, key, &feed_url);
    assert!(ok, "stable 清单应安全跳过：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(report["tasks"][0]["ran"], true);
    assert_eq!(
        report["tasks"][0]["detail"]["status"], "channel-mismatch",
        "{stdout}"
    );
    assert!(!tx_path.exists());
    assert!(
        !switch_request_path.exists(),
        "stable 清单被跳过时不应产生切换请求"
    );
    assert!(http_get("/api/console/updates/rollback-points")["points"]
        .as_array()
        .unwrap()
        .is_empty());

    // 4) 错签名拒绝（fail-closed）：任务失败、无事务/维护/回滚点，lastError 记录 update.signature。
    let forged = signed_manifest(&attacker, "security", "0.5.0", &pkg, &pkg_url);
    feed_server.set(serde_json::to_vec(&forged).unwrap());
    let (ok, stdout, stderr) = run_auto_task(&site, key, &feed_url);
    assert!(!ok, "错签名清单应导致任务失败：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(
        report["tasks"][0]["errorCode"], "update.signature",
        "{stdout}"
    );
    assert!(!tx_path.exists());
    assert!(!switch_request_path.exists());
    let view = http_get("/api/console/updates");
    assert_eq!(view["lastError"]["code"], "update.signature");
    assert_eq!(view["lastError"]["auto"], true);
    let settings_view = http_get("/api/console/settings");
    assert_eq!(settings_view["maintenance"]["enabled"], false);

    // 5) 维护窗口外：任务跳过（outside-maintenance-window），不检查/下载。
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let iso_weekday = ((now_secs / 86_400 + 3) % 7) + 1;
    let other_day = if iso_weekday == 7 { 1 } else { iso_weekday + 1 };
    let closed_window = json!({
        "channel": "stable",
        "autoSecurityEnabled": true,
        "maintenanceWindow": { "enabled": true, "weekdays": [other_day], "startMinute": 0, "durationMinutes": 60 },
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/settings",
        Some(&closed_window),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    feed_server.set(serde_json::to_vec(&feed_manifest).unwrap());
    let (ok, stdout, stderr) = run_auto_task(&site, key, &feed_url);
    assert!(ok, "窗口外应跳过：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(report["tasks"][0]["ran"], false);
    assert_eq!(
        report["tasks"][0]["skippedReason"],
        "outside-maintenance-window"
    );
    assert!(!tx_path.exists());

    // 6) 重新关闭窗口（不限时间），security 清单自动完成全链路到 applied（待管理员切换发布）。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/settings",
        Some(&enable),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    feed_server.set(serde_json::to_vec(&feed_manifest).unwrap());
    let (ok, stdout, stderr) = run_auto_task(&site, key, &feed_url);
    assert!(ok, "自动安全更新应成功：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    let task_report = &report["tasks"][0];
    assert_eq!(task_report["ran"], true, "{stdout}");
    assert_eq!(task_report["ok"], true, "{stdout}");
    assert_eq!(task_report["detail"]["status"], "applied", "{stdout}");
    assert_eq!(task_report["detail"]["trigger"], "auto");
    assert_eq!(task_report["detail"]["toVersion"], "0.5.0");
    assert_eq!(task_report["detail"]["channel"], "security");
    assert_eq!(task_report["detail"]["restartPending"], true);
    let rollback_point_id = task_report["detail"]["rollbackPointId"]
        .as_str()
        .unwrap()
        .to_string();

    // 事务：applied、trigger auto、channel security、保留升级回滚点；维护模式已还原。
    let tx: Value = serde_json::from_str(&fs::read_to_string(&tx_path).unwrap()).unwrap();
    assert_eq!(tx["stage"], "applied");
    assert_eq!(tx["trigger"], "auto");
    assert_eq!(tx["channel"], "security");
    assert_eq!(tx["rollbackPointId"], rollback_point_id.as_str());
    assert_eq!(tx["maintenancePrevEnabled"], false);
    assert_eq!(task_report["detail"]["switchRequested"], true, "{stdout}");
    assert!(site.join("releases/0.5.0").is_dir());
    // 应用成功后写入切换请求（schema 1、0600、含事务令牌/目标版本/时间/来源），不含多余字段。
    let request_raw = fs::read_to_string(&switch_request_path).expect("应写入切换请求文件");
    let switch_request: Value = serde_json::from_str(&request_raw).unwrap();
    assert_eq!(switch_request["schema"], 1);
    assert_eq!(switch_request["token"], tx["token"]);
    assert_eq!(switch_request["toVersion"], "0.5.0");
    assert_eq!(switch_request["source"], "auto");
    assert!(
        switch_request["requestedAtMs"].as_u64().unwrap() > 0,
        "{request_raw}"
    );
    assert_eq!(switch_request.as_object().unwrap().len(), 5);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&switch_request_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "切换请求文件应为 0600");
    }
    let version = fs::read_to_string(site.join("VERSION")).unwrap_or_default();
    if !version.is_empty() {
        assert!(version.contains("0.5.0"), "{version}");
    }
    assert_eq!(
        http_get("/api/console/settings")["maintenance"]["enabled"],
        false
    );
    let points = http_get("/api/console/updates/rollback-points");
    assert_eq!(points["points"][0]["pointId"], rollback_point_id.as_str());
    assert_eq!(points["points"][0]["trigger"], "upgrade");
    let view = http_get("/api/console/updates");
    assert_eq!(view["upgrade"]["inProgress"], true);
    assert_eq!(view["upgrade"]["transaction"]["stage"], "applied");
    assert_eq!(view["upgrade"]["transaction"]["trigger"], "auto");
    assert_eq!(view["autoUpdate"]["lastAttempt"]["outcome"], "applied");
    assert_eq!(view["autoUpdate"]["lastAttempt"]["version"], "0.5.0");
    assert_eq!(view["upgrade"]["switchRequest"]["pending"], true);
    assert_eq!(view["upgrade"]["switchRequest"]["toVersion"], "0.5.0");
    assert_eq!(view["upgrade"]["switchRequest"]["source"], "auto");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/badge",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let badge = json_body(&body);
    assert_eq!(badge["pendingSwitch"], true, "{body}");
    assert_eq!(badge["switchRequested"], true, "{body}");
    assert_eq!(badge["transactionStage"], "applied", "{body}");
    assert_eq!(badge["transactionTrigger"], "auto", "{body}");
    assert_eq!(badge["tone"], "danger", "{body}");
    let view_text = view.to_string();
    assert!(
        !view_text.contains(tx["token"].as_str().unwrap()),
        "更新视图不应回显事务令牌"
    );

    // 审计：system 身份、start 成功覆盖准备/暂存/解包、success applied、rollback create。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.start&limit=100",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let events = audit["events"].as_array().unwrap();
    for stage in ["rollback-point-ready", "package-staged", "package-unpacked"] {
        assert!(
            events.iter().any(|event| event["detail"]["stage"] == stage
                && event["detail"]["auto"] == true
                && event["actorType"] == "system"),
            "审计缺少自动阶段 {stage}：{body}"
        );
    }
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.success&limit=100",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    assert!(
        audit["events"].as_array().unwrap().iter().any(|event| {
            event["detail"]["stage"] == "applied" && event["actorType"] == "system"
        }),
        "缺少系统身份 applied 成功审计：{body}"
    );
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.rollback&limit=100",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    assert!(
        audit["events"].as_array().unwrap().iter().any(|event| {
            event["detail"]["op"] == "create"
                && event["detail"]["auto"] == true
                && event["actorType"] == "system"
        }),
        "缺少系统身份回滚点创建审计：{body}"
    );

    // 事件与站内提醒：system.upgrade.succeeded 与 notices 落盘。
    let events_log = fs::read_to_string(site.join("data/ops/events.jsonl")).unwrap_or_default();
    assert!(
        events_log.contains("\"kind\":\"system.upgrade.succeeded\""),
        "{events_log}"
    );
    let notices_raw =
        fs::read_to_string(site.join("data/ops/system-notices.json")).unwrap_or_default();
    assert!(
        notices_raw.contains("system.upgrade.succeeded"),
        "{notices_raw}"
    );

    // 7) 已有进行中事务（applied 待切换）：再次运行跳过 upgrade-in-progress，不新建回滚点。
    let points_before = http_get("/api/console/updates/rollback-points")["points"]
        .as_array()
        .unwrap()
        .len();
    let (ok, stdout, stderr) = run_auto_task(&site, key, &feed_url);
    assert!(ok, "已有事务时应跳过：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(report["tasks"][0]["ran"], true);
    assert_eq!(
        report["tasks"][0]["detail"]["status"], "upgrade-in-progress",
        "{stdout}"
    );
    assert_eq!(
        http_get("/api/console/updates/rollback-points")["points"]
            .as_array()
            .unwrap()
            .len(),
        points_before
    );
}
