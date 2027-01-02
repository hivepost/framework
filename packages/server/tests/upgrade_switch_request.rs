//! 升级系统 4G-1 · 自动安全更新闭环到 switched（服务端协作重启）集成测试：
//! 真实 PostgreSQL + 真实服务端/ops 二进制：自动安全更新应用成功写入切换请求（schema 1、0600、
//! 令牌/目标版本/时间/来源）→ 服务端 watcher 丢弃无效/过期/不匹配请求并审计 → 有效请求由
//! 服务端系统会话自动切换发布、重启，新进程 `finalize_restart_on_boot` 收尾到 restarted。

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

const ADMIN_USERNAME: &str = "switch_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Switch-2026";
const ADMIN_EMAIL: &str = "switch_owner@example.com";

fn server_binary_name() -> &'static str {
    if cfg!(windows) {
        "hivepost-server.exe"
    } else {
        "hivepost-server"
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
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

impl ServerGuard {
    fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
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

fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if predicate() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(80));
    }
}

fn spawn_site(site: &Path, update_key: &str, feed_url: &str, poll_ms: &str) -> (ServerGuard, u16) {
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
        .env("HIVEPOST_SWITCH_REQUEST_POLL_MS", poll_ms)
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
        (server_name.as_str(), b"fake-server-switch"),
        ("README.txt", b"readme-switch"),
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
        "releaseNotes": "自动切换重启测试",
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

fn kill_pid(pid: u32) {
    if cfg!(windows) {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    } else {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
}

fn audit_events(port: u16, action: &str, cookie: &str) -> Vec<Value> {
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/audit?action={action}&limit=100"),
        None,
        &[("Cookie", cookie)],
    );
    assert_eq!(status, 200, "读取审计失败：{body}");
    json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn write_switch_request(site: &Path, value: &Value) {
    let path = site.join("data/ops/upgrade-switch-request.json");
    fs::write(&path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_switches_restarts_on_valid_request_and_drops_stale_ones() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 watcher_switches_restarts 测试：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    let signer = PublisherSigner::generate();
    let pkg_server = spawn_static_server();
    let feed_server = spawn_static_server();
    let pkg_url = format!("http://127.0.0.1:{}/package.zip", pkg_server.port);
    let feed_url = format!("http://127.0.0.1:{}/feed.json", feed_server.port);
    let key = signer.public_key_spki();
    let pkg = release_package("0.6.0");
    pkg_server.set(pkg.clone());
    let feed_manifest = signed_manifest(&signer, "security", "0.6.0", &pkg, &pkg_url);
    feed_server.set(serde_json::to_vec(&feed_manifest).unwrap());

    // 1) 先以关闭 watcher 的服务端完成安装/开启自动安全更新；ops 只负责写切换请求。
    let (guard1, port) = spawn_site(&site, key, &feed_url, "0");
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "切换请求测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let (cookie, csrf) = login_raw(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    let headers = [
        ("Cookie", cookie.as_str()),
        ("X-Hivepost-CSRF", csrf.as_str()),
    ];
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

    let tx_path = site.join("data/ops/upgrade-transaction.json");
    let request_path = site.join("data/ops/upgrade-switch-request.json");
    let (ok, stdout, stderr) = run_auto_task(&site, key, &feed_url);
    assert!(ok, "自动安全更新应成功：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(
        report["tasks"][0]["detail"]["status"], "applied",
        "{stdout}"
    );
    assert_eq!(
        report["tasks"][0]["detail"]["switchRequested"], true,
        "{stdout}"
    );
    let tx: Value = serde_json::from_str(&fs::read_to_string(&tx_path).unwrap()).unwrap();
    assert_eq!(tx["stage"], "applied");
    assert_eq!(tx["trigger"], "auto");
    assert_eq!(tx["channel"], "security");
    let tx_token = tx["token"].as_str().unwrap().to_string();
    let request: Value = serde_json::from_str(&fs::read_to_string(&request_path).unwrap()).unwrap();
    assert_eq!(request["schema"], 1);
    assert_eq!(request["token"], tx_token.as_str());
    assert_eq!(request["toVersion"], "0.6.0");
    assert_eq!(request["source"], "auto");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["upgrade"]["switchRequest"]["pending"], true, "{view}");
    assert_eq!(view["upgrade"]["switchRequest"]["toVersion"], "0.6.0");
    assert_eq!(view["upgrade"]["switchRequest"]["source"], "auto");
    assert!(!view.to_string().contains(&tx_token));

    // 2) 关闭旧服务端，改写成不匹配请求后再以启用 watcher 的服务端启动：watcher 丢弃并审计，不切换。
    drop(guard1);
    let now_ms = now_unix_ms();
    write_switch_request(
        &site,
        &json!({
            "schema": 1,
            "token": "0".repeat(32),
            "toVersion": "0.6.0",
            "requestedAtMs": now_ms,
            "source": "auto",
        }),
    );
    let (mut guard2, port2) = spawn_site(&site, key, &feed_url, "80");
    assert!(
        wait_until(Duration::from_secs(10), || !request_path.exists()),
        "不匹配的切换请求应被 watcher 丢弃"
    );
    let events = audit_events(port2, "system.upgrade.switch-request", &cookie);
    assert!(
        events.iter().any(|event| {
            event["outcome"] == "failure"
                && event["actorType"] == "system"
                && event["detail"]["reason"] == "switch-request-mismatch"
                && event["detail"]["code"] == "upgrade.switch-request-mismatch"
                && event["detail"]["auto"] == true
        }),
        "缺少不匹配请求丢弃审计：{events:?}"
    );
    let (status, _, body) = http(
        port2,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["upgrade"]["transaction"]["stage"], "applied", "{view}");
    assert!(view["deployment"]["currentRelease"].is_null(), "{view}");
    assert!(tx_path.exists(), "丢弃无效请求不应改动升级事务");

    // 3) 过期请求（超过 TTL）同样丢弃并审计。
    write_switch_request(
        &site,
        &json!({
            "schema": 1,
            "token": tx_token.as_str(),
            "toVersion": "0.6.0",
            "requestedAtMs": now_unix_ms().saturating_sub(25 * 3_600_000),
            "source": "auto",
        }),
    );
    assert!(
        wait_until(Duration::from_secs(10), || !request_path.exists()),
        "过期切换请求应被 watcher 丢弃"
    );
    let events = audit_events(port2, "system.upgrade.switch-request", &cookie);
    assert!(
        events.iter().any(|event| {
            event["outcome"] == "failure" && event["detail"]["reason"] == "switch-request-expired"
        }),
        "缺少过期请求丢弃审计：{events:?}"
    );

    // 4) 损坏的请求文件丢弃并审计，事务保持 applied。
    fs::write(&request_path, b"{not-json").unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || !request_path.exists()),
        "损坏切换请求应被 watcher 丢弃"
    );
    let events = audit_events(port2, "system.upgrade.switch-request", &cookie);
    assert!(
        events.iter().any(|event| {
            event["outcome"] == "failure" && event["detail"]["reason"] == "switch-request-invalid"
        }),
        "缺少无效请求丢弃审计：{events:?}"
    );
    assert!(tx_path.exists());

    // 5) 有效请求：先把真实服务端程序放入 releases/0.6.0/（测试包内为占位文件），再写请求。
    let release_exe = site.join("releases/0.6.0").join(server_binary_name());
    assert!(release_exe.is_file(), "apply 应安装发布目录");
    fs::copy(env!("CARGO_BIN_EXE_hivepost-server"), &release_exe).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&release_exe, fs::Permissions::from_mode(0o755));
    }
    write_switch_request(
        &site,
        &json!({
            "schema": 1,
            "token": tx_token.as_str(),
            "toVersion": "0.6.0",
            "requestedAtMs": now_unix_ms(),
            "source": "auto",
        }),
    );
    let exited = guard2.wait_exit(Duration::from_secs(20));
    assert!(exited.is_some(), "消费有效切换请求后旧服务端应退出");
    assert!(
        wait_tcp(port2, Duration::from_secs(25)),
        "新版本服务端应重新监听同一端口"
    );
    let (status, _, body) = http(
        port2,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["upgrade"]["inProgress"], false, "{view}");
    assert_eq!(view["deployment"]["currentRelease"], "0.6.0", "{view}");
    assert_eq!(view["upgrade"]["lastRestart"]["ok"], true, "{view}");
    assert!(
        view["upgrade"]["lastRestart"]["finalizedAtMs"]
            .as_u64()
            .unwrap()
            > 0,
        "{view}"
    );
    assert!(!tx_path.exists(), "新进程启动后应清理升级事务");
    assert!(!request_path.exists(), "有效请求消费后应删除请求文件");
    assert!(view["upgrade"]["switchRequest"].is_null(), "{view}");

    let events = audit_events(port2, "system.upgrade.switch-request", &cookie);
    assert!(
        events.iter().any(|event| {
            event["outcome"] == "success"
                && event["actorType"] == "system"
                && event["detail"]["toVersion"] == "0.6.0"
                && event["detail"]["auto"] == true
        }),
        "缺少切换请求成功消费审计：{events:?}"
    );
    let success_events = audit_events(port2, "system.upgrade.success", &cookie);
    assert!(
        success_events.iter().any(|event| {
            event["detail"]["stage"] == "switched"
                && event["actorType"] == "system"
                && event["detail"]["auto"] == true
                && event["detail"]["trigger"] == "auto"
        }),
        "缺少系统身份 switched 审计：{success_events:?}"
    );
    assert!(
        success_events.iter().any(|event| {
            event["detail"]["stage"] == "restarted"
                && event["actorType"] == "system"
                && event["detail"]["auto"] == true
        }),
        "缺少系统身份 restarted 收尾审计：{success_events:?}"
    );

    // 清理新进程（由旧进程/helper 拉起，不受 ServerGuard 管理）。
    let result_raw = fs::read_to_string(site.join("data/ops/upgrade-restart-result.json")).unwrap();
    let result: Value = serde_json::from_str(&result_raw).unwrap();
    if let Some(pid) = result["launchedPid"].as_u64() {
        kill_pid(pid as u32);
    }
}
