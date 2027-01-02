//! 升级系统 4D-2 · 跨平台重启协议集成测试（updater helper 等待旧进程/切换 current/拉起 + 站点端到端切换重启收尾）。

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
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "rs_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Restart-2026";
const ADMIN_EMAIL: &str = "rs_owner@example.com";

fn server_binary_name() -> &'static str {
    if cfg!(windows) {
        "hivepost-server.exe"
    } else {
        "hivepost-server"
    }
}

struct PkgServer {
    port: u16,
    state: Arc<Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
}
impl PkgServer {
    fn set(&self, body: Vec<u8>) {
        *self.state.lock().unwrap() = body;
    }
}
impl Drop for PkgServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn spawn_pkg_server() -> PkgServer {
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
                        "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
    PkgServer { port, state, stop }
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

fn spawn_site(site: &Path, update_key: &str) -> (ServerGuard, u16) {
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
        .env_remove("HIVEPOST_UPDATE_FEED_URL")
        .env("HIVEPOST_DEPLOYMENT", "site")
        .env_remove("INVOCATION_ID")
        .env_remove("JOURNAL_STREAM")
        .env("HIVEPOST_UPDATE_PUBLIC_KEY", update_key)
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
) -> (u16, String) {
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
    (status, body.to_string())
}

fn json_body(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("非 JSON（{e}）：{body}"))
}

fn cookie_from_head(head: &str) -> String {
    head.split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
        .expect("缺 Cookie")
}

fn login_raw(port: u16, username: &str, password: &str) -> (String, String, String) {
    let body = json!({ "username": username, "password": password }).to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let request = format!(
        "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "登录失败：{text}");
    let csrf = json_body(body)["csrfToken"].as_str().unwrap().to_string();
    (cookie_from_head(head), csrf, body.to_string())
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
        (server_name.as_str(), b"fake-server-restart"),
        ("README.txt", b"readme-restart"),
        ("VERSION", version_file.as_bytes()),
        (
            "config/hivepost.example.json",
            b"{\"listen\":\"127.0.0.1:8787\"}",
        ),
        ("themes/demo/theme.json", b"{\"schema\":1}"),
    ])
}

fn signed_manifest(signer: &PublisherSigner, version: &str, package: &[u8], url: &str) -> Value {
    let mut value = json!({
        "schema": 1,
        "channel": "stable",
        "version": version,
        "minFromVersion": "0.3.0",
        "schemaRange": { "min": 1, "max": 1 },
        "package": {
            "sha256": sha256_hex(package),
            "sizeBytes": package.len(),
            "url": url
        },
        "releaseNotes": "重启协议测试",
        "publishedAt": "2026-12-30T10:00:00Z",
        "platforms": ["linux-x64", "windows-x64", "macos-arm64"]
    });
    value["signature"] = json!(signer.sign(&value).unwrap());
    value
}

fn post_json(port: u16, path: &str, body: &str, headers: &[(&str, &str)]) -> (u16, Value, String) {
    let (status, text) = http(port, "POST", path, Some(body), headers);
    let parsed = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
    (status, parsed, text)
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

#[test]
fn updater_helper_waits_for_lock_switches_current_and_launches() {
    let tmp = tempdir().unwrap();
    let root: PathBuf = tmp.path().join("site");
    let data_dir = root.join("data/ops");
    fs::create_dir_all(&data_dir).unwrap();

    // 失败路径：目标发布缺少程序 → helper 报错、写结果并回退事务阶段 applied。
    let tx_path = data_dir.join("upgrade-transaction.json");
    fs::write(
        &tx_path,
        json!({
            "schema": 1,
            "token": "t",
            "stage": "switched",
            "fromVersion": "0.3.0",
            "toVersion": "0.6.1",
            "channel": "stable",
            "sha256": "aa",
            "keyFingerprint": "bb",
            "maintenancePrevEnabled": false,
            "startedAtMs": 1,
            "updatedAtMs": 1,
            "switchedAtMs": 2
        })
        .to_string(),
    )
    .unwrap();
    let bad_plan = data_dir.join("upgrade-restart-plan.json");
    fs::write(
        &bad_plan,
        json!({
            "schema": 1,
            "siteRoot": root.to_string_lossy(),
            "targetVersion": "0.6.1",
            "exe": format!("releases/0.6.1/{}", server_binary_name()),
            "args": ["--help"],
            "waitPid": 0,
            "waitTimeoutMs": 500,
            "createdAtMs": 1
        })
        .to_string(),
    )
    .unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("__hivepost-upgrade-helper")
        .arg("--plan")
        .arg(&bad_plan)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "缺失发布程序时 helper 应失败退出");
    let result: Value = serde_json::from_str(
        &fs::read_to_string(data_dir.join("upgrade-restart-result.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["mode"], "helper");
    assert!(result["error"].as_str().unwrap().contains("发布目录缺少"));
    assert!(!bad_plan.exists(), "失败后清理重启计划");
    let tx: Value = serde_json::from_str(&fs::read_to_string(&tx_path).unwrap()).unwrap();
    assert_eq!(
        tx["stage"], "applied",
        "helper 失败应把 switched 回退为 applied"
    );

    // 成功路径：旧进程持有重启锁；helper 等待锁释放后再切换 current 并拉起新程序。
    let release_dir = root.join("releases/0.6.0");
    fs::create_dir_all(&release_dir).unwrap();
    let target_exe = release_dir.join(server_binary_name());
    fs::copy(env!("CARGO_BIN_EXE_hivepost-server"), &target_exe).unwrap();
    fs::write(
        data_dir.join("upgrade-transaction.json"),
        json!({
            "schema": 1,
            "token": "t",
            "stage": "switched",
            "fromVersion": "0.3.0",
            "toVersion": "0.6.0",
            "channel": "stable",
            "sha256": "aa",
            "keyFingerprint": "bb",
            "maintenancePrevEnabled": false,
            "startedAtMs": 1,
            "updatedAtMs": 1,
            "switchedAtMs": 2
        })
        .to_string(),
    )
    .unwrap();
    let result_path = data_dir.join("upgrade-restart-result.json");
    let _ = fs::remove_file(&result_path);
    let plan_path = data_dir.join("upgrade-restart-plan.json");
    fs::write(
        &plan_path,
        json!({
            "schema": 1,
            "siteRoot": root.to_string_lossy(),
            "targetVersion": "0.6.0",
            "exe": format!("releases/0.6.0/{}", server_binary_name()),
            "args": ["--help"],
            "waitPid": 0,
            "waitTimeoutMs": 15000,
            "createdAtMs": 1
        })
        .to_string(),
    )
    .unwrap();
    // 测试进程模拟旧进程：独占持有重启锁。
    let lock_path = data_dir.join("upgrade-restart.lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    lock_file.try_lock().unwrap();
    let mut helper = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("__hivepost-upgrade-helper")
        .arg("--plan")
        .arg(&plan_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(300));
    assert!(
        !result_path.exists(),
        "旧进程仍持有重启锁时 helper 不应完成切换"
    );
    drop(lock_file);
    let exited = wait_until(Duration::from_secs(15), || {
        helper.try_wait().ok().flatten().is_some()
    });
    assert!(exited, "释放重启锁后 helper 应完成退出");
    let status = helper.wait().unwrap();
    assert!(status.success(), "helper 应成功退出");
    let result: Value = serde_json::from_str(&fs::read_to_string(&result_path).unwrap()).unwrap();
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["mode"], "helper");
    assert_eq!(result["targetVersion"], "0.6.0");
    assert!(result["launchedPid"].as_u64().unwrap() > 0);
    assert!(!plan_path.exists(), "完成后清理重启计划");
    assert!(root.join("logs/upgrade-restart.log").is_file());
    // current 已切换到 0.6.0（Unix 符号链接 / Windows 目录联接）。
    let link_target = fs::read_link(root.join("current")).unwrap();
    assert_eq!(
        link_target.file_name().and_then(|v| v.to_str()),
        Some("0.6.0")
    );
    if let Some(pid) = result["launchedPid"].as_u64() {
        kill_pid(pid as u32);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_restarts_server_and_new_process_finalizes_upgrade() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 switch_restarts_server_and_new_process_finalizes_upgrade：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    let signer = PublisherSigner::generate();
    let pkg_server = spawn_pkg_server();
    let pkg_url = format!("http://127.0.0.1:{}/package.zip", pkg_server.port);
    let (mut guard, port) = spawn_site(&site, signer.public_key_spki());

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "重启测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "{body}");
    let (cookie, csrf, _) = login_raw(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    let headers = [
        ("Cookie", cookie.as_str()),
        ("X-Hivepost-CSRF", csrf.as_str()),
    ];

    let pkg = release_package("0.6.0");
    pkg_server.set(pkg.clone());
    let manifest = signed_manifest(&signer, "0.6.0", &pkg, &pkg_url);
    let payload = json!({ "manifest": manifest }).to_string();
    let (status, _, body) = post_json(
        port,
        "/api/console/updates/upgrade/prepare",
        &payload,
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = post_json(port, "/api/console/updates/upgrade/stage", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = post_json(port, "/api/console/updates/upgrade/unpack", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/apply", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["upgrade"]["transaction"]["stage"], "applied");

    // 用真实服务端程序替换测试包里的占位程序（避免在测试包中携带 70MB 调试二进制）。
    let release_exe = site.join("releases/0.6.0").join(server_binary_name());
    assert!(release_exe.is_file(), "apply 应安装发布目录 releases/0.6.0");
    fs::copy(env!("CARGO_BIN_EXE_hivepost-server"), &release_exe).unwrap();

    // 切换发布：Unix 自重启 / Windows updater helper；旧进程响应后优雅退出。
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/switch", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["upgrade"]["transaction"]["stage"], "switched");
    let expected_mode = if cfg!(windows) { "helper" } else { "self" };
    assert_eq!(
        parsed["upgrade"]["transaction"]["restart"]["mode"],
        expected_mode
    );
    if cfg!(windows) {
        // Windows：helper 等待旧进程退出后才切换 current 并拉起，响应时 current 尚未切换。
        assert_eq!(parsed["deployment"]["currentRelease"], Value::Null);
        assert!(
            parsed["upgrade"]["transaction"]["restart"]["helperPid"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(parsed["upgrade"]["transaction"]["restart"]["planFile"].is_string());
    } else {
        assert_eq!(parsed["deployment"]["currentRelease"], "0.6.0");
        assert!(
            parsed["upgrade"]["transaction"]["restart"]["launchedPid"]
                .as_u64()
                .unwrap()
                > 0
        );
    }

    // 旧进程退出。
    let old_exit = guard.wait_exit(Duration::from_secs(30));
    assert!(old_exit.is_some(), "旧服务进程应在切换后退出");

    // 新进程接管同一端口。
    assert!(
        wait_tcp(port, Duration::from_secs(30)),
        "新版本服务应重新监听同一端口"
    );

    // 新进程启动收尾：事务清除、lastRestart 完成标记、current 指向 0.6.0、审计 restarted。
    // 端口先于收尾逻辑可用（高负载 CI runner 下该窗口可能超过 10 秒），对收尾完成做有界轮询：
    // 同时等待 `inProgress == false` 与 `lastRestart.finalizedAtMs > 0`，上限 30 秒。
    let deadline = Instant::now() + Duration::from_secs(30);
    let view = loop {
        let (status, body) = http(
            port,
            "GET",
            "/api/console/updates",
            None,
            &[("Cookie", cookie.as_str())],
        );
        assert_eq!(status, 200, "{body}");
        let view = json_body(&body);
        let finalized = view["upgrade"]["lastRestart"]["finalizedAtMs"]
            .as_u64()
            .unwrap_or(0)
            > 0;
        if (view["upgrade"]["inProgress"] == false && finalized) || Instant::now() >= deadline {
            break view;
        }
        thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(view["upgrade"]["inProgress"], false, "{view}");
    assert_eq!(view["deployment"]["currentRelease"], "0.6.0");
    assert_eq!(view["upgrade"]["lastRestart"]["ok"], true, "{view}");
    assert_eq!(view["upgrade"]["lastRestart"]["mode"], expected_mode);
    assert!(
        view["upgrade"]["lastRestart"]["finalizedAtMs"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(
        !site.join("data/ops/upgrade-transaction.json").exists(),
        "新进程启动后应清理升级事务"
    );

    let (status, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.success&limit=100",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"stage\":\"restarted\""), "{body}");
    assert!(body.contains("\"actorType\":\"system\""), "{body}");

    // 清理新进程（由旧进程/helper 拉起，不受 ServerGuard 管理）。
    let result_raw = fs::read_to_string(site.join("data/ops/upgrade-restart-result.json")).unwrap();
    let result: Value = serde_json::from_str(&result_raw).unwrap();
    if let Some(pid) = result["launchedPid"].as_u64() {
        kill_pid(pid as u32);
    }
}
