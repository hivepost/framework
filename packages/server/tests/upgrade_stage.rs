//! 升级系统 4C-2 · 更新包 staging 集成测试（真实 PostgreSQL + 站点目录模式 + 假更新包源）：
//! 升级准备后 `POST /api/console/updates/upgrade/stage` 下载暂存 / `.../stage/upload` 离线包暂存：
//! 大小与 SHA-256 必须与清单一致、ZIP 结构校验（路径穿越/缺程序拒绝）、暂存到
//! `updates/staging/<version>/package.zip`、事务推进到 `package-staged`、取消清理暂存目录；
//! 审计 `system.upgrade.start` 记录 `stage: package-staged` / `staging` 失败；成员 403 / 缺 CSRF 403。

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

const ADMIN_USERNAME: &str = "stg_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Stage-2026";
const ADMIN_EMAIL: &str = "stg_owner@example.com";
const MEMBER_USERNAME: &str = "stg_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Stage-2026";

/* -------------------- 假更新包源（HTTP） -------------------- */

struct PackageServerState {
    status: u16,
    body: Vec<u8>,
    requests: Vec<String>,
}

struct FakePackageServer {
    port: u16,
    state: Arc<Mutex<PackageServerState>>,
    stop: Arc<AtomicBool>,
}

impl FakePackageServer {
    fn set(&self, status: u16, body: Vec<u8>) {
        let mut guard = self.state.lock().unwrap();
        guard.status = status;
        guard.body = body;
    }

    fn requests(&self) -> usize {
        self.state.lock().unwrap().requests.len()
    }
}

impl Drop for FakePackageServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn spawn_package_server() -> FakePackageServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let state = Arc::new(Mutex::new(PackageServerState {
        status: 200,
        body: Vec::new(),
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
                    handle_package_request(stream, &state_clone);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    FakePackageServer { port, state, stop }
}

fn handle_package_request(mut stream: TcpStream, state: &Arc<Mutex<PackageServerState>>) {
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
    let (status, body) = {
        let mut guard = state.lock().unwrap();
        guard.requests.push(request_line);
        (guard.status, guard.body.clone())
    };
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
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
        .env("HIVEPOST_UPDATE_PUBLIC_KEY", update_key)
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
    if let Some(content_type) = content_type {
        request.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    request.push_str("\r\n");
    let mut payload_bytes = request.into_bytes();
    payload_bytes.extend_from_slice(payload);
    stream.write_all(&payload_bytes).unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(response.len());
    let head = String::from_utf8_lossy(&response[..split]).to_string();
    let body = response
        .get(split + 4..)
        .map(|slice| slice.to_vec())
        .unwrap_or_default();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, body)
}

fn http_json(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String) {
    let (status, _, response) = http(
        port,
        method,
        path,
        body.map(str::as_bytes),
        body.map(|_| "application/json"),
        headers,
    );
    (status, String::from_utf8_lossy(&response).to_string())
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

fn login(port: u16, username: &str, password: &str) -> (String, String) {
    let body = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = http(
        port,
        "POST",
        "/api/auth/login",
        Some(body.as_bytes()),
        Some("application/json"),
        &[],
    );
    let body = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 200, "登录失败：{body}");
    let csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    (cookie_from_head(&head), csrf)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/* -------------------- 最小 ZIP 构造（stored 条目，测试用） -------------------- */

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name_bytes = name.as_bytes();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn valid_package(version: &str) -> Vec<u8> {
    make_zip(&[
        ("hivepost-server.exe", b"fake-server-binary"),
        ("hivepost-server-ops.exe", b"fake-ops-binary"),
        ("VERSION", version.as_bytes()),
        ("README.txt", b"readme"),
    ])
}

fn signed_manifest(
    signer: &PublisherSigner,
    version: &str,
    package: &[u8],
    url: Option<&str>,
) -> Value {
    let mut body = json!({
        "schema": 1,
        "channel": "stable",
        "version": version,
        "minFromVersion": "0.3.0",
        "schemaRange": { "min": 1, "max": 1 },
        "package": {
            "sha256": sha256_hex(package),
            "sizeBytes": package.len(),
        },
        "releaseNotes": "暂存测试更新",
        "publishedAt": "2026-12-30T10:00:00Z",
        "platforms": ["linux-x64", "windows-x64", "macos-arm64"]
    });
    if let Some(url) = url {
        body["package"]["url"] = json!(url);
    }
    let signature = signer.sign(&body).unwrap();
    body["signature"] = json!(signature);
    body
}

fn prepare_and_stage_setup(
    port: u16,
    admin_headers: &[(&str, &str)],
    signer: &PublisherSigner,
    version: &str,
    package: &[u8],
    url: Option<&str>,
) -> (Value, String) {
    let manifest = signed_manifest(signer, version, package, url);
    let payload = json!({ "manifest": manifest }).to_string();
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/prepare",
        Some(&payload),
        admin_headers,
    );
    assert_eq!(status, 200, "准备升级失败：{body}");
    let view = json_body(&body);
    let point_id = view["upgrade"]["transaction"]["rollbackPointId"]
        .as_str()
        .unwrap()
        .to_string();
    (view, point_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_package_staging_verifies_and_advances_transaction() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 upgrade_package_staging_verifies_and_advances_transaction：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    let signer = PublisherSigner::generate();
    let packages = spawn_package_server();
    let pkg_url = format!("http://127.0.0.1:{}/package.zip", packages.port);
    let (_guard, port) = spawn_site(&site, signer.public_key_spki());

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "暂存测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, body) = http_json(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let (admin_cookie, admin_csrf) = login(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // 1) 无升级事务时暂存：409 upgrade.none。
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.none");

    // 2) 准备升级（含 package.url），事务处于 rollback-point-ready，尚未暂存。
    let pkg_v040 = valid_package("0.6.0");
    let (view, point_id) = prepare_and_stage_setup(
        port,
        &admin_headers,
        &signer,
        "0.6.0",
        &pkg_v040,
        Some(&pkg_url),
    );
    assert_eq!(
        view["upgrade"]["transaction"]["stage"],
        "rollback-point-ready"
    );
    assert_eq!(
        view["upgrade"]["transaction"]["packageSizeBytes"],
        pkg_v040.len()
    );
    assert!(view["upgrade"]["transaction"]["staged"].is_null());
    let staged_dir = site.join("updates/staging/0.6.0");
    let staged_file = staged_dir.join("package.zip");

    // 3) 源返回同长度但内容不一致的更新包：409 upgrade.package-hash，事务保持可重试。
    let mut tampered = pkg_v040.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    packages.set(200, tampered.clone());
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.package-hash");
    assert!(!staged_file.exists());
    let (status, body) = http_json(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["upgrade"]["transaction"]["stage"],
        "rollback-point-ready"
    );

    // 4) 源返回被截断的更新包：409 upgrade.package-size。
    packages.set(200, pkg_v040[..pkg_v040.len() - 1].to_vec());
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.package-size");
    assert!(!staged_file.exists());

    // 5) 源返回 500：502 upgrade.fetch。
    packages.set(500, Vec::new());
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 502, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.fetch");

    // 6) 源返回合法更新包：下载并暂存成功，事务推进到 package-staged。
    packages.set(200, pkg_v040.clone());
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let staged_view = json_body(&body);
    let tx = &staged_view["upgrade"]["transaction"];
    assert_eq!(tx["stage"], "package-staged");
    assert_eq!(tx["staged"]["source"], "feed");
    assert_eq!(tx["staged"]["file"], "package.zip");
    assert_eq!(tx["staged"]["bytes"], pkg_v040.len());
    assert_eq!(tx["staged"]["sha256"], sha256_hex(&pkg_v040));
    assert_eq!(tx["staged"]["entries"], 4);
    assert!(tx["staged"]["stagedAtMs"].as_u64().unwrap() > 0);
    assert_eq!(tx["rollbackPointId"], point_id);
    assert_eq!(fs::read(&staged_file).unwrap(), pkg_v040);
    assert!(packages.requests() >= 4);
    let tx_raw = fs::read_to_string(site.join("data/ops/upgrade-transaction.json")).unwrap();
    assert!(tx_raw.contains("package-staged"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(site.join("data/ops/upgrade-transaction.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 7) 已暂存后再次暂存：409 upgrade.state，不覆盖已暂存文件。
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.state");

    // 8) 取消升级准备会清理暂存目录，但保留升级回滚点。
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let aborted = json_body(&body);
    assert_eq!(aborted["upgrade"]["inProgress"], false);
    assert_eq!(aborted["rollback"]["count"], 1);
    assert_eq!(aborted["rollback"]["latest"]["pointId"], point_id);
    assert!(!staged_dir.exists(), "取消应清理 updates/staging/<version>");
    assert!(!site.join("data/ops/upgrade-transaction.json").exists());

    // 9) 离线包上传：清单无 package.url；非法 ZIP（路径穿越）与缺程序 ZIP 被拒绝，合法包暂存成功。
    let traversal_zip = make_zip(&[
        ("hivepost-server", b"bin"),
        ("VERSION", b"0.6.1"),
        ("../evil.txt", b"escape"),
    ]);
    let (_, _) =
        prepare_and_stage_setup(port, &admin_headers, &signer, "0.6.1", &traversal_zip, None);
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "无地址时应提示使用离线包：{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.source");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/stage/upload",
        Some(&traversal_zip),
        Some("application/zip"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.package");
    assert!(!site.join("updates/staging/0.6.1/package.zip").exists());
    // 截断上传：大小不符。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/stage/upload",
        Some(&traversal_zip[..traversal_zip.len() - 2]),
        Some("application/zip"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.package-size");
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    let no_binary_zip = make_zip(&[("VERSION", b"0.6.2"), ("README.txt", b"x")]);
    prepare_and_stage_setup(port, &admin_headers, &signer, "0.6.2", &no_binary_zip, None);
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/stage/upload",
        Some(&no_binary_zip),
        Some("application/zip"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.package");
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    let pkg_v043 = valid_package("0.6.3");
    let (_, point_v043) =
        prepare_and_stage_setup(port, &admin_headers, &signer, "0.6.3", &pkg_v043, None);
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/stage/upload",
        Some(&pkg_v043),
        Some("application/zip"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 200, "{body}");
    let uploaded = json_body(&body);
    assert_eq!(
        uploaded["upgrade"]["transaction"]["stage"],
        "package-staged"
    );
    assert_eq!(
        uploaded["upgrade"]["transaction"]["staged"]["source"],
        "offline"
    );
    assert_eq!(
        uploaded["upgrade"]["transaction"]["staged"]["bytes"],
        pkg_v043.len()
    );
    assert_eq!(
        fs::read(site.join("updates/staging/0.6.3/package.zip")).unwrap(),
        pkg_v043
    );
    assert_eq!(uploaded["rollback"]["count"], 4);
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert!(!site.join("updates/staging/0.6.3").exists());
    let _ = point_v043;

    // 10) 审计：system.upgrade.start 含 staging 成功（package-staged）与失败记录，不含包正文。
    let (status, audit_body) = http_json(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.start&limit=100",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{audit_body}");
    let audit = json_body(&audit_body);
    let events = audit["events"].as_array().unwrap();
    assert!(
        events.iter().any(|event| event["outcome"] == "success"
            && event["detail"]["stage"] == "package-staged"
            && event["detail"]["source"] == "feed"
            && event["detail"]["entries"] == 4),
        "{audit_body}"
    );
    assert!(
        events.iter().any(|event| event["outcome"] == "success"
            && event["detail"]["stage"] == "package-staged"
            && event["detail"]["source"] == "offline"),
        "{audit_body}"
    );
    for code in [
        "upgrade.package-hash",
        "upgrade.package-size",
        "upgrade.fetch",
        "upgrade.package",
        "upgrade.source",
    ] {
        assert!(
            events
                .iter()
                .any(|event| event["outcome"] == "failure" && event["detail"]["code"] == code),
            "审计缺少 staging 失败码 {code}：{audit_body}"
        );
    }

    // 11) 请求体非法 400；成员 403 与缺 CSRF 403。
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{\"unknown\":1}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "update.request");

    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, body) = http_json(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (member_cookie, member_csrf) = login(port, MEMBER_USERNAME, MEMBER_PASSWORD);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/stage/upload",
        Some(&pkg_v040),
        Some("application/zip"),
        &member_headers,
    );
    let body = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, body) = http_json(
        port,
        "POST",
        "/api/console/updates/upgrade/stage",
        Some("{}"),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/stage/upload",
        Some(&pkg_v040),
        Some("application/zip"),
        &[("Cookie", admin_cookie.as_str())],
    );
    let body = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
}
