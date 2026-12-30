//! 升级系统 4E · 扩展更新管道集成测试（签名清单检查 + 暂存 + 应用/权限确认 + 批量 + 审计）。

mod support;

use hivepost_core::publish::{sign_package, PackageKind};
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
use support::apps::{repo_root, seed_registry, seed_signer, write_ref_catalog_package};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "ex_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Ext-2026";
const ADMIN_EMAIL: &str = "ex_owner@example.com";
const MEMBER_USERNAME: &str = "ex_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Ext-2026";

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

fn wait_tcp(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "server 未启动");
        thread::sleep(Duration::from_millis(40));
    }
}

fn spawn_site(site: &Path, update_key: &str, extra_env: &[(&str, &str)]) -> (ServerGuard, u16) {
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
        .env_remove("HIVEPOST_UPDATE_FEED_URL")
        .env_remove("HIVEPOST_EXTENSION_FEED_URL")
        .env_remove("INVOCATION_ID")
        .env_remove("JOURNAL_STREAM")
        .env("HIVEPOST_DEPLOYMENT", "site")
        .env("HIVEPOST_UPDATE_PUBLIC_KEY", update_key)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let child = command.spawn().expect("spawn hivepost-server");
    let guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20));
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
        .set_read_timeout(Some(Duration::from_secs(60)))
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

fn http_bytes(
    port: u16,
    method: &str,
    path: &str,
    body: &[u8],
    content_type: &str,
    headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: {content_type}\r\n",
        body.len()
    );
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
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

fn zip_dir(dir: &Path) -> Vec<u8> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
        let mut children: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|v| v.path()))
            .collect();
        children.sort();
        for path in children {
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if path.is_dir() {
                walk(&path, &rel, out);
            } else {
                out.push((rel, fs::read(&path).unwrap()));
            }
        }
    }
    walk(dir, "", &mut entries);
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .collect();
    make_zip(&refs)
}

fn extension_entry(kind: &str, id: &str, version: &str, pkg: &[u8], url: Option<&str>) -> Value {
    let mut entry = json!({
        "kind": kind,
        "id": id,
        "version": version,
        "package": {
            "sha256": sha256_hex(pkg),
            "sizeBytes": pkg.len(),
        },
        "releaseNotes": format!("{kind} {id} 更新到 {version}"),
    });
    if let Some(url) = url {
        entry["package"]["url"] = json!(url);
    }
    entry
}

fn signed_extension_manifest(signer: &PublisherSigner, entries: Vec<Value>) -> Value {
    let body = json!({
        "schema": 1,
        "channel": "stable",
        "publishedAt": "2026-12-30T10:00:00Z",
        "extensions": entries,
    });
    let mut value = body;
    value["signature"] = json!(signer.sign(&value).unwrap());
    value
}

fn post_json(port: u16, path: &str, body: &str, headers: &[(&str, &str)]) -> (u16, Value, String) {
    let (status, text) = http(port, "POST", path, Some(body), headers);
    let parsed = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
    (status, parsed, text)
}

fn setup_site_fixtures(site: &Path) {
    // 外部主题 sample-dark（site/themes/sample-dark/theme.json，v0.1.0）。
    let default_theme: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root().join("packages/host/workbench/themes/hivepost-default/theme.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut theme = default_theme;
    theme["id"] = json!("sample-dark");
    theme["name"] = json!("Sample Dark");
    theme["version"] = json!("0.1.0");
    let theme_dir = site.join("themes/sample-dark");
    fs::create_dir_all(&theme_dir).unwrap();
    fs::write(
        theme_dir.join("theme.json"),
        serde_json::to_vec_pretty(&theme).unwrap(),
    )
    .unwrap();
    fs::write(theme_dir.join("style.css"), b"/* v0.1.0 */\n").unwrap();
}

fn install_test_app(site: &Path, database_url: &str, version: &str) {
    let pkg_dir = site.join(format!("app-pkg-{version}"));
    let _ = fs::remove_dir_all(&pkg_dir);
    write_ref_catalog_package(&pkg_dir, version).unwrap();
    let registry_path = repo_root().join("packages/core/fixtures/publisher-registry.json");
    let status = Command::new(env!("CARGO_BIN_EXE_hivepost-server-ops"))
        .args(["app-install", "--package-dir"])
        .arg(&pkg_dir)
        .arg("--publisher-registry")
        .arg(&registry_path)
        .arg("--data-dir")
        .arg(site.join("data"))
        .arg("--database-url")
        .arg(database_url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run hivepost-server-ops app-install");
    assert!(status.success(), "测试应用安装失败");
    let _ = fs::remove_dir_all(&pkg_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_update_check_verifies_manifest_and_evaluates_installed_versions() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 extension_update_check_verifies_manifest_and_evaluates_installed_versions：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    setup_site_fixtures(&site);
    let official = PublisherSigner::generate();
    let attacker = PublisherSigner::generate();
    let registry_path = repo_root().join("packages/core/fixtures/publisher-registry.json");
    let (_guard, port) = spawn_site(
        &site,
        official.public_key_spki(),
        &[(
            "HIVEPOST_PUBLISHER_REGISTRY",
            registry_path.to_str().unwrap(),
        )],
    );
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "扩展更新测试站",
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
    // 安装内置插件 notes 0.1.0 与测试应用 app-ref-catalog 1.0.0。
    let (status, body) = http(
        port,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&json!({ "sourceId": "notes" }).to_string()),
        &headers,
    );
    assert!(status == 200, "安装 notes 失败：{status} {body}");
    install_test_app(&site, db.app_url(), "1.0.0");

    let pkg_dummy = b"placeholder-package-bytes".to_vec();
    // 1) 无来源且无离线清单 → 409 extension.source；状态记录 lastError。
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/extensions/check", "", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "extension.source");
    let (status, body) = http(
        port,
        "GET",
        "/api/console/updates/extensions",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["lastError"]["code"], "extension.source");

    // 2) 错签名拒绝，不覆盖 lastCheck。
    let mut bad_manifest = signed_extension_manifest(
        &attacker,
        vec![extension_entry(
            "plugin", "notes", "0.2.0", &pkg_dummy, None,
        )],
    );
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": bad_manifest }).to_string(),
        &headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "extension.signature");
    // 篡改清单（签名后改版本）同样拒绝。
    bad_manifest["extensions"][0]["version"] = json!("0.9.0");
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": bad_manifest }).to_string(),
        &headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "extension.signature");

    // 3) 合法清单：三个可更新 + 一个未安装。
    let manifest = signed_extension_manifest(
        &official,
        vec![
            json!({
                "kind": "plugin", "id": "notes", "version": "0.2.0",
                "minFromVersion": "0.1.0", "requiresHost": ">=0.3.0",
                "package": { "sha256": sha256_hex(&pkg_dummy), "sizeBytes": pkg_dummy.len() },
                "releaseNotes": "notes 更新"
            }),
            extension_entry("theme", "sample-dark", "0.2.0", &pkg_dummy, None),
            extension_entry("app", "app-ref-catalog", "1.1.0", &pkg_dummy, None),
            extension_entry("theme", "ghost-theme", "1.0.0", &pkg_dummy, None),
        ],
    );
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": manifest }).to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    let check = &parsed["lastCheck"];
    assert_eq!(check["source"], "offline");
    assert_eq!(check["channel"], "stable");
    assert_eq!(check["availableCount"], 3);
    assert_eq!(check["compatibleCount"], 3);
    assert_eq!(check["keyFingerprint"], official.fingerprint());
    assert_eq!(parsed["lastError"], Value::Null);
    let items = check["items"].as_array().unwrap();
    let find = |kind: &str, id: &str| {
        items
            .iter()
            .find(|item| item["kind"] == kind && item["id"] == id)
            .unwrap_or_else(|| panic!("缺少扩展项 {kind}/{id}"))
            .clone()
    };
    let notes = find("plugin", "notes");
    assert_eq!(notes["status"], "available");
    assert_eq!(notes["compatible"], true);
    assert_eq!(notes["installedVersion"], "0.1.0");
    let theme = find("theme", "sample-dark");
    assert_eq!(theme["status"], "available");
    assert_eq!(theme["installedVersion"], "0.1.0");
    let app = find("app", "app-ref-catalog");
    assert_eq!(app["status"], "available");
    assert_eq!(app["installedVersion"], "1.0.0");
    let ghost = find("theme", "ghost-theme");
    assert_eq!(ghost["status"], "not-installed");
    assert_eq!(ghost["compatible"], false);

    // 更新检查视图内嵌 extensionUpdates 摘要。
    let (status, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["extensionUpdates"]["lastCheck"]["availableCount"], 3);
    assert_eq!(view["extensionUpdates"]["feed"]["configured"], false);

    // 4) 降级 / 宿主版本不满足 / 最低来源版本不足分别拒绝。
    let downgrade = signed_extension_manifest(
        &official,
        vec![extension_entry(
            "plugin", "notes", "0.0.9", &pkg_dummy, None,
        )],
    );
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": downgrade }).to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["items"][0]["status"], "downgrade");
    assert_eq!(parsed["lastCheck"]["items"][0]["compatible"], false);

    let requires_host = signed_extension_manifest(
        &official,
        vec![json!({
            "kind": "theme", "id": "sample-dark", "version": "0.2.0",
            "requiresHost": ">=9.0.0",
            "package": { "sha256": sha256_hex(&pkg_dummy), "sizeBytes": pkg_dummy.len() }
        })],
    );
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": requires_host }).to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["items"][0]["status"], "requires-host");
    assert_eq!(parsed["lastCheck"]["items"][0]["compatible"], false);

    let source_too_old = signed_extension_manifest(
        &official,
        vec![json!({
            "kind": "plugin", "id": "notes", "version": "0.2.0",
            "minFromVersion": "0.2.0",
            "package": { "sha256": sha256_hex(&pkg_dummy), "sizeBytes": pkg_dummy.len() }
        })],
    );
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": source_too_old }).to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["items"][0]["status"], "source-too-old");

    // 5) 审计 extension.update.check 成功/失败均记录元信息。
    let (status, body) = http(
        port,
        "GET",
        "/api/console/audit?action=extension.update.check&limit=100",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"outcome\":\"success\""), "{body}");
    assert!(body.contains("\"outcome\":\"failure\""), "{body}");
    assert!(body.contains("\"available\":3"), "{body}");
    assert!(body.contains("\"code\":\"extension.signature\""), "{body}");

    // 6) 成员 403 与缺 CSRF 403。
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = post_json(
        port,
        "/api/platform/admin/accounts",
        &create_member,
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    let (member_cookie, member_csrf, _) = login_raw(port, MEMBER_USERNAME, MEMBER_PASSWORD);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": manifest }).to_string(),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "console.forbidden");
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        "{}",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "auth.csrf");
}

fn build_plugin_update_package(tmp: &Path) -> (PathBuf, Vec<u8>) {
    let dir = tmp.join("pkg-plugin-notes-0.2.0");
    let _ = fs::remove_dir_all(&dir);
    fn copy_dir(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let to = dst.join(entry.file_name());
            if entry.path().is_dir() {
                copy_dir(&entry.path(), &to);
            } else {
                fs::copy(entry.path(), &to).unwrap();
            }
        }
    }
    copy_dir(&repo_root().join("packages/core/plugins/notes"), &dir);
    let manifest_path = dir.join("plugin.json");
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["version"] = json!("0.2.0");
    manifest["permissions"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "id": "write-local-file", "why": "更新后允许在人工确认下写入备注文件" }));
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("app/index.js"), "// notes v0.2.0\n").unwrap();
    let registry = seed_registry();
    let signer = seed_signer();
    sign_package(
        &dir,
        PackageKind::Plugin,
        &signer,
        &registry,
        "2026-12-30T00:00:00Z",
    )
    .unwrap();
    let zip = zip_dir(&dir);
    (dir, zip)
}

fn build_theme_update_package(tmp: &Path, version: &str, id: &str) -> (PathBuf, Vec<u8>) {
    let dir = tmp.join(format!("pkg-theme-{id}-{version}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let default_theme: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root().join("packages/host/workbench/themes/hivepost-default/theme.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut theme = default_theme;
    theme["id"] = json!(id);
    theme["name"] = json!("Sample Dark");
    theme["version"] = json!(version);
    fs::write(
        dir.join("theme.json"),
        serde_json::to_vec_pretty(&theme).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("style.css"), format!("/* v{version} */\n")).unwrap();
    let zip = zip_dir(&dir);
    (dir, zip)
}

fn build_app_update_package(tmp: &Path, version: &str) -> (PathBuf, Vec<u8>) {
    let dir = tmp.join(format!("pkg-app-ref-catalog-{version}"));
    let _ = fs::remove_dir_all(&dir);
    write_ref_catalog_package(&dir, version).unwrap();
    let zip = zip_dir(&dir);
    (dir, zip)
}

fn audit_contains(port: u16, cookie: &str, action: &str, needle: &str) -> String {
    let (status, body) = http(
        port,
        "GET",
        &format!("/api/console/audit?action={action}&limit=100"),
        None,
        &[("Cookie", cookie)],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(needle), "审计 {action} 缺少 {needle}：{body}");
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_update_stage_apply_permissions_batch_and_audit() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 extension_update_stage_apply_permissions_batch_and_audit：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    setup_site_fixtures(&site);
    let official = PublisherSigner::generate();
    let registry_path = repo_root().join("packages/core/fixtures/publisher-registry.json");
    let pkg_server = spawn_pkg_server();
    let pkg_url = format!("http://127.0.0.1:{}/pkg.zip", pkg_server.port);
    let (_guard, port) = spawn_site(
        &site,
        official.public_key_spki(),
        &[(
            "HIVEPOST_PUBLISHER_REGISTRY",
            registry_path.to_str().unwrap(),
        )],
    );
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "扩展更新执行测试站",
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
    let (status, body) = http(
        port,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&json!({ "sourceId": "notes" }).to_string()),
        &headers,
    );
    assert_eq!(status, 200, "安装 notes 失败：{body}");
    let (status, body) = http(
        port,
        "POST",
        "/api/platform/admin/plugins/notes/enable",
        Some("{}"),
        &headers,
    );
    assert_eq!(status, 200, "启用 notes 失败：{body}");
    install_test_app(&site, db.app_url(), "1.0.0");
    // 激活并配置 sample-dark 主题，更新后应保留 data/themes/state.json。
    let (status, body) = http(
        port,
        "POST",
        "/api/themes/active",
        Some(&json!({ "themeId": "sample-dark" }).to_string()),
        &headers,
    );
    assert_eq!(status, 200, "激活主题失败：{body}");
    let theme_state_before = fs::read(site.join("data/themes/state.json")).unwrap();
    // 插件业务数据（更新后应保留）。
    let note_data = site.join("data/vault/plugin-data/notes/records.json");
    fs::create_dir_all(note_data.parent().unwrap()).unwrap();
    fs::write(&note_data, r#"{"records":7}"#).unwrap();

    let tmp_pkgs = tmp.path().join("pkgs");
    fs::create_dir_all(&tmp_pkgs).unwrap();
    let (_, plugin_zip) = build_plugin_update_package(&tmp_pkgs);
    let (_, theme_zip) = build_theme_update_package(&tmp_pkgs, "0.2.0", "sample-dark");
    let (wrong_theme_dir, wrong_theme_zip) =
        build_theme_update_package(&tmp_pkgs, "0.2.1", "other-theme");
    let _ = wrong_theme_dir;
    let (_, app_zip) = build_app_update_package(&tmp_pkgs, "1.1.0");

    // 1) 负例：合法清单但包内 theme.json id 与目标不一致 → 暂存拒绝。
    let manifest_wrong = signed_extension_manifest(
        &official,
        vec![extension_entry(
            "theme",
            "sample-dark",
            "0.2.1",
            &wrong_theme_zip,
            Some(&pkg_url),
        )],
    );
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": manifest_wrong }).to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["items"][0]["status"], "available");
    pkg_server.set(wrong_theme_zip.clone());
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/stage",
        &json!({ "kind": "theme", "id": "sample-dark", "version": "0.2.1" }).to_string(),
        &headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "extension.package");
    assert!(!site
        .join("updates/extensions/theme/sample-dark/0.2.1")
        .exists());
    audit_contains(
        port,
        &cookie,
        "extension.update.fail",
        "\"reason\":\"stage-failed\"",
    );

    // 2) 主清单：插件 / 主题 / 应用均可更新。
    let manifest = signed_extension_manifest(
        &official,
        vec![
            extension_entry("plugin", "notes", "0.2.0", &plugin_zip, Some(&pkg_url)),
            extension_entry("theme", "sample-dark", "0.2.0", &theme_zip, Some(&pkg_url)),
            extension_entry("app", "app-ref-catalog", "1.1.0", &app_zip, Some(&pkg_url)),
        ],
    );
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/check",
        &json!({ "manifest": manifest }).to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["lastCheck"]["availableCount"], 3);
    assert_eq!(parsed["staged"], json!([]));

    // 3) 离线包上传：摘要不符与大小不符拒绝。
    let upload_path =
        "/api/console/updates/extensions/upload?kind=theme&id=sample-dark&version=0.2.0";
    let (status, text) = http_bytes(
        port,
        "POST",
        upload_path,
        &theme_zip,
        "application/zip",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 403, "{text}");
    assert!(text.contains("auth.csrf"), "{text}");
    let mut tampered = theme_zip.clone();
    tampered[0] ^= 0xff;
    let (status, text) = http_bytes(
        port,
        "POST",
        upload_path,
        &tampered,
        "application/zip",
        &headers,
    );
    assert_eq!(status, 409, "{text}");
    assert!(text.contains("extension.package-hash"), "{text}");
    let (status, text) = http_bytes(
        port,
        "POST",
        upload_path,
        b"tiny",
        "application/zip",
        &headers,
    );
    assert_eq!(status, 409, "{text}");
    assert!(text.contains("extension.package-size"), "{text}");

    // 4) 插件走官方源下载暂存；主题走离线上传暂存；应用走官方源下载暂存。
    pkg_server.set(plugin_zip.clone());
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/stage",
        &json!({ "kind": "plugin", "id": "notes", "version": "0.2.0" }).to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["staged"][0]["kind"], "plugin");
    assert_eq!(parsed["staged"][0]["source"], "feed");
    assert!(site
        .join("updates/extensions/plugin/notes/0.2.0/plugin.json")
        .is_file());
    let (status, text) = http_bytes(
        port,
        "POST",
        upload_path,
        &theme_zip,
        "application/zip",
        &headers,
    );
    assert_eq!(status, 200, "{text}");
    let parsed = json_body(&text);
    assert!(parsed["staged"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "theme" && item["source"] == "offline"));
    assert!(site
        .join("updates/extensions/theme/sample-dark/0.2.0/theme.json")
        .is_file());
    pkg_server.set(app_zip.clone());
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/stage",
        &json!({ "kind": "app", "id": "app-ref-catalog", "version": "1.1.0" }).to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["staged"].as_array().unwrap().len(), 3);
    // 重复暂存同一扩展 409 extension.state。
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/stage",
        &json!({ "kind": "plugin", "id": "notes", "version": "0.2.0" }).to_string(),
        &headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "extension.state");
    audit_contains(
        port,
        &cookie,
        "extension.update.start",
        "\"stage\":\"staged\"",
    );

    // 5) 插件更新新增权限：未确认拒绝，确认后应用；数据保留、启用状态停用待启用。
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/apply",
        &json!({ "items": [{ "kind": "plugin", "id": "notes", "version": "0.2.0" }] }).to_string(),
        &headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "extension.permissions-unconfirmed");
    assert_eq!(parsed["permissionsAdded"], json!(["write-local-file"]));
    assert_eq!(parsed["trustReset"], false);
    let (status, body) = http(
        port,
        "GET",
        "/api/platform/admin/plugins",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let plugins = json_body(&body);
    let notes = plugins["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["manifest"]["id"] == "notes")
        .unwrap();
    assert_eq!(notes["manifest"]["version"], "0.1.0", "未确认不应应用更新");
    assert!(notes["pendingUpdate"].is_object());
    audit_contains(
        port,
        &cookie,
        "extension.update.fail",
        "\"code\":\"extension.permissions-unconfirmed\"",
    );
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/apply",
        &json!({ "items": [{ "kind": "plugin", "id": "notes", "version": "0.2.0", "confirmPermissions": true }] })
            .to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["kind"], "plugin");
    assert_eq!(parsed["fromVersion"], "0.1.0");
    assert_eq!(parsed["toVersion"], "0.2.0");
    assert_eq!(parsed["permissionsAdded"], json!(["write-local-file"]));
    assert_eq!(parsed["wasEnabled"], true);
    assert_eq!(parsed["enabledAfter"], false);
    assert_eq!(parsed["needsEnable"], true);
    let (status, body) = http(
        port,
        "GET",
        "/api/platform/admin/plugins",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let plugins = json_body(&body);
    let notes = plugins["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["manifest"]["id"] == "notes")
        .unwrap();
    assert_eq!(notes["manifest"]["version"], "0.2.0");
    assert_eq!(notes["enabled"], false);
    assert!(notes["pendingUpdate"].is_null(), "确认后待确认更新应清除");
    assert_eq!(
        fs::read_to_string(&note_data).unwrap(),
        r#"{"records":7}"#,
        "插件业务数据应保留"
    );
    assert!(!site.join("updates/extensions/plugin/notes/0.2.0").exists());
    audit_contains(
        port,
        &cookie,
        "extension.update.success",
        "\"toVersion\":\"0.2.0\"",
    );

    // 6) 批量应用：主题 + 应用；主题设置状态保留，应用版本升级。
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/apply",
        &json!({ "items": [
            { "kind": "theme", "id": "sample-dark", "version": "0.2.0" },
            { "kind": "app", "id": "app-ref-catalog", "version": "1.1.0" }
        ] })
        .to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["applied"], 2);
    assert_eq!(parsed["failed"], 0);
    let theme_json: Value = serde_json::from_str(
        &fs::read_to_string(site.join("themes/sample-dark/theme.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(theme_json["version"], "0.2.0");
    assert_eq!(
        fs::read_to_string(site.join("themes/sample-dark/style.css")).unwrap(),
        "/* v0.2.0 */\n"
    );
    assert_eq!(
        fs::read(site.join("data/themes/state.json")).unwrap(),
        theme_state_before,
        "主题更新应保留激活主题与设置状态"
    );
    assert!(!site
        .join("updates/extensions/theme/sample-dark/0.2.0")
        .exists());
    assert!(!site
        .join("updates/extensions/app/app-ref-catalog/1.1.0")
        .exists());
    let (status, body) = http(
        port,
        "GET",
        "/api/platform/admin/apps",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let apps = json_body(&body);
    let listed = apps["apps"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| apps.as_array().cloned().unwrap_or_default());
    let catalog = listed
        .iter()
        .find(|app| app["appId"] == "app-ref-catalog" || app["id"] == "app-ref-catalog")
        .unwrap_or_else(|| panic!("未找到应用列表项：{apps}"));
    assert_eq!(catalog["version"], "1.1.0", "{apps}");
    audit_contains(
        port,
        &cookie,
        "extension.update.success",
        "\"kind\":\"theme\"",
    );
    audit_contains(
        port,
        &cookie,
        "extension.update.success",
        "\"kind\":\"app\"",
    );

    // 7) 批量部分失败：插件未暂存失败，主题已重新暂存成功，批次继续执行并返回逐项结果。
    let (status, text) = http_bytes(
        port,
        "POST",
        upload_path,
        &theme_zip,
        "application/zip",
        &headers,
    );
    assert_eq!(status, 200, "{text}");
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/apply",
        &json!({ "items": [
            { "kind": "plugin", "id": "notes", "version": "0.2.0" },
            { "kind": "theme", "id": "sample-dark", "version": "0.2.0" }
        ] })
        .to_string(),
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["applied"], 1);
    assert_eq!(parsed["failed"], 1);
    let results = parsed["results"].as_array().unwrap();
    assert_eq!(results[0]["ok"], false);
    assert_eq!(results[0]["code"], "extension.not-staged");
    assert_eq!(results[1]["ok"], true);
    assert_eq!(results[1]["kind"], "theme");

    // 8) 成员 403 与缺 CSRF 403。
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = post_json(
        port,
        "/api/platform/admin/accounts",
        &create_member,
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    let (member_cookie, member_csrf, _) = login_raw(port, MEMBER_USERNAME, MEMBER_PASSWORD);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/apply",
        &json!({ "items": [] }).to_string(),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "console.forbidden");
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/extensions/stage",
        &json!({ "kind": "plugin", "id": "notes", "version": "0.2.0" }).to_string(),
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "auth.csrf");
}
