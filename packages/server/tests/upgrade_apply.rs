//! 升级系统 4C-3 · 解包校验、应用到站点、健康检查与失败自动回滚集成测试（真实 PostgreSQL + 站点目录模式）。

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

const ADMIN_USERNAME: &str = "ap_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Apply-2026";
const ADMIN_EMAIL: &str = "ap_owner@example.com";
const MEMBER_USERNAME: &str = "ap_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Apply-2026";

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

fn spawn_site(site: &Path, update_key: &str) -> (ServerGuard, u16) {
    spawn_site_with_deployment(site, update_key, None)
}

fn spawn_site_with_deployment(
    site: &Path,
    update_key: &str,
    deployment: Option<&str>,
) -> (ServerGuard, u16) {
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
        .env("HIVEPOST_UPDATE_PUBLIC_KEY", update_key)
        .env("HIVEPOST_DEPLOYMENT", deployment.unwrap_or("site"))
        .env_remove("INVOCATION_ID")
        .env_remove("JOURNAL_STREAM")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = &mut command;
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

fn plugin_manifest(id: &str) -> Vec<u8> {
    json!({
        "schema": 1,
        "id": id,
        "name": "演示内置插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.3.0",
        "needs": {},
        "data": { "where": "local-vault", "operator": null },
        "permissions": [],
        "requires": [],
        "keeps": []
    })
    .to_string()
    .into_bytes()
}

fn release_package(version: &str, readme: &str, plugin_json: Vec<u8>) -> Vec<u8> {
    let version_file = format!("hivepost-server {version} test-target\n");
    make_zip(&[
        ("hivepost-server.exe", b"fake-server-v-new"),
        ("README.txt", readme.as_bytes()),
        ("VERSION", version_file.as_bytes()),
        (
            "config/hivepost.example.json",
            b"{\"listen\":\"127.0.0.1:8787\"}",
        ),
        ("plugins/demo/plugin.json", &plugin_json),
        ("themes/demo/theme.json", b"{\"schema\":1}"),
    ])
}

fn signed_manifest(signer: &PublisherSigner, version: &str, package: &[u8], url: &str) -> Value {
    let body = json!({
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
        "releaseNotes": "解包应用测试",
        "publishedAt": "2026-12-30T10:00:00Z",
        "platforms": ["linux-x64", "windows-x64", "macos-arm64"]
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_unpack_apply_health_check_and_auto_rollback() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 upgrade_unpack_apply_health_check_and_auto_rollback：未配置 PostgreSQL 测试环境");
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
    let (_guard, port) = spawn_site(&site, signer.public_key_spki());

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "应用测试站",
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

    // A) 正常链路：准备 → 暂存 → 解包校验 → 应用 + 健康检查 → applied。
    let pkg_v040 = release_package("0.4.0", "readme-0.4.0", plugin_manifest("demo"));
    pkg_server.set(pkg_v040.clone());
    let manifest = signed_manifest(&signer, "0.4.0", &pkg_v040, &pkg_url);
    let payload = json!({ "manifest": manifest }).to_string();
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/upgrade/prepare",
        &payload,
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    let point_id = parsed["upgrade"]["transaction"]["rollbackPointId"]
        .as_str()
        .unwrap()
        .to_string();

    // 阶段不对：rollback-point-ready 时解包/应用均 409 upgrade.state。
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/unpack", "{}", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.state");
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/apply", "{}", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.state");

    let (status, _, body) = post_json(port, "/api/console/updates/upgrade/stage", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/apply", "{}", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.state");

    // 暂存包被篡改 → 解包前重验摘要失败，事务保持 package-staged。
    let staged_path = site.join("updates/staging/0.4.0/package.zip");
    let mut tampered = fs::read(&staged_path).unwrap();
    tampered.push(0);
    fs::write(&staged_path, &tampered).unwrap();
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/unpack", "{}", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.package-hash");
    fs::write(&staged_path, &pkg_v040).unwrap();

    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/unpack", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    let tx = &parsed["upgrade"]["transaction"];
    assert_eq!(tx["stage"], "package-unpacked");
    assert_eq!(tx["unpacked"]["entries"], 6);
    assert!(tx["unpacked"]["bytes"].as_u64().unwrap() > 0);
    assert_eq!(
        fs::read_to_string(site.join("updates/unpacked/0.4.0/VERSION")).unwrap(),
        format!("hivepost-server 0.4.0 test-target\n")
    );

    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/apply", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["upgrade"]["transaction"]["stage"], "applied");
    assert!(
        parsed["upgrade"]["transaction"]["appliedAtMs"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(fs::read_to_string(site.join("VERSION"))
        .unwrap()
        .contains("0.4.0"));
    assert_eq!(
        fs::read_to_string(site.join("README.txt")).unwrap(),
        "readme-0.4.0"
    );
    assert!(site.join("hivepost-server.exe").is_file());
    assert!(site.join("config/hivepost.example.json").is_file());
    assert!(site.join("plugins/demo/plugin.json").is_file());
    assert!(site.join("themes/demo/theme.json").is_file());
    assert!(
        site.join("config/hivepost.json").is_file(),
        "用户配置不得被覆盖删除"
    );
    assert!(
        !site.join("updates/staging/0.4.0").exists(),
        "应用后清理暂存包"
    );
    assert!(
        !site.join("updates/unpacked/0.4.0").exists(),
        "应用后清理解包目录"
    );
    // 4D-1：应用同时安装发布目录 releases/0.4.0/，current 尚未切换。
    assert!(site.join("releases/0.4.0/hivepost-server.exe").is_file());
    assert!(site
        .join("releases/0.4.0/plugins/demo/plugin.json")
        .is_file());
    assert!(!site.join("current").exists(), "切换前 current 不应存在");
    assert_eq!(
        parsed["upgrade"]["transaction"]["release"]["dir"],
        "releases/0.4.0"
    );
    assert!(
        parsed["upgrade"]["transaction"]["release"]["files"]
            .as_u64()
            .unwrap()
            >= 6
    );
    let (status, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["deployment"]["form"], "site");
    assert_eq!(view["deployment"]["inPlaceUpgrade"], true);
    assert_eq!(view["deployment"]["currentRelease"], Value::Null);
    assert_eq!(view["deployment"]["releases"], json!(["0.4.0"]));
    let (status, body) = http(
        port,
        "GET",
        "/api/console/settings",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["maintenance"]["enabled"],
        false,
        "成功后恢复维护模式"
    );
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/abort", "{}", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.state");
    // 4D-1：切换发布 current → releases/0.4.0（原子切换，事务进入 switched）。
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/switch", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["upgrade"]["transaction"]["stage"], "switched");
    assert!(
        parsed["upgrade"]["transaction"]["switchedAtMs"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(parsed["deployment"]["currentRelease"], "0.4.0");
    assert_eq!(parsed["deployment"]["releases"], json!(["0.4.0"]));
    assert!(
        site.join("current/VERSION").is_file(),
        "current 应指向 releases/0.4.0"
    );
    assert!(fs::read_to_string(site.join("current/VERSION"))
        .unwrap()
        .contains("0.4.0"));
    // switched 阶段禁止取消。
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/abort", "{}", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.state");
    // 重复切换（已 switched）409 upgrade.state。
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/switch", "{}", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.state");
    let _ = point_id;

    // B) 解包内容校验失败：内置插件清单非法 → 409 upgrade.package，事务保持 package-staged，可取消。
    let bad_plugin_pkg = release_package("0.4.2", "readme-0.4.2", b"{not-json".to_vec());
    pkg_server.set(bad_plugin_pkg.clone());
    let manifest_bad = signed_manifest(&signer, "0.4.2", &bad_plugin_pkg, &pkg_url);
    let payload_bad = json!({ "manifest": manifest_bad }).to_string();
    let (status, _, body) = post_json(
        port,
        "/api/console/updates/upgrade/prepare",
        &payload_bad,
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = post_json(port, "/api/console/updates/upgrade/stage", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/unpack", "{}", &headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.package");
    assert!(!site.join("updates/unpacked/0.4.2").exists());
    let (status, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["upgrade"]["transaction"]["stage"],
        "package-staged"
    );
    let (status, _, body) = post_json(port, "/api/console/updates/upgrade/abort", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    assert!(!site.join("updates/staging/0.4.2").exists());

    // C) 应用阶段健康检查失败 → 自动回滚到升级回滚点（文件与数据库恢复、事务清除、审计）。
    let pkg_v041 = release_package("0.4.1", "readme-0.4.1", plugin_manifest("demo"));
    pkg_server.set(pkg_v041.clone());
    let manifest_v041 = signed_manifest(&signer, "0.4.1", &pkg_v041, &pkg_url);
    let payload_041 = json!({ "manifest": manifest_v041 }).to_string();
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/upgrade/prepare",
        &payload_041,
        &headers,
    );
    assert_eq!(status, 200, "{body}");
    let point_v041 = parsed["upgrade"]["transaction"]["rollbackPointId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(parsed["rollback"]["count"], 3);
    let (status, _, body) = post_json(port, "/api/console/updates/upgrade/stage", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = post_json(port, "/api/console/updates/upgrade/unpack", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    // 制造健康检查失败：解包/准备之后在站点放入非法插件清单。
    let broken_plugin = site.join("plugins/broken/plugin.json");
    fs::create_dir_all(broken_plugin.parent().unwrap()).unwrap();
    fs::write(&broken_plugin, "{broken").unwrap();
    let (status, parsed, body) =
        post_json(port, "/api/console/updates/upgrade/apply", "{}", &headers);
    assert_eq!(status, 500, "{body}");
    assert_eq!(parsed["code"], "upgrade.apply-failed");
    assert!(
        parsed["error"].as_str().unwrap().contains(&point_v041),
        "错误应指明自动回滚点：{body}"
    );
    // 站点文件回滚：0.4.1 被撤回，恢复为 0.4.0 的 README/VERSION；非法插件被清理。
    assert!(fs::read_to_string(site.join("VERSION"))
        .unwrap()
        .contains("0.4.0"));
    assert_eq!(
        fs::read_to_string(site.join("README.txt")).unwrap(),
        "readme-0.4.0"
    );
    assert!(!broken_plugin.exists(), "回滚应清除快照外的新增文件");
    assert!(
        !site.join("releases/0.4.1").exists(),
        "回滚应移除失败版本的发布目录"
    );
    assert!(
        site.join("releases/0.4.0/VERSION").is_file(),
        "既有发布目录不受回滚影响"
    );
    assert_eq!(
        fs::read_to_string(site.join("current/VERSION")).unwrap(),
        "hivepost-server 0.4.0 test-target\n",
        "回滚后 current 仍指向 0.4.0 发布"
    );
    assert!(
        !site.join("data/ops/upgrade-transaction.json").exists(),
        "回滚后清除升级事务"
    );
    let (status, body) = http(
        port,
        "GET",
        "/api/console/settings",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["maintenance"]["enabled"], false);
    let (status, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["upgrade"]["inProgress"], false);
    assert_eq!(view["rollback"]["count"], 3);

    // 审计：system.upgrade.success（applied）、system.upgrade.start 解包成功/失败、system.upgrade.fail（apply-failed）、
    // system.upgrade.rollback（auto restore）。
    let (status, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.success",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"stage\":\"applied\""), "{body}");
    assert!(body.contains("\"stage\":\"switched\""), "{body}");
    assert!(body.contains("\"restartPending\":true"), "{body}");
    assert!(body.contains("\"release\":\"releases/0.4.0\""), "{body}");
    let (status, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.start&limit=100",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"stage\":\"package-unpacked\""), "{body}");
    assert!(body.contains("\"stage\":\"unpacking\""), "{body}");
    let (status, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.fail",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"reason\":\"apply-failed\""), "{body}");
    assert!(body.contains("\"rolledBack\":true"), "{body}");
    let (status, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.rollback&limit=100",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"auto\":true"), "{body}");

    // D) 成员 403 与缺 CSRF 403。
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
        "/api/console/updates/upgrade/unpack",
        "{}",
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "console.forbidden");
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/upgrade/apply",
        "{}",
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "console.forbidden");
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/upgrade/apply",
        "{}",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "auth.csrf");
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/upgrade/unpack",
        "{}",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "auth.csrf");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deployment_forms_block_in_place_upgrade_and_report_guidance() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 deployment_forms_block_in_place_upgrade_and_report_guidance：未配置 PostgreSQL 测试环境");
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
    let (guard, port) =
        spawn_site_with_deployment(&site, signer.public_key_spki(), Some("container"));

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "容器部署测试站",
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

    // 视图：容器形态不原地升级，给出重建提示。
    let (status, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["deployment"]["form"], "container");
    assert_eq!(view["deployment"]["inPlaceUpgrade"], false);
    assert_eq!(view["deployment"]["restartMode"], "manual");
    assert!(view["deployment"]["guidance"]
        .as_str()
        .unwrap()
        .contains("容器"));

    // 准备/暂存/解包允许（只写 updates/ 暂存区），应用必须拒绝且不原地改文件。
    let pkg = release_package("0.4.0", "readme-container", plugin_manifest("demo"));
    pkg_server.set(pkg.clone());
    let manifest = signed_manifest(&signer, "0.4.0", &pkg, &pkg_url);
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
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.manual-deploy");
    assert!(parsed["error"].as_str().unwrap().contains("容器"));
    assert!(
        !site.join("VERSION").exists(),
        "容器形态不得原地写入站点文件"
    );
    assert!(!site.join("releases").exists(), "容器形态不得安装发布目录");
    assert!(site.join("config/hivepost.json").is_file());
    let (status, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["upgrade"]["transaction"]["stage"],
        "package-unpacked",
        "拒绝后事务保持可取消"
    );
    let (status, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.fail",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"reason\":\"manual-deploy\""), "{body}");
    assert!(body.contains("\"deployment\":\"container\""), "{body}");
    let (status, _, body) = post_json(port, "/api/console/updates/upgrade/abort", "{}", &headers);
    assert_eq!(status, 200, "{body}");
    // 成员 403 与缺 CSRF 403 覆盖 switch 路由。
    let (status, parsed, body) = post_json(
        port,
        "/api/console/updates/upgrade/switch",
        "{}",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "auth.csrf");
    drop(guard);

    // systemd 形态：视图给出 systemctl 重新部署提示且应用同样拒绝。
    let db2 = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => return,
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let site2: PathBuf = tmp.path().join("site-systemd");
    fs::create_dir_all(&site2).unwrap();
    let (_guard2, port2) =
        spawn_site_with_deployment(&site2, signer.public_key_spki(), Some("systemd"));
    let install2 = json!({
        "databaseUrl": db2.app_url(),
        "siteName": "systemd 部署测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, body) = http(port2, "POST", "/api/install/run", Some(&install2), &[]);
    assert_eq!(status, 200, "{body}");
    let (cookie2, _, _) = login_raw(port2, ADMIN_USERNAME, ADMIN_PASSWORD);
    let (status, body) = http(
        port2,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", cookie2.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view2 = json_body(&body);
    assert_eq!(view2["deployment"]["form"], "systemd");
    assert_eq!(view2["deployment"]["inPlaceUpgrade"], false);
    assert!(view2["deployment"]["guidance"]
        .as_str()
        .unwrap()
        .contains("systemctl"));
}
