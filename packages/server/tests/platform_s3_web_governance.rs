//! S3-B 恢复/成员/插件治理：真实 PG + 真实 `hivepost-server` 进程 + HTTP 集成测试。
//! 覆盖账号根/设备登记与撤销、邀请 from_now/full/接受、成员角色/移除/last-owner、
//! 设备入目录（steady）/移除轮换、恢复读取阻断不自动撤销、RecoveryClaim/强制轮换/
//! 恢复包重建/旧设备撤销与对象密钥保留；平台级插件管理 API 权限/审计/卸载清理与
//! ops CLI（service 审计）。仅合成数据。

mod support;

use hivepost_core::workspace_vault::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use support::pg::TestDatabase;
use tempfile::tempdir;
use tokio_postgres::NoTls;

const ACCOUNT_PASSWORD: &str = "SynthPass123!";
const ADMIN_USERNAME: &str = "syn_root_admin";
const ADMIN_PASSWORD: &str = "RootAdminPass123!";

fn seed_sources() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("core")
        .join("plugins")
}

fn publisher_registry_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("core")
        .join("fixtures")
        .join("publisher-registry.json")
}

fn seed_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

async fn test_database(test_name: &str) -> Option<TestDatabase> {
    match TestDatabase::create().await {
        Ok(Some(db)) => Some(db),
        Ok(None) => {
            eprintln!(
                "跳过 {test_name}：未配置 PostgreSQL 测试环境（HIVEPOST_TEST_ADMIN_DATABASE_URL / HIVEPOST_TEST_PG_BIN）"
            );
            None
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    }
}

async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
        .execute(
            "SELECT set_config('hivepost.scope_kind', 'maintenance', false)",
            &[],
        )
        .await
        .unwrap();
    client
}

struct Server {
    child: Child,
    port: u16,
    stdout_log: PathBuf,
    stderr_log: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_server(db: &TestDatabase, root: &Path) -> Server {
    let stdout_log = root.join("server.stdout.log");
    let stderr_log = root.join("server.stderr.log");
    let port = free_port();
    let data_dir = root.join("data");
    let stdout = fs::File::create(&stdout_log).unwrap();
    let stderr = fs::File::create(&stderr_log).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--plugins-dir")
        .arg(seed_sources())
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env("HIVEPOST_DATABASE_URL", db.app_url())
        .env("HIVEPOST_LOG_LEVEL", "info")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_SYNC_RELAY")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env("HIVEPOST_PUBLISHER_REGISTRY", publisher_registry_fixture())
        .env_remove("HIVEPOST_COOKIE_SECURE")
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn hivepost-server");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "hivepost-server 未在 20s 内启动");
        std::thread::sleep(Duration::from_millis(50));
    }
    Server {
        child,
        port,
        stdout_log,
        stderr_log,
    }
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|error| panic!("响应不是 JSON（{}）：{}", error, self.text()))
    }

    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_string()
    }
}

fn decode_chunked(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = rest.windows(2).position(|window| window == b"\r\n") {
        let size_line = String::from_utf8_lossy(&rest[..pos]);
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or(""), 16)
            .unwrap_or(0);
        rest = &rest[pos + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Resp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut host = format!("127.0.0.1:{port}");
    for (key, value) in headers {
        if key.eq_ignore_ascii_case("host") {
            host = value.clone();
        }
    }
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (key, value) in headers {
        if !key.eq_ignore_ascii_case("host") {
            request.push_str(&format!("{key}: {value}\r\n"));
        }
    }
    if let Some(body) = body {
        let has_ct = headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("content-type"));
        if !has_ct {
            request.push_str("Content-Type: application/json\r\n");
        }
        request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let _ = stream.write_all(request.as_bytes());
        let _ = stream.write_all(body);
    } else {
        request.push_str("\r\n");
        let _ = stream.write_all(request.as_bytes());
    }
    let _ = stream.flush();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("http header separator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut body_bytes = raw[split + 4..].to_vec();
    let status = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers_out = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((key, value)) = line.split_once(':') {
            headers_out.push((key.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let chunked = headers_out
        .iter()
        .any(|(key, value)| key == "transfer-encoding" && value.contains("chunked"));
    if chunked {
        body_bytes = decode_chunked(&body_bytes);
    }
    Resp {
        status,
        headers: headers_out,
        body: body_bytes,
    }
}

fn json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

#[derive(Clone)]
struct Session {
    cookie: String,
    csrf: String,
    account_id: String,
}

fn parse_session(resp: &Resp) -> Session {
    let body = resp.json();
    let set_cookie = resp
        .headers
        .iter()
        .filter(|(key, _)| key == "set-cookie")
        .map(|(_, value)| value.as_str())
        .find(|value| value.contains("hivepost_session="))
        .expect("Set-Cookie 缺少会话");
    let token = set_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.trim().strip_prefix("hivepost_session="))
        .expect("会话 cookie 取值失败")
        .to_string();
    Session {
        cookie: format!("hivepost_session={token}"),
        csrf: body["csrfToken"].as_str().expect("csrfToken").to_string(),
        account_id: body["user"]["id"].as_str().expect("user.id").to_string(),
    }
}

fn setup_admin(port: u16) -> Session {
    let payload = json_bytes(&json!({
        "username": ADMIN_USERNAME,
        "password": ADMIN_PASSWORD,
        "installProfile": "team",
        "agentWorkbench": false,
    }));
    let resp = http(port, "POST", "/api/auth/setup", &[], Some(&payload));
    assert_eq!(resp.status, 200, "setup 失败：{}", resp.text());
    let session = parse_session(&resp);
    support::auth::enroll_totp(
        port,
        ADMIN_USERNAME,
        ADMIN_PASSWORD,
        &session.cookie,
        &session.csrf,
    );
    session
}

fn login(port: u16, username: &str, password: &str) -> Session {
    let (status, token, body) = support::auth::login_with_totp(port, username, password);
    assert_eq!(status, 200, "登录 {username} 失败：{body}");
    Session {
        cookie: format!("hivepost_session={token}"),
        csrf: body["csrfToken"].as_str().expect("csrfToken").to_string(),
        account_id: body["user"]["id"].as_str().expect("user.id").to_string(),
    }
}

fn session_json(
    port: u16,
    session: &Session,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Resp {
    let payload = body.map(json_bytes);
    let mut headers = vec![("Cookie".to_string(), session.cookie.clone())];
    if method != "GET" {
        headers.push(("X-Hivepost-CSRF".to_string(), session.csrf.clone()));
    }
    http(port, method, path, &headers, payload.as_deref())
}

#[derive(Clone)]
struct Device {
    device_id: String,
    sig_secret: String,
    sig_public: String,
    kex_public: String,
    credential: DeviceCredential,
}

struct TestAccount {
    account_id: String,
    root: AccountRoot,
    session: Session,
    devices: Vec<Device>,
}

fn create_account(
    port: u16,
    admin: &Session,
    name: &str,
    root_seed: u8,
    device_specs: &[(u64, u8, u8)],
) -> TestAccount {
    let username = format!("syn_{name}");
    let created = session_json(
        port,
        admin,
        "POST",
        "/api/platform/admin/accounts",
        Some(&json!({
            "username": username,
            "password": ACCOUNT_PASSWORD,
            "instanceAdmin": false,
        })),
    );
    assert_eq!(created.status, 200, "创建账号失败：{}", created.text());
    let session = login(port, &username, ACCOUNT_PASSWORD);
    let root_secret = seed_hex(root_seed);
    let root = AccountRoot::from_secret_hex(&root_secret).unwrap();
    let root_public = root.public_key_hex();
    let root_resp = session_json(
        port,
        &session,
        "POST",
        "/api/account/root",
        Some(&json!({ "rootPublicKey": root_public })),
    );
    assert_eq!(
        root_resp.status,
        200,
        "登记账号根失败：{}",
        root_resp.text()
    );
    let mut account = TestAccount {
        account_id: session.account_id.clone(),
        root,
        session,
        devices: Vec::new(),
    };
    for (num, sig_seed, kex_seed) in device_specs {
        add_device(port, &mut account, *num, *sig_seed, *kex_seed);
    }
    account
}

fn add_device(
    port: u16,
    account: &mut TestAccount,
    num: u64,
    sig_seed: u8,
    kex_seed: u8,
) -> Device {
    let device_id = format!("dv_{num:032x}");
    let sig_secret = seed_hex(sig_seed);
    let kex_secret = seed_hex(kex_seed);
    let keys = DeviceKeys::from_secret_hex(&sig_secret, &kex_secret).unwrap();
    let credential = account
        .root
        .issue_credential(&DeviceCredentialParams {
            account_id: account.account_id.clone(),
            device_id: device_id.clone(),
            sig_public_key: keys.sig_public_key_hex(),
            kex_public_key: keys.kex_public_key_hex(),
            label: format!("合成设备 {num}"),
            issued_at_ms: 1_760_000_000_000,
            expires_at_ms: None,
        })
        .unwrap();
    let resp = session_json(
        port,
        &account.session,
        "POST",
        "/api/account/devices",
        Some(&json!({ "credential": credential })),
    );
    assert_eq!(resp.status, 200, "登记设备失败：{}", resp.text());
    let device = Device {
        device_id,
        sig_secret,
        sig_public: keys.sig_public_key_hex(),
        kex_public: keys.kex_public_key_hex(),
        credential,
    };
    account.devices.push(device.clone());
    device
}

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn new_nonce() -> String {
    let counter = NONCE_COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    format!("{nanos:016x}{counter:016x}")
}

fn signed_headers(
    device: &Device,
    session: &Session,
    method: &str,
    path: &str,
    workspace_id_for_sig: &str,
    body: &[u8],
    write: bool,
) -> Vec<(String, String)> {
    let timestamp_ms = now_ms();
    let nonce = new_nonce();
    let params = WorkspaceRequestSignature {
        method: method.to_string(),
        path: path.to_string(),
        workspace_id: workspace_id_for_sig.to_string(),
        device_id: device.device_id.clone(),
        timestamp_ms,
        nonce: nonce.clone(),
        body_sha256: workspace_request_body_sha256(body),
    };
    let signature = sign_workspace_request(&device.sig_secret, &params).unwrap();
    let mut headers = vec![("Cookie".to_string(), session.cookie.clone())];
    if write {
        headers.push(("X-Hivepost-CSRF".to_string(), session.csrf.clone()));
    }
    headers.push(("X-Hivepost-Device".to_string(), device.device_id.clone()));
    headers.push(("X-Hivepost-Timestamp".to_string(), timestamp_ms.to_string()));
    headers.push(("X-Hivepost-Nonce".to_string(), nonce));
    headers.push(("X-Hivepost-Signature".to_string(), signature));
    headers
}

fn signed_request(
    port: u16,
    device: &Device,
    session: &Session,
    method: &str,
    path: &str,
    workspace_id_for_sig: &str,
    body: Option<&Value>,
) -> Resp {
    let payload = body.map(json_bytes).unwrap_or_default();
    let headers = signed_headers(
        device,
        session,
        method,
        path,
        workspace_id_for_sig,
        &payload,
        method != "GET",
    );
    http(
        port,
        method,
        path,
        &headers,
        if body.is_some() {
            Some(payload.as_slice())
        } else {
            None
        },
    )
}

fn put_object_raw(
    port: u16,
    device: &Device,
    session: &Session,
    workspace_id: &str,
    object_key: &str,
    bytes: &[u8],
) -> Resp {
    let path = format!("/api/workspaces/{workspace_id}/objects/{object_key}");
    let mut headers = signed_headers(device, session, "PUT", &path, workspace_id, bytes, true);
    headers.push((
        "Content-Type".to_string(),
        "application/octet-stream".to_string(),
    ));
    http(port, "PUT", &path, &headers, Some(bytes))
}

fn get_object_raw(
    port: u16,
    device: &Device,
    session: &Session,
    workspace_id: &str,
    object_key: &str,
) -> Resp {
    let path = format!("/api/workspaces/{workspace_id}/objects/{object_key}");
    let headers = signed_headers(device, session, "GET", &path, workspace_id, &[], false);
    http(port, "GET", &path, &headers, None)
}

fn directory_member(account: &TestAccount, role: &str) -> DirectoryMember {
    let device = &account.devices[0];
    DirectoryMember {
        member_id: account.account_id.clone(),
        account_id: account.account_id.clone(),
        role: role.to_string(),
        status: "active".to_string(),
        devices: vec![DirectoryDevice {
            device_id: device.device_id.clone(),
            sig_public_key: device.sig_public.clone(),
            kex_public_key: device.kex_public.clone(),
            credential_sha256: device.credential.credential_sha256().unwrap(),
        }],
    }
}

#[allow(clippy::too_many_arguments)]
fn build_directory(
    ws: &str,
    version: u64,
    previous: Option<String>,
    key_epoch: u64,
    rotation_state: &str,
    rotation: Option<RotationInfo>,
    members: Vec<DirectoryMember>,
    signer_device_id: &str,
    signer_sig_secret: &str,
) -> WorkspaceDirectory {
    let mut directory = WorkspaceDirectory {
        format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: ws.to_string(),
        version,
        previous_sha256: previous,
        key_epoch,
        rotation_state: rotation_state.to_string(),
        rotation,
        members,
        issued_at_ms: 1_760_000_000_000 + version,
        signer_device_id: signer_device_id.to_string(),
        signature: String::new(),
    };
    directory.sign(signer_sig_secret).unwrap();
    directory
}

#[allow(clippy::too_many_arguments)]
fn make_object(
    ws: &str,
    object_key: &str,
    object_type: &str,
    key_epoch: u64,
    wk: &[u8; 32],
    plaintext: &[u8],
    nonce_seed: u8,
) -> Vec<u8> {
    seal_workspace_object_with_material(
        wk,
        ws,
        object_key,
        object_type,
        key_epoch,
        key_epoch,
        plaintext,
        &format!("{nonce_seed:02x}").repeat(12),
    )
    .unwrap()
}

async fn insert_membership(
    client: &tokio_postgres::Client,
    workspace_id: &str,
    account_id: &str,
    role: &str,
    granted_by: &str,
) {
    client
        .execute(
            "INSERT INTO hivepost_platform.workspace_memberships
             (workspace_id, account_id, role_id, granted_by) VALUES ($1, $2, $3, $4)",
            &[&workspace_id, &account_id, &role, &granted_by],
        )
        .await
        .unwrap();
}

fn assert_error(resp: &Resp, status: u16, code: &str) {
    assert_eq!(
        resp.status,
        status,
        "期望 HTTP {status} {code}，实际 {} 响应：{}",
        resp.status,
        resp.text()
    );
    assert_eq!(
        resp.code(),
        code,
        "期望错误码 {code}，实际响应：{}",
        resp.text()
    );
}

fn create_and_initialize_workspace(
    port: u16,
    owner: &TestAccount,
    device: &Device,
    slug: &str,
    name: &str,
) -> (String, WorkspaceInitMaterial) {
    let created = signed_request(
        port,
        device,
        &owner.session,
        "POST",
        "/api/workspaces",
        "",
        Some(&json!({ "slug": slug, "name": name })),
    );
    assert_eq!(created.status, 200, "创建工作区失败：{}", created.text());
    let ws = created.json()["id"].as_str().unwrap().to_string();
    let material = build_workspace_init_material(&WorkspaceInitInput {
        workspace_id: &ws,
        account_id: &owner.account_id,
        device_id: &device.device_id,
        sig_secret_hex: &device.sig_secret,
        kex_public_key_hex: &device.kex_public,
        credential_sha256: &device.credential.credential_sha256().unwrap(),
    })
    .unwrap();
    let init = signed_request(
        port,
        device,
        &owner.session,
        "POST",
        &format!("/api/workspaces/{ws}/initialize"),
        &ws,
        Some(&json!({
            "directory": material.directory,
            "envelope": material.envelope,
            "recoveryPackage": material.recovery_package,
        })),
    );
    assert_eq!(init.status, 200, "初始化工作区失败：{}", init.text());
    assert_eq!(init.json()["directorySha256"], material.directory_sha256);
    (ws, material)
}

fn member_with_device(account: &TestAccount, device: &Device, role: &str) -> DirectoryMember {
    DirectoryMember {
        member_id: account.account_id.clone(),
        account_id: account.account_id.clone(),
        role: role.to_string(),
        status: "active".to_string(),
        devices: vec![DirectoryDevice {
            device_id: device.device_id.clone(),
            sig_public_key: device.sig_public.clone(),
            kex_public_key: device.kex_public.clone(),
            credential_sha256: device.credential.credential_sha256().unwrap(),
        }],
    }
}

fn directory_device(device: &Device) -> DirectoryDevice {
    DirectoryDevice {
        device_id: device.device_id.clone(),
        sig_public_key: device.sig_public.clone(),
        kex_public_key: device.kex_public.clone(),
        credential_sha256: device.credential.credential_sha256().unwrap(),
    }
}

fn seal_for(
    ws: &str,
    member_account: &str,
    device: &Device,
    epoch: u64,
    wk: &[u8; 32],
    sender: &Device,
) -> WorkspaceKeyEnvelope {
    seal_workspace_key_envelope(
        &EnvelopeSealInput {
            workspace_id: ws.to_string(),
            member_id: member_account.to_string(),
            device_id: device.device_id.clone(),
            key_epoch: epoch,
            recipient_kex_public_key_hex: device.kex_public.clone(),
            sender_device_id: sender.device_id.clone(),
            created_at_ms: 1_760_000_000_000 + epoch,
        },
        wk,
        &sender.sig_secret,
    )
    .unwrap()
}

fn envelope_epochs(resp: &Resp) -> Vec<u64> {
    resp.json()["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["envelope"]["keyEpoch"].as_u64().unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_s3_governance_invitations_devices_member_and_recovery() {
    let Some(db) = test_database("s3_web_governance").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let db_client = connect(db.app_url()).await;
    let admin = setup_admin(port);
    let mut owner = create_account(port, &admin, "gov_owner", 0x21, &[(1, 0x11, 0x12)]);
    let invitee = create_account(port, &admin, "gov_invitee", 0x22, &[(2, 0x13, 0x14)]);
    let member2 = create_account(port, &admin, "gov_member2", 0x23, &[(3, 0x15, 0x16)]);
    let admin2 = create_account(port, &admin, "gov_admin2", 0x24, &[(4, 0x17, 0x18)]);
    let d1 = owner.devices[0].clone();
    let inv_device = invitee.devices[0].clone();
    let m2_device = member2.devices[0].clone();
    let admin2_device = admin2.devices[0].clone();
    let (ws, material) =
        create_and_initialize_workspace(port, &owner, &d1, "gov-ws", "治理测试工作区");
    let wk1 = material.wk;
    let wk2 = [0x42u8; 32];
    let wk3 = [0x43u8; 32];
    let wk4 = [0x44u8; 32];
    let codes = material.recovery_codes.clone();
    let dir1 = material.directory.clone();
    let sha1 = material.directory_sha256.clone();
    let owner_member = directory_member(&owner, "workspace_owner");
    assert_eq!(dir1.version, 1);
    let recovery_code = codes.recovery_code.clone();
    let keeper_code = codes.keeper_code.clone();
    let wk1_hex = hex::encode(wk1);

    // 预置 epoch1 对象，供恢复后验证保留密钥可解密历史对象。
    let obj_plaintext = b"GOVERNANCE_EPOCH1_SECRET_MARKER_5d2a";
    let obj_bytes = make_object(
        &ws,
        "version/gov-epoch1",
        "version_body",
        1,
        &wk1,
        obj_plaintext,
        0x31,
    );
    let put = put_object_raw(
        port,
        &d1,
        &owner.session,
        &ws,
        "version/gov-epoch1",
        &obj_bytes,
    );
    assert_eq!(put.status, 200, "写入 epoch1 对象失败：{}", put.text());

    // 邀请：full 未显式授权被拒；from_now 创建成功。
    let inv_path = format!("/api/workspaces/{ws}/invitations");
    let full_denied = signed_request(
        port,
        &d1,
        &owner.session,
        "POST",
        &inv_path,
        &ws,
        Some(&json!({
            "inviteeAccountId": invitee.account_id,
            "role": "workspace_editor",
            "historyScope": "full",
        })),
    );
    assert_error(&full_denied, 403, "workspace.history-denied");
    let created = signed_request(
        port,
        &d1,
        &owner.session,
        "POST",
        &inv_path,
        &ws,
        Some(&json!({
            "inviteeAccountId": invitee.account_id,
            "role": "workspace_editor",
            "historyScope": "from_now",
        })),
    );
    assert_eq!(created.status, 200, "创建邀请失败：{}", created.text());
    let inv_id = created.json()["id"].as_str().unwrap().to_string();
    assert_eq!(created.json()["status"], "pending");
    assert_eq!(created.json()["historyScope"], "from_now");
    assert_eq!(created.json()["invitedKeyEpoch"], 1);
    let listed = session_json(port, &owner.session, "GET", &inv_path, None);
    assert_eq!(listed.status, 200);
    assert!(listed.json()["invitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == inv_id.as_str()));

    // 批准 from_now：pending 目录 v2 → 新 epoch2 信封 → 完成目录 v3 → 恢复包 v2。
    let members2 = vec![
        owner_member.clone(),
        member_with_device(&invitee, &inv_device, "workspace_editor"),
    ];
    let dir2 = build_directory(
        &ws,
        2,
        Some(sha1.clone()),
        1,
        "pending",
        Some(RotationInfo {
            target_epoch: 2,
            initiated_by_device_id: d1.device_id.clone(),
            reason: "invite_from_now".to_string(),
        }),
        members2.clone(),
        &d1.device_id,
        &d1.sig_secret,
    );
    let sha2 = dir2.directory_sha256().unwrap();
    let put2 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir2 })),
    );
    assert_eq!(put2.status, 200, "提交 pending 目录失败：{}", put2.text());
    assert_eq!(put2.json()["rotationState"], "pending");
    for (account, device) in [(&owner.account_id, &d1), (&invitee.account_id, &inv_device)] {
        let env = seal_for(&ws, account, device, 2, &wk2, &d1);
        let posted = signed_request(
            port,
            &d1,
            &owner.session,
            "POST",
            &format!("/api/workspaces/{ws}/envelopes"),
            &ws,
            Some(&json!({ "envelope": env })),
        );
        assert_eq!(posted.status, 200, "上传信封失败：{}", posted.text());
    }
    let dir3 = build_directory(
        &ws,
        3,
        Some(sha2.clone()),
        2,
        "steady",
        None,
        members2.clone(),
        &d1.device_id,
        &d1.sig_secret,
    );
    let sha3 = dir3.directory_sha256().unwrap();
    let put3 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir3 })),
    );
    assert_eq!(put3.status, 200, "提交完成目录失败：{}", put3.text());
    assert_eq!(put3.json()["rotationState"], "steady");
    assert_eq!(put3.json()["rotationCompleted"], true);
    let mut wks = BTreeMap::new();
    wks.insert(1u64, wk1);
    wks.insert(2u64, wk2);
    let pkg2 =
        build_recovery_package_for_epochs(&ws, 2, &d1.device_id, &d1.sig_secret, &wks, &codes)
            .unwrap();
    let put_pkg2 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/recovery-package"),
        &ws,
        Some(&json!({ "package": pkg2 })),
    );
    assert_eq!(put_pkg2.status, 200, "更新恢复包失败：{}", put_pkg2.text());
    assert_eq!(put_pkg2.json()["recoveryVersion"], 2);

    // 受邀者接受：from_now 只拿到新 epoch 信封。
    let accepted = signed_request(
        port,
        &inv_device,
        &invitee.session,
        "POST",
        &format!("/api/workspaces/{ws}/invitations/{inv_id}/accept"),
        &ws,
        Some(&json!({})),
    );
    assert_eq!(accepted.status, 200, "接受邀请失败：{}", accepted.text());
    assert_eq!(accepted.json()["status"], "accepted");
    assert_eq!(accepted.json()["role"], "workspace_editor");
    assert_eq!(accepted.json()["historyScope"], "from_now");
    let inv_envs = signed_request(
        port,
        &inv_device,
        &invitee.session,
        "GET",
        &format!("/api/workspaces/{ws}/envelopes/mine"),
        &ws,
        None,
    );
    assert_eq!(inv_envs.status, 200, "{}", inv_envs.text());
    assert_eq!(
        envelope_epochs(&inv_envs),
        vec![2],
        "from_now 新成员不得持有旧 epoch 信封"
    );

    // full 邀请：显式 grantHistory；受邀者获得 epochs 1..2 信封。
    let created_full = signed_request(
        port,
        &d1,
        &owner.session,
        "POST",
        &inv_path,
        &ws,
        Some(&json!({
            "inviteeAccountId": member2.account_id,
            "role": "workspace_viewer",
            "historyScope": "full",
            "grantHistory": true,
        })),
    );
    assert_eq!(
        created_full.status,
        200,
        "创建 full 邀请失败：{}",
        created_full.text()
    );
    let full_inv_id = created_full.json()["id"].as_str().unwrap().to_string();
    insert_membership(
        &db_client,
        &ws,
        &admin2.account_id,
        "workspace_admin",
        &owner.account_id,
    )
    .await;
    let mut members3 = members2.clone();
    members3.push(member_with_device(&member2, &m2_device, "workspace_viewer"));
    members3.push(member_with_device(
        &admin2,
        &admin2_device,
        "workspace_admin",
    ));
    let dir4 = build_directory(
        &ws,
        4,
        Some(sha3.clone()),
        2,
        "steady",
        None,
        members3.clone(),
        &d1.device_id,
        &d1.sig_secret,
    );
    let sha4 = dir4.directory_sha256().unwrap();
    let put4 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir4 })),
    );
    assert_eq!(put4.status, 200, "{}", put4.text());
    for (epoch, wk) in [(1u64, &wk1), (2u64, &wk2)] {
        let env = seal_for(&ws, &member2.account_id, &m2_device, epoch, wk, &d1);
        let posted = signed_request(
            port,
            &d1,
            &owner.session,
            "POST",
            &format!("/api/workspaces/{ws}/envelopes"),
            &ws,
            Some(&json!({ "envelope": env })),
        );
        assert_eq!(posted.status, 200, "{}", posted.text());
    }
    let accepted_full = signed_request(
        port,
        &m2_device,
        &member2.session,
        "POST",
        &format!("/api/workspaces/{ws}/invitations/{full_inv_id}/accept"),
        &ws,
        Some(&json!({})),
    );
    assert_eq!(accepted_full.status, 200, "{}", accepted_full.text());
    assert_eq!(accepted_full.json()["historyScope"], "full");
    let m2_envs = signed_request(
        port,
        &m2_device,
        &member2.session,
        "GET",
        &format!("/api/workspaces/{ws}/envelopes/mine"),
        &ws,
        None,
    );
    assert_eq!(m2_envs.status, 200);
    assert_eq!(envelope_epochs(&m2_envs), vec![1, 2]);

    // 角色变更：invitee 降为 viewer（目录 v5）；viewer 不能创建邀请/提交目录。
    let mut members4 = members3.clone();
    members4[1].role = "workspace_viewer".to_string();
    let dir5 = build_directory(
        &ws,
        5,
        Some(sha4.clone()),
        2,
        "steady",
        None,
        members4.clone(),
        &d1.device_id,
        &d1.sig_secret,
    );
    let sha5 = dir5.directory_sha256().unwrap();
    let put5 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir5 })),
    );
    assert_eq!(put5.status, 200, "{}", put5.text());
    let viewer_invite = signed_request(
        port,
        &inv_device,
        &invitee.session,
        "POST",
        &inv_path,
        &ws,
        Some(&json!({
            "inviteeAccountId": member2.account_id,
            "role": "workspace_viewer",
            "historyScope": "from_now",
        })),
    );
    assert_error(&viewer_invite, 403, "workspace.forbidden");
    let viewer_dir = signed_request(
        port,
        &inv_device,
        &invitee.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir5 })),
    );
    assert_error(&viewer_dir, 403, "workspace.forbidden");

    // 最后一个 Owner 保护：pending 目录把 invitee 写成 owner，但 DB 成员角色不是 owner。
    let last_owner_dir = build_directory(
        &ws,
        6,
        Some(sha5.clone()),
        2,
        "pending",
        Some(RotationInfo {
            target_epoch: 3,
            initiated_by_device_id: admin2_device.device_id.clone(),
            reason: "member_removed".to_string(),
        }),
        vec![
            member_with_device(&invitee, &inv_device, "workspace_owner"),
            member_with_device(&member2, &m2_device, "workspace_viewer"),
            member_with_device(&admin2, &admin2_device, "workspace_admin"),
        ],
        &admin2_device.device_id,
        &admin2_device.sig_secret,
    );
    let last_owner = signed_request(
        port,
        &admin2_device,
        &admin2.session,
        "POST",
        &format!("/api/workspaces/{ws}/members/{}/remove", owner.account_id),
        &ws,
        Some(&json!({ "directory": last_owner_dir })),
    );
    assert_error(&last_owner, 409, "workspace.last-owner");

    // 将临时 admin2 移出目录/成员（steady v6），后续恢复不被其 Owner/Admin 设备阻断。
    let mut members6 = members4.clone();
    members6.retain(|member| member.account_id != admin2.account_id);
    let dir6 = build_directory(
        &ws,
        6,
        Some(sha5.clone()),
        2,
        "steady",
        None,
        members6.clone(),
        &d1.device_id,
        &d1.sig_secret,
    );
    let sha6 = dir6.directory_sha256().unwrap();
    let put6 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir6 })),
    );
    assert_eq!(put6.status, 200, "移除临时成员失败：{}", put6.text());

    // 已有成员新设备入目录（steady）：d9 只获得当前 epoch2 信封。
    let d9 = add_device(port, &mut owner, 9, 0x91, 0x92);
    let mut owner_member_two_devices = owner_member.clone();
    owner_member_two_devices.devices.push(directory_device(&d9));
    let mut members7 = members6.clone();
    members7[0] = owner_member_two_devices;
    let dir7 = build_directory(
        &ws,
        7,
        Some(sha6.clone()),
        2,
        "steady",
        None,
        members7,
        &d1.device_id,
        &d1.sig_secret,
    );
    let sha7 = dir7.directory_sha256().unwrap();
    let put7 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir7 })),
    );
    assert_eq!(put7.status, 200, "{}", put7.text());
    let env_d9 = seal_for(&ws, &owner.account_id, &d9, 2, &wk2, &d1);
    let post_d9 = signed_request(
        port,
        &d1,
        &owner.session,
        "POST",
        &format!("/api/workspaces/{ws}/envelopes"),
        &ws,
        Some(&json!({ "envelope": env_d9 })),
    );
    assert_eq!(post_d9.status, 200, "{}", post_d9.text());
    let d9_envs = signed_request(
        port,
        &d9,
        &owner.session,
        "GET",
        &format!("/api/workspaces/{ws}/envelopes/mine"),
        &ws,
        None,
    );
    assert_eq!(d9_envs.status, 200, "{}", d9_envs.text());
    assert_eq!(
        envelope_epochs(&d9_envs),
        vec![2],
        "steady 新设备仅当前 epoch 信封"
    );

    // 移除设备 d9 并强制轮换（pending v8 → 完成 v9 epoch3 → 恢复包 v3）。
    let dir8 = build_directory(
        &ws,
        8,
        Some(sha7.clone()),
        2,
        "pending",
        Some(RotationInfo {
            target_epoch: 3,
            initiated_by_device_id: d1.device_id.clone(),
            reason: "device_revoked".to_string(),
        }),
        members6.clone(),
        &d1.device_id,
        &d1.sig_secret,
    );
    let sha8 = dir8.directory_sha256().unwrap();
    let put8 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir8 })),
    );
    assert_eq!(put8.status, 200, "{}", put8.text());
    assert_eq!(put8.json()["rotationState"], "pending");
    for (account, device) in [
        (&owner.account_id, &d1),
        (&invitee.account_id, &inv_device),
        (&member2.account_id, &m2_device),
    ] {
        let env = seal_for(&ws, account, device, 3, &wk3, &d1);
        let posted = signed_request(
            port,
            &d1,
            &owner.session,
            "POST",
            &format!("/api/workspaces/{ws}/envelopes"),
            &ws,
            Some(&json!({ "envelope": env })),
        );
        assert_eq!(posted.status, 200, "{}", posted.text());
    }
    let dir9 = build_directory(
        &ws,
        9,
        Some(sha8.clone()),
        3,
        "steady",
        None,
        members6.clone(),
        &d1.device_id,
        &d1.sig_secret,
    );
    let sha9 = dir9.directory_sha256().unwrap();
    let put9 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir9 })),
    );
    assert_eq!(put9.status, 200, "{}", put9.text());
    assert_eq!(put9.json()["rotationState"], "steady");
    let mut wks3 = wks.clone();
    wks3.insert(3u64, wk3);
    let pkg3 =
        build_recovery_package_for_epochs(&ws, 3, &d1.device_id, &d1.sig_secret, &wks3, &codes)
            .unwrap();
    let put_pkg3 = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/recovery-package"),
        &ws,
        Some(&json!({ "package": pkg3 })),
    );
    assert_eq!(put_pkg3.status, 200, "{}", put_pkg3.text());
    assert_eq!(put_pkg3.json()["recoveryVersion"], 3);
    let pkg_view = signed_request(
        port,
        &d1,
        &owner.session,
        "GET",
        &format!("/api/workspaces/{ws}/recovery-package"),
        &ws,
        None,
    );
    assert_eq!(pkg_view.status, 200, "{}", pkg_view.text());
    assert_eq!(pkg_view.json()["package"]["keyEpochs"], json!([1, 2, 3]));
    let removed_device_get = signed_request(
        port,
        &d9,
        &owner.session,
        "GET",
        &format!("/api/workspaces/{ws}/envelopes/mine"),
        &ws,
        None,
    );
    assert_error(&removed_device_get, 403, "workspace.device-revoked");

    // R2.3：新恢复设备 d10 读取恢复包被阻断（旧 owner 设备 d1 active），且不自动撤销。
    let d10 = add_device(port, &mut owner, 10, 0x93, 0x94);
    let denied_read = signed_request(
        port,
        &d10,
        &owner.session,
        "GET",
        &format!("/api/workspaces/{ws}/recovery-package/recovery"),
        &ws,
        None,
    );
    assert_error(&denied_read, 403, "workspace.recovery-denied");
    let devices_after_denied =
        session_json(port, &owner.session, "GET", "/api/account/devices", None);
    let d1_view = devices_after_denied.json()["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|device| device["deviceId"] == d1.device_id.as_str())
        .cloned()
        .unwrap();
    assert_eq!(d1_view["status"], "active", "恢复被拒不得自动撤销旧设备");
    let revoke_d1 = session_json(
        port,
        &owner.session,
        "POST",
        &format!("/api/account/devices/{}/revoke", d1.device_id),
        Some(&json!({})),
    );
    assert_eq!(revoke_d1.status, 200, "{}", revoke_d1.text());
    assert_eq!(revoke_d1.json()["status"], "revoked");

    let read = signed_request(
        port,
        &d10,
        &owner.session,
        "GET",
        &format!("/api/workspaces/{ws}/recovery-package/recovery"),
        &ws,
        None,
    );
    assert_eq!(read.status, 200, "恢复读取失败：{}", read.text());
    let read_json = read.json();
    assert_eq!(read_json["workspaceId"], ws.as_str());
    assert_eq!(read_json["rotationState"], "steady");
    assert_eq!(read_json["directoryVersion"], 9);
    assert_eq!(read_json["directorySha256"], sha9.as_str());
    assert_eq!(read_json["keyEpoch"], 3);
    assert_eq!(read_json["recoveryVersion"], 3);

    // RecoveryClaim：pending 恢复目录 v10 + 保留 epoch 1..3 信封 + 新恢复包 v4。
    let mut owner_pending_member = owner_member.clone();
    owner_pending_member.devices.push(directory_device(&d10));
    let mut recovery_pending_members = members6.clone();
    recovery_pending_members[0] = owner_pending_member;
    let dir10 = build_directory(
        &ws,
        10,
        Some(sha9.clone()),
        3,
        "pending",
        Some(RotationInfo {
            target_epoch: 4,
            initiated_by_device_id: d10.device_id.clone(),
            reason: "recovery".to_string(),
        }),
        recovery_pending_members,
        &d10.device_id,
        &d10.sig_secret,
    );
    let sha10 = dir10.directory_sha256().unwrap();
    let mut claim = WorkspaceRecoveryClaim {
        format: WORKSPACE_RECOVERY_CLAIM_FORMAT.to_string(),
        schema: SCHEMA_V1,
        claim_id: new_recovery_claim_id(),
        workspace_id: ws.clone(),
        account_id: owner.account_id.clone(),
        new_device_id: d10.device_id.clone(),
        root_public_key: owner.root.public_key_hex(),
        previous_directory_sha256: sha9.clone(),
        target_directory_version: 10,
        key_epoch: 3,
        rotation_state: "pending".to_string(),
        rotation_target_epoch: 4,
        recovery_version: 4,
        retained_epochs: vec![1, 2, 3],
        issued_at_ms: now_ms().max(1),
        signature: String::new(),
    };
    claim.sign(&d10.sig_secret).unwrap();
    let claim_envs: Vec<WorkspaceKeyEnvelope> = [(1u64, &wk1), (2u64, &wk2), (3u64, &wk3)]
        .iter()
        .map(|(epoch, wk)| seal_for(&ws, &owner.account_id, &d10, *epoch, wk, &d10))
        .collect();
    let pkg4 =
        build_recovery_package_for_epochs(&ws, 4, &d10.device_id, &d10.sig_secret, &wks3, &codes)
            .unwrap();
    let claim_resp = signed_request(
        port,
        &d10,
        &owner.session,
        "POST",
        &format!("/api/workspaces/{ws}/recovery-claim"),
        &ws,
        Some(&json!({
            "claim": claim,
            "directory": dir10,
            "envelopes": claim_envs,
            "recoveryPackage": pkg4,
        })),
    );
    assert_eq!(
        claim_resp.status,
        200,
        "恢复准入失败：{}",
        claim_resp.text()
    );
    let cj = claim_resp.json();
    assert_eq!(cj["accepted"], true);
    assert_eq!(cj["claimId"], claim.claim_id.as_str());
    assert_eq!(cj["directoryVersion"], 10);
    assert_eq!(cj["rotationState"], "pending");
    assert_eq!(cj["rotationTargetEpoch"], 4);
    assert_eq!(cj["recoveryVersion"], 4);
    assert_eq!(cj["envelopesStored"], 3);
    assert_eq!(cj["retainedEpochs"], json!([1, 2, 3]));

    // 完成恢复轮换：v11 steady epoch4，owner 仅保留 d10；恢复包 v5。
    let mut completion_members = members6.clone();
    completion_members[0] = member_with_device(&owner, &d10, "workspace_owner");
    let dir11 = build_directory(
        &ws,
        11,
        Some(sha10.clone()),
        4,
        "steady",
        None,
        completion_members,
        &d10.device_id,
        &d10.sig_secret,
    );
    let sha11 = dir11.directory_sha256().unwrap();
    for (account, device) in [
        (&owner.account_id, &d10),
        (&invitee.account_id, &inv_device),
        (&member2.account_id, &m2_device),
    ] {
        let env = seal_for(&ws, account, device, 4, &wk4, &d10);
        let posted = signed_request(
            port,
            &d10,
            &owner.session,
            "POST",
            &format!("/api/workspaces/{ws}/envelopes"),
            &ws,
            Some(&json!({ "envelope": env })),
        );
        assert_eq!(posted.status, 200, "{}", posted.text());
    }
    let put11 = signed_request(
        port,
        &d10,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": dir11 })),
    );
    assert_eq!(put11.status, 200, "{}", put11.text());
    assert_eq!(put11.json()["rotationState"], "steady");
    assert_eq!(put11.json()["rotationCompleted"], true);
    let mut wks4 = wks3.clone();
    wks4.insert(4u64, wk4);
    let pkg5 =
        build_recovery_package_for_epochs(&ws, 5, &d10.device_id, &d10.sig_secret, &wks4, &codes)
            .unwrap();
    let put_pkg5 = signed_request(
        port,
        &d10,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/recovery-package"),
        &ws,
        Some(&json!({ "package": pkg5 })),
    );
    assert_eq!(put_pkg5.status, 200, "{}", put_pkg5.text());
    assert_eq!(put_pkg5.json()["recoveryVersion"], 5);

    // 恢复后：d10 拿到 epochs 1..4 信封，能用保留密钥解密历史对象；旧设备 d1 被拒。
    let d10_envs = signed_request(
        port,
        &d10,
        &owner.session,
        "GET",
        &format!("/api/workspaces/{ws}/envelopes/mine"),
        &ws,
        None,
    );
    assert_eq!(d10_envs.status, 200, "{}", d10_envs.text());
    assert_eq!(envelope_epochs(&d10_envs), vec![1, 2, 3, 4]);
    let obj_get = get_object_raw(port, &d10, &owner.session, &ws, "version/gov-epoch1");
    assert_eq!(obj_get.status, 200, "{}", obj_get.text());
    let (_, opened) = open_workspace_object(&wk1, &obj_get.body, &ws, Some(1)).unwrap();
    assert_eq!(opened, obj_plaintext);
    let old_device = signed_request(
        port,
        &d1,
        &owner.session,
        "GET",
        &format!("/api/workspaces/{ws}/envelopes/mine"),
        &ws,
        None,
    );
    assert_error(&old_device, 403, "workspace.device-revoked");

    // 审计与日志脱敏扫描：不含恢复码/保管人码/WK/设备私钥/对象明文。
    let audit_rows = db_client
        .query(
            "SELECT action, COALESCE(detail::text, '') FROM hivepost_platform.audit_events
             WHERE workspace_id = $1 ORDER BY id",
            &[&ws],
        )
        .await
        .unwrap();
    let actions: Vec<String> = audit_rows.iter().map(|row| row.get(0)).collect();
    for expected in [
        "workspace.invitation.created",
        "workspace.member.joined",
        "workspace.key-envelope.created",
        "workspace.recovery.claim-accepted",
        "workspace.recovery-package.updated",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "缺少审计动作 {expected}：{actions:?}"
        );
    }
    let audit_text: String = audit_rows
        .iter()
        .map(|row| row.get::<_, String>(1))
        .collect::<Vec<_>>()
        .join("\n");
    let secrets = [
        recovery_code.as_str(),
        keeper_code.as_str(),
        wk1_hex.as_str(),
        d1.sig_secret.as_str(),
        d10.sig_secret.as_str(),
        "GOVERNANCE_EPOCH1_SECRET_MARKER_5d2a",
    ];
    for secret in secrets {
        assert!(!audit_text.contains(secret), "审计泄露秘密：{secret}");
    }
    let server_logs = format!(
        "{}\n{}",
        fs::read_to_string(&server.stdout_log).unwrap_or_default(),
        fs::read_to_string(&server.stderr_log).unwrap_or_default()
    );
    for secret in secrets {
        assert!(
            !server_logs.contains(secret),
            "服务端日志泄露秘密：{secret}"
        );
    }
    let _ = (dir11.version, sha11.len());
}

fn run_ops(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_hivepost-server-ops"))
        .args(args)
        .output()
        .expect("运行 hivepost-server-ops");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_s3_platform_admin_plugins_permissions_audit_uninstall_and_ops_cli() {
    let Some(db) = test_database("s3_platform_plugins").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let db_client = connect(db.app_url()).await;
    let admin = setup_admin(port);
    let owner = create_account(port, &admin, "plg_owner", 0x31, &[(1, 0x21, 0x22)]);
    let d1 = owner.devices[0].clone();
    let (ws, _material) =
        create_and_initialize_workspace(port, &owner, &d1, "plg-ws", "插件治理工作区");

    // 非实例管理员不可访问平台插件管理面。
    let forbidden = session_json(
        port,
        &owner.session,
        "GET",
        "/api/platform/admin/plugins",
        None,
    );
    assert_error(&forbidden, 403, "auth.forbidden");
    let forbidden_install = session_json(
        port,
        &owner.session,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&json!({ "sourceId": "notes" })),
    );
    assert_error(&forbidden_install, 403, "auth.forbidden");

    let listed = session_json(port, &admin, "GET", "/api/platform/admin/plugins", None);
    assert_eq!(listed.status, 200, "{}", listed.text());
    assert!(listed.json()["plugins"].is_array());

    let installed = session_json(
        port,
        &admin,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&json!({ "sourceId": "notes" })),
    );
    assert_eq!(installed.status, 200, "安装插件失败：{}", installed.text());
    assert_eq!(installed.json()["pluginId"], "notes");
    let notes_entry = |resp: &Resp| -> Value {
        resp.json()["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["manifest"]["id"] == "notes")
            .cloned()
            .expect("列表缺少 notes")
    };
    assert_eq!(notes_entry(&installed)["enabled"], false);

    let enabled = session_json(
        port,
        &admin,
        "POST",
        "/api/platform/admin/plugins/notes/enable",
        Some(&json!({})),
    );
    assert_eq!(enabled.status, 200, "{}", enabled.text());
    assert_eq!(notes_entry(&enabled)["enabled"], true);

    let granted = session_json(
        port,
        &admin,
        "POST",
        "/api/platform/admin/plugins/notes/permissions/read-local/grant",
        Some(&json!({ "tier": "permanent" })),
    );
    assert_eq!(granted.status, 200, "{}", granted.text());
    let granted_entry = notes_entry(&granted);
    assert!(granted_entry["grantedPermissions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|perm| perm == "read-local"));
    let bad_tier = session_json(
        port,
        &admin,
        "POST",
        "/api/platform/admin/plugins/notes/permissions/read-local/grant",
        Some(&json!({ "tier": "forever" })),
    );
    assert_error(&bad_tier, 400, "plugin.shape");
    let denied = session_json(
        port,
        &admin,
        "POST",
        "/api/platform/admin/plugins/notes/permissions/read-local/deny",
        Some(&json!({})),
    );
    assert_eq!(denied.status, 200, "{}", denied.text());
    assert!(notes_entry(&denied)["deniedPermissions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|perm| perm == "read-local"));
    let revoked = session_json(
        port,
        &admin,
        "POST",
        "/api/platform/admin/plugins/notes/permissions/read-local/revoke",
        Some(&json!({})),
    );
    assert_eq!(revoked.status, 200, "{}", revoked.text());
    assert!(!notes_entry(&revoked)["grantedPermissions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|perm| perm == "read-local"));
    // 重新授予实例级权限供工作区运行使用。
    let regranted = session_json(
        port,
        &admin,
        "POST",
        "/api/platform/admin/plugins/notes/permissions/read-local/grant",
        Some(&json!({})),
    );
    assert_eq!(regranted.status, 200, "{}", regranted.text());

    // 工作区启用插件 + 授权 read-local；Editor+ 可运行 app。
    let ws_put = signed_request(
        port,
        &d1,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/plugins/notes"),
        &ws,
        Some(&json!({ "enabled": true, "grantedPermissions": ["read-local"] })),
    );
    assert_eq!(ws_put.status, 200, "{}", ws_put.text());
    let run_input = "S3B_PLUGIN_RUN_INPUT_9f3c";
    let run = signed_request(
        port,
        &d1,
        &owner.session,
        "POST",
        &format!("/api/workspaces/{ws}/plugins/notes/app/run"),
        &ws,
        Some(&json!({ "input": run_input })),
    );
    assert_eq!(run.status, 200, "运行插件 app 失败：{}", run.text());
    let run_json = run.json();
    assert_eq!(run_json["result"]["pluginId"], "notes");
    assert_eq!(
        run_json["result"]["output"]["digest"],
        sha256_hex(run_input.as_bytes())
    );
    let rows_before: i64 = db_client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.workspace_plugins
             WHERE plugin_id = 'notes' AND workspace_id = $1",
            &[&ws],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows_before, 1);

    // 卸载：清理工作区插件行 + 写审计。
    let uninstalled = session_json(
        port,
        &admin,
        "POST",
        "/api/platform/admin/plugins/notes/uninstall",
        Some(&json!({})),
    );
    assert_eq!(uninstalled.status, 200, "{}", uninstalled.text());
    let rows_after: i64 = db_client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.workspace_plugins
             WHERE plugin_id = 'notes'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows_after, 0, "卸载应清理工作区插件授权行");

    // 审计：instance 作用域 account actor，动作齐全且无秘密/输入明文。
    let audit_rows = db_client
        .query(
            "SELECT actor_type, actor_id, action, outcome, target_id, COALESCE(detail::text, '')
             FROM hivepost_platform.audit_events
             WHERE scope = 'instance' AND target_type = 'plugin' ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    let admin_id = admin.account_id.clone();
    let mut actions: Vec<String> = Vec::new();
    for row in &audit_rows {
        let actor_type: String = row.get(0);
        let actor_id: Option<String> = row.get(1);
        let action: String = row.get(2);
        let outcome: String = row.get(3);
        let target: Option<String> = row.get(4);
        let detail: String = row.get(5);
        assert_eq!(actor_type, "account", "HTTP 管理面审计 actor_type");
        assert_eq!(actor_id.as_deref(), Some(admin_id.as_str()));
        assert_eq!(outcome, "success");
        assert_eq!(target.as_deref(), Some("notes"));
        assert!(!detail.contains(run_input), "审计泄露插件输入");
        actions.push(action);
    }
    for expected in [
        "plugin.install",
        "plugin.enable",
        "plugin.permission.grant",
        "plugin.permission.deny",
        "plugin.permission.revoke",
        "plugin.uninstall",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "缺少实例审计动作 {expected}：{actions:?}"
        );
    }

    // ops CLI（actor_type='service'，独立 data_dir）。
    let ops_data = tmp.path().join("ops-data");
    fs::create_dir_all(&ops_data).unwrap();
    let seed = seed_sources();
    let registry = publisher_registry_fixture();
    let seed_str = seed.to_str().unwrap();
    let registry_str = registry.to_str().unwrap();
    let data_str = ops_data.to_str().unwrap();
    let db_url = db.app_url();
    let (code, stdout, stderr) = run_ops(&[
        "plugin-list",
        "--data-dir",
        data_str,
        "--plugins-dir",
        seed_str,
        "--publisher-registry",
        registry_str,
    ]);
    assert_eq!(code, 0, "plugin-list 失败：{stderr}");
    let listed: Value = serde_json::from_str(&stdout).unwrap();
    assert!(listed["plugins"].is_array());

    let (code, stdout, stderr) = run_ops(&[
        "plugin-install",
        "--source-id",
        "notes",
        "--data-dir",
        data_str,
        "--plugins-dir",
        seed_str,
        "--publisher-registry",
        registry_str,
        "--database-url",
        db_url,
    ]);
    assert_eq!(code, 0, "plugin-install 失败：{stderr}");
    let installed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(installed["pluginId"], "notes");

    let (code, _stdout, stderr) = run_ops(&[
        "plugin-enable",
        "--plugin",
        "notes",
        "--data-dir",
        data_str,
        "--plugins-dir",
        seed_str,
        "--publisher-registry",
        registry_str,
        "--database-url",
        db_url,
    ]);
    assert_eq!(code, 0, "plugin-enable 失败：{stderr}");
    let (code, _stdout, stderr) = run_ops(&[
        "plugin-grant",
        "--plugin",
        "notes",
        "--permission",
        "read-local",
        "--tier",
        "permanent",
        "--data-dir",
        data_str,
        "--plugins-dir",
        seed_str,
        "--publisher-registry",
        registry_str,
        "--database-url",
        db_url,
    ]);
    assert_eq!(code, 0, "plugin-grant 失败：{stderr}");
    let (code, _stdout, stderr) = run_ops(&[
        "plugin-disable",
        "--plugin",
        "notes",
        "--data-dir",
        data_str,
        "--plugins-dir",
        seed_str,
        "--publisher-registry",
        registry_str,
        "--database-url",
        db_url,
    ]);
    assert_eq!(code, 0, "plugin-disable 失败：{stderr}");
    let (code, _stdout, stderr) = run_ops(&[
        "plugin-revoke",
        "--plugin",
        "notes",
        "--permission",
        "read-local",
        "--data-dir",
        data_str,
        "--plugins-dir",
        seed_str,
        "--publisher-registry",
        registry_str,
        "--database-url",
        db_url,
    ]);
    assert_eq!(code, 0, "plugin-revoke 失败：{stderr}");
    let (code, _stdout, stderr) = run_ops(&[
        "plugin-deny",
        "--plugin",
        "notes",
        "--permission",
        "read-local",
        "--data-dir",
        data_str,
        "--plugins-dir",
        seed_str,
        "--publisher-registry",
        registry_str,
        "--database-url",
        db_url,
    ]);
    assert_eq!(code, 0, "plugin-deny 失败：{stderr}");
    let (code, _stdout, stderr) = run_ops(&[
        "plugin-uninstall",
        "--plugin",
        "notes",
        "--data-dir",
        data_str,
        "--plugins-dir",
        seed_str,
        "--publisher-registry",
        registry_str,
        "--database-url",
        db_url,
    ]);
    assert_eq!(code, 0, "plugin-uninstall 失败：{stderr}");

    let service_rows = db_client
        .query(
            "SELECT action, actor_type, actor_id, target_id FROM hivepost_platform.audit_events
             WHERE scope = 'instance' AND actor_type = 'service' AND target_type = 'plugin'
             ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    let service_actions: Vec<String> = service_rows.iter().map(|row| row.get(0)).collect();
    for expected in [
        "plugin.install",
        "plugin.enable",
        "plugin.permission.grant",
        "plugin.disable",
        "plugin.permission.revoke",
        "plugin.permission.deny",
        "plugin.uninstall",
    ] {
        assert!(
            service_actions.iter().any(|action| action == expected),
            "ops CLI 缺少 service 审计动作 {expected}：{service_actions:?}"
        );
    }
    for row in &service_rows {
        let actor_id: Option<String> = row.get(2);
        assert!(actor_id.is_none(), "service 审计不应绑定账号 id");
        assert_eq!(row.get::<_, Option<String>>(3).as_deref(), Some("notes"));
    }
}
