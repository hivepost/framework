//! S3-A Web 写入基础：真实 PG + 真实 `hivepost-server` 进程 + HTTP 集成测试。
//! 覆盖共享工作区初始化纯流程（`build_workspace_init_material`）经 HTTP 初始化、
//! 对象 `DELETE` 逻辑墓碑/幂等/角色/轮换 pending/配额/跨工作区隔离/审计与秘密脱敏。
//! 仅合成数据。

mod support;

use hivepost_core::workspace_vault::*;
use serde_json::{json, Value};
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
const OBJECT_PLAINTEXT: &str = "S3A_DELETE_TEST_PLAINTEXT_5c1e";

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
    data_dir: PathBuf,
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
        data_dir,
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
    kex_secret: String,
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
        kex_secret,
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

fn delete_object_raw(
    port: u16,
    device: &Device,
    session: &Session,
    workspace_id: &str,
    object_key: &str,
) -> Resp {
    let path = format!("/api/workspaces/{workspace_id}/objects/{object_key}");
    let headers = signed_headers(device, session, "DELETE", &path, workspace_id, &[], true);
    http(port, "DELETE", &path, &headers, None)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_s3_object_delete_soft_delete_roles_idempotency_conflict_quota_and_audit() {
    let Some(db) = test_database("s3_web_write_delete").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let db_client = connect(db.app_url()).await;
    let admin = setup_admin(port);
    let owner = create_account(port, &admin, "s3_owner", 0x11, &[(1, 0x21, 0x31)]);
    let editor = create_account(port, &admin, "s3_editor", 0x12, &[(2, 0x22, 0x32)]);
    let viewer = create_account(port, &admin, "s3_viewer", 0x13, &[(3, 0x23, 0x33)]);
    let owner_dev = owner.devices[0].clone();
    let editor_dev = editor.devices[0].clone();
    let viewer_dev = viewer.devices[0].clone();

    // 1) 共享纯流程层生成初始化材料 → HTTP 初始化成功。
    let (ws, material) = create_and_initialize_workspace(
        port,
        &owner,
        &owner_dev,
        "s3-write-delete",
        "S3 写入删除测试",
    );
    let wk = material.wk;
    let v1_sha = material.directory_sha256.clone();

    // 2) 加入 Editor/Viewer 成员并提交目录 v2（Owner 设备签名）。
    insert_membership(
        &db_client,
        &ws,
        &editor.account_id,
        "workspace_editor",
        &owner.account_id,
    )
    .await;
    insert_membership(
        &db_client,
        &ws,
        &viewer.account_id,
        "workspace_viewer",
        &owner.account_id,
    )
    .await;
    let v2 = build_directory(
        &ws,
        2,
        Some(v1_sha),
        1,
        "steady",
        None,
        vec![
            directory_member(&owner, "workspace_owner"),
            directory_member(&editor, "workspace_editor"),
            directory_member(&viewer, "workspace_viewer"),
        ],
        &owner_dev.device_id,
        &owner_dev.sig_secret,
    );
    let submit = signed_request(
        port,
        &owner_dev,
        &owner.session,
        "PUT",
        &format!("/api/workspaces/{ws}/directory"),
        &ws,
        Some(&json!({ "directory": v2 })),
    );
    assert_eq!(submit.status, 200, "提交目录 v2 失败：{}", submit.text());

    // 3) 写入对象，再验证删除权限/签名/幂等/软删语义。
    let container = make_object(
        &ws,
        "version/delete-me",
        "version_body",
        1,
        &wk,
        OBJECT_PLAINTEXT.as_bytes(),
        0x41,
    );
    let put = put_object_raw(
        port,
        &owner_dev,
        &owner.session,
        &ws,
        "version/delete-me",
        &container,
    );
    assert_eq!(put.status, 200, "写入对象失败：{}", put.text());

    // 缺少设备签名：401 workspace.request，不删除。
    let path = format!("/api/workspaces/{ws}/objects/version/delete-me");
    let unsigned = http(
        port,
        "DELETE",
        &path,
        &[
            ("Cookie".to_string(), owner.session.cookie.clone()),
            ("X-Hivepost-CSRF".to_string(), owner.session.csrf.clone()),
        ],
        None,
    );
    assert_error(&unsigned, 401, "workspace.request");

    // Viewer 删除：403 workspace.forbidden。
    let viewer_delete =
        delete_object_raw(port, &viewer_dev, &viewer.session, &ws, "version/delete-me");
    assert_error(&viewer_delete, 403, "workspace.forbidden");

    // 不存在的键：404 workspace.object。
    let missing = delete_object_raw(
        port,
        &editor_dev,
        &editor.session,
        &ws,
        "version/does-not-exist",
    );
    assert_error(&missing, 404, "workspace.object");

    // Editor 删除成功：200，alreadyDeleted=false。
    let deleted = delete_object_raw(port, &editor_dev, &editor.session, &ws, "version/delete-me");
    assert_eq!(deleted.status, 200, "删除对象失败：{}", deleted.text());
    let deleted_json = deleted.json();
    assert_eq!(deleted_json["workspaceId"], ws.as_str());
    assert_eq!(deleted_json["objectKey"], "version/delete-me");
    assert_eq!(deleted_json["alreadyDeleted"], false);
    let deleted_at_ms = deleted_json["deletedAtMs"].as_i64().unwrap();
    assert!(deleted_at_ms > 0);

    // 幂等重试：同一 deletedAtMs，alreadyDeleted=true。
    let again = delete_object_raw(port, &editor_dev, &editor.session, &ws, "version/delete-me");
    assert_eq!(again.status, 200, "重复删除失败：{}", again.text());
    assert_eq!(again.json()["alreadyDeleted"], true);
    assert_eq!(again.json()["deletedAtMs"].as_i64(), Some(deleted_at_ms));

    // GET/list 排除已删对象。
    let get_deleted = get_object_raw(port, &owner_dev, &owner.session, &ws, "version/delete-me");
    assert_error(&get_deleted, 404, "workspace.object");
    let listed = session_json(
        port,
        &owner.session,
        "GET",
        &format!("/api/workspaces/{ws}/objects"),
        None,
    );
    assert_eq!(listed.status, 200, "{}", listed.text());
    assert!(listed.json()["objects"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["objectKey"] != "version/delete-me"));

    // 已删键不可重建：PUT 同 key 返回 409 workspace.object-conflict。
    let recreate = put_object_raw(
        port,
        &owner_dev,
        &owner.session,
        &ws,
        "version/delete-me",
        &container,
    );
    assert_error(&recreate, 409, "workspace.object-conflict");

    // 密文字节仍保留（软删不物理删 blob/索引行）。
    let stored = db_client
        .query_one(
            "SELECT (EXTRACT(EPOCH FROM deleted_at) * 1000)::bigint, cipher_sha256, byte_size
             FROM hivepost_platform.workspace_objects
             WHERE workspace_id = $1 AND object_key = 'version/delete-me'",
            &[&ws],
        )
        .await
        .unwrap();
    assert_eq!(stored.get::<_, i64>(0), deleted_at_ms);
    let stored_sha: String = stored.get(1);
    let blob_path = server
        .data_dir
        .join("workspaces")
        .join(&ws)
        .join("objects")
        .join(&stored_sha[..2])
        .join(format!("{stored_sha}.blob"));
    assert!(blob_path.exists(), "软删后密文 blob 应保留至 purge");

    // 4) 轮换 pending 时拒绝删除（409 workspace.rotation-pending）。
    let container2 = make_object(
        &ws,
        "version/pending",
        "version_body",
        1,
        &wk,
        b"pending-delete",
        0x42,
    );
    let put2 = put_object_raw(
        port,
        &owner_dev,
        &owner.session,
        &ws,
        "version/pending",
        &container2,
    );
    assert_eq!(put2.status, 200, "{}", put2.text());
    db_client
        .execute(
            "UPDATE hivepost_platform.workspaces SET rotation_state = 'pending' WHERE id = $1",
            &[&ws],
        )
        .await
        .unwrap();
    let pending_delete =
        delete_object_raw(port, &owner_dev, &owner.session, &ws, "version/pending");
    assert_error(&pending_delete, 409, "workspace.rotation-pending");
    db_client
        .execute(
            "UPDATE hivepost_platform.workspaces SET rotation_state = 'steady' WHERE id = $1",
            &[&ws],
        )
        .await
        .unwrap();

    // 5) 配额：对象数达上限时 PUT 413 workspace.quota，但删除已有对象仍允许。
    db_client
        .execute(
            "UPDATE hivepost_platform.workspace_quotas SET max_objects = 1 WHERE workspace_id = $1",
            &[&ws],
        )
        .await
        .unwrap();
    let container3 = make_object(
        &ws,
        "record/over-quota",
        "record_meta",
        1,
        &wk,
        b"over-quota",
        0x43,
    );
    let over_quota = put_object_raw(
        port,
        &owner_dev,
        &owner.session,
        &ws,
        "record/over-quota",
        &container3,
    );
    assert_error(&over_quota, 413, "workspace.quota");
    let delete_over_quota =
        delete_object_raw(port, &owner_dev, &owner.session, &ws, "version/pending");
    assert_eq!(
        delete_over_quota.status,
        200,
        "配额满不应阻止删除：{}",
        delete_over_quota.text()
    );

    // 6) 跨工作区隔离：工作区 B 删除同名键不会命中工作区 A 的对象。
    let (ws_b, _material_b) = create_and_initialize_workspace(
        port,
        &owner,
        &owner_dev,
        "s3-write-other",
        "S3 其他工作区",
    );
    let container_b = make_object(
        &ws_b,
        "version/other",
        "version_body",
        1,
        &wk,
        b"other-workspace",
        0x44,
    );
    let _ = container_b;
    let cross = delete_object_raw(port, &owner_dev, &owner.session, &ws_b, "version/delete-me");
    assert_error(&cross, 404, "workspace.object");
    let still_deleted = db_client
        .query_one(
            "SELECT deleted_at IS NOT NULL FROM hivepost_platform.workspace_objects
             WHERE workspace_id = $1 AND object_key = 'version/delete-me'",
            &[&ws],
        )
        .await
        .unwrap();
    assert!(still_deleted.get::<_, bool>(0));

    // 7) 审计：workspace.object.deleted 记录且 detail 不含明文/密钥/恢复码。
    let audit_rows = db_client
        .query(
            "SELECT action, outcome, COALESCE(detail::text, '')
             FROM hivepost_platform.audit_events
             WHERE workspace_id = $1 ORDER BY id",
            &[&ws],
        )
        .await
        .unwrap();
    let deleted_audits: Vec<(String, String)> = audit_rows
        .iter()
        .filter(|row| {
            row.get::<_, String>(0) == "workspace.object.deleted"
                && row.get::<_, String>(1) == "success"
        })
        .map(|row| (row.get::<_, String>(1), row.get::<_, String>(2)))
        .collect();
    assert_eq!(
        deleted_audits.len(),
        2,
        "仅实际删除写成功审计：{deleted_audits:?}"
    );
    for (outcome, detail) in &deleted_audits {
        assert_eq!(outcome, "success");
        assert!(detail.contains("alreadyDeleted"));
    }
    let recovery_codes = &material.recovery_codes;
    let secrets = [
        OBJECT_PLAINTEXT,
        &hex::encode(wk),
        &recovery_codes.recovery_code,
        &recovery_codes.keeper_code,
        &owner_dev.sig_secret,
        &owner_dev.kex_secret,
        &editor_dev.sig_secret,
    ];
    let audit_text = audit_rows
        .iter()
        .map(|row| {
            format!(
                "{}|{}|{}",
                row.get::<_, String>(0),
                row.get::<_, String>(1),
                row.get::<_, String>(2)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    for secret in secrets {
        assert!(
            !audit_text.contains(secret),
            "审计记录泄露敏感内容：{secret}"
        );
    }
    // 服务端日志不含明文/WK/恢复码/口令。
    let logs = format!(
        "{}{}",
        fs::read_to_string(&server.stdout_log).unwrap_or_default(),
        fs::read_to_string(&server.stderr_log).unwrap_or_default()
    );
    for secret in [
        OBJECT_PLAINTEXT,
        &hex::encode(wk),
        &recovery_codes.recovery_code,
        &recovery_codes.keeper_code,
        ACCOUNT_PASSWORD,
        ADMIN_PASSWORD,
    ] {
        assert!(!logs.contains(secret), "服务端日志泄露敏感内容：{secret}");
    }
}
