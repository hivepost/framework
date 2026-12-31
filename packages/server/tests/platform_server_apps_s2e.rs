//! S2-E 备份 v3 非空应用数据闭包 / 离线校验 / 整实例恢复 / 单工作区恢复 / 到期 purge
//! 真实 PG + CLI 端到端测试（ADR 0109 §8、§10）。
//! 夹具签名仅使用仓库种子发布者密钥/注册表（仅测试，非生产信任根）。

mod support;

use hivepost_core::workspace_vault::{
    seal_workspace_key_envelope_with_material, seal_workspace_object_with_material,
    seal_workspace_recovery_package, AccountRoot, DeviceCredential, DeviceCredentialParams,
    DeviceKeys, DirectoryDevice, DirectoryMember, EnvelopeSealInput, EnvelopeSealMaterial,
    RecoverySealMaterial, RecoverySharePlan, WorkspaceDirectory, WorkspaceKeyEnvelope,
    WorkspaceKeyringEntry, WorkspaceRecoveryPackage, FACTOR_KEEPER, FACTOR_RECOVERY, SCHEMA_V1,
    WORKSPACE_DIRECTORY_FORMAT,
};
use hivepost_server::first_party_apps::builtin_registry;
use hivepost_server::platform::apps::lifecycle::{set_workspace_app, WorkspaceAppUpdate};
use hivepost_server::platform::apps::verify_app_package;
use hivepost_server::platform::config::DatabaseConfig;
use hivepost_server::platform::db::{begin_scoped_tx, DbScope, PlatformDb};
use hivepost_server::platform::workspace_e2ee::*;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use support::apps::{repo_root as support_repo_root, seed_registry, write_ref_catalog_package};
use support::pg::TestDatabase;
use tempfile::{tempdir, TempDir};
use tokio_postgres::{Client, NoTls};

const APP_ID: &str = "app-ref-catalog";
const ADMIN_USERNAME: &str = "s2e_admin";
const ADMIN_PASSWORD: &str = "S2eAdminPass123!";
const VAULT_PASSWORD: &str = "S2eVaultPass-1234";
const WS_DEFAULT: &str = "ws_default";
const ALPHA: &str = "ws_s2e_alpha";
const BETA: &str = "ws_s2e_beta";
const APP_TITLE_MARKER: &str = "S2E_APP_TITLE_MARKER_4f8c";
const APP_BODY_MARKER: &str = "S2E_APP_BODY_SECRET_MARKER_91b2";
const ALPHA_TITLE_MARKER: &str = "S2E_ALPHA_ENTRY_MARKER_6a1c";
const BETA_TITLE_MARKER: &str = "S2E_BETA_ENTRY_MARKER_2d7e";
const WK_ALPHA: [u8; 32] = [0x61; 32];
const WK_BETA: [u8; 32] = [0x72; 32];
const RECOVERY_CODE: &str = "A1B2-C3D4-E5F6-G7H8-J9K0-M2N3";
const KEEPER_CODE: &str = "P4Q5-R6S7-T8V9-W0X1-Y2Z3-A4B5";

// ───────────────────────── 基础工具 ─────────────────────────

fn repo_root() -> PathBuf {
    support_repo_root()
}

fn seed_registry_path() -> PathBuf {
    repo_root()
        .join("packages")
        .join("core")
        .join("fixtures")
        .join("publisher-registry.json")
}

fn seed_sources() -> PathBuf {
    repo_root().join("packages").join("core").join("plugins")
}

async fn test_database(name: &str) -> Option<TestDatabase> {
    match TestDatabase::create().await {
        Ok(Some(db)) => Some(db),
        Ok(None) => {
            eprintln!("跳过 {name}：未配置 PostgreSQL 测试环境");
            None
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    }
}

async fn connect(url: &str) -> Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

fn run_ops(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_hivepost-server-ops"))
        .args(args)
        .output()
        .expect("run hivepost-server-ops");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn ops_ok(args: &[&str]) -> Value {
    let (ok, stdout, stderr) = run_ops(args);
    assert!(ok, "ops 失败：{stderr}\n{stdout}");
    serde_json::from_str(&stdout).unwrap()
}

fn ops_err(args: &[&str], code: &str) -> String {
    let (ok, stdout, stderr) = run_ops(args);
    assert!(!ok, "预期 ops 失败 {code}，实际成功：{stdout}");
    assert!(
        stderr.contains(code),
        "预期错误码 {code}，实际 stderr：{stderr}"
    );
    stderr
}

fn dir_contains_bytes(root: &Path, needle: &[u8]) -> bool {
    if !root.is_dir() {
        return false;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = fs::read(&path) {
                if bytes.windows(needle.len()).any(|window| window == needle) {
                    return true;
                }
            }
        }
    }
    false
}

fn copy_dir_all(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn read_file_strings(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = fs::read(&path) {
                out.push(String::from_utf8_lossy(&bytes).to_string());
            }
        }
    }
    out
}

// ───────────────────────── HTTP/服务端辅助 ─────────────────────────

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

struct ServerGuard {
    child: Child,
    port: u16,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_server(db: &TestDatabase, data_dir: &Path) -> ServerGuard {
    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--plugins-dir")
        .arg(seed_sources())
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env("HIVEPOST_DATABASE_URL", db.app_url())
        .env("HIVEPOST_LOG_LEVEL", "info")
        .env("HIVEPOST_PUBLISHER_REGISTRY", seed_registry_path())
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_COOKIE_SECURE")
        .env_remove("HIVEPOST_SYNC_RELAY")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hivepost-server");
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "hivepost-server 未在 25s 内启动");
        std::thread::sleep(Duration::from_millis(50));
    }
    ServerGuard { child, port }
}

#[derive(Debug)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("响应不是 JSON：{}", self.text()))
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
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
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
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
        "installProfile": "blank",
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

async fn seed_legacy_ws_default_for_admin(db: &TestDatabase, account_id: &str) {
    let mut client = connect(db.app_url()).await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
        .await
        .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspaces (id, slug, name, status) \
         VALUES ('ws_default', 'default', '默认工作区', 'active') ON CONFLICT (id) DO NOTHING",
        &[],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspace_memberships (workspace_id, account_id, role_id, granted_by) \
         VALUES ('ws_default', $1, 'workspace_owner', $1) ON CONFLICT (workspace_id, account_id) DO NOTHING",
        &[&account_id],
    )
    .await
    .unwrap();
    tx.execute(
        "UPDATE hivepost_platform.sessions SET workspace_id = 'ws_default' WHERE account_id = $1",
        &[&account_id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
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

fn request_with_session(
    port: u16,
    session: &Session,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Resp {
    let payload = body.map(json_bytes);
    let mut headers = vec![
        ("Cookie".to_string(), session.cookie.clone()),
        ("X-Hivepost-CSRF".to_string(), session.csrf.clone()),
    ];
    if method == "GET" {
        headers.retain(|(key, _)| key != "X-Hivepost-CSRF");
    }
    http(port, method, path, &headers, payload.as_deref())
}

async fn create_vault_and_admin(
    db: &TestDatabase,
    data_dir: &Path,
) -> (TempDir, String, Option<(String, Vec<String>)>) {
    let vault_root = tempdir().unwrap();
    let server = spawn_server(db, data_dir);
    let admin = setup_admin(server.port);
    let totp = support::auth::snapshot_totp(server.port, ADMIN_USERNAME);
    seed_legacy_ws_default_for_admin(db, &admin.account_id).await;
    let resp = request_with_session(
        server.port,
        &admin,
        "POST",
        "/api/vault/create",
        Some(&json!({"password": VAULT_PASSWORD})),
    );
    assert_eq!(resp.status, 200, "vault create 失败：{}", resp.text());
    drop(server);
    let account_id = admin.account_id;
    // vault_root 仅保持临时目录所有权以便调用方显式 drop（本函数内 server 必须已释放）
    (vault_root, account_id, totp)
}

async fn install_app_cli(db: &TestDatabase, data_dir: &Path, package_dir: &Path) {
    let registry_path = seed_registry_path();
    let args = [
        "app-install",
        "--package-dir",
        package_dir.to_str().unwrap(),
        "--publisher-registry",
        registry_path.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--database-url",
        db.app_url(),
    ];
    let (ok, stdout, stderr) = run_ops(&args);
    assert!(ok, "app-install 失败：{stderr}\n{stdout}");
}

async fn enable_app(db: &TestDatabase, workspace_id: &str, account_id: &str) {
    let mut client = connect(db.app_url()).await;
    let runtime = builtin_registry();
    let registry_path = seed_registry_path();
    let update = WorkspaceAppUpdate {
        enabled: true,
        consent: Some(true),
        granted_capabilities: Some(vec!["db.query".to_string()]),
        granted_data_domains: Some(vec!["app-data".to_string()]),
    };
    set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        workspace_id,
        APP_ID,
        account_id,
        "req-s2e-enable",
        &update,
    )
    .await
    .unwrap();
}

async fn seed_catalog_entry(
    db: &TestDatabase,
    workspace_id: &str,
    account_id: &str,
    title: &str,
    body: &str,
) {
    let mut client = connect(db.app_url()).await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .unwrap();
    let entry_id = format!(
        "ent_{}",
        &hivepost_server::platform::apps::package::sha256_hex_bytes(title.as_bytes())[..16]
    );
    tx.execute(
        "INSERT INTO hivepost_app_ref_catalog.categories \
         (workspace_id, id, name, created_by) VALUES ($1, 'cat_00000000000000bb', $2, $3) \
         ON CONFLICT (workspace_id, id) DO NOTHING",
        &[&workspace_id, &format!("分类-{workspace_id}"), &account_id],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO hivepost_app_ref_catalog.entries \
         (workspace_id, id, category_id, title, body, status, created_by, updated_by) \
         VALUES ($1, $2, 'cat_00000000000000bb', $3, $4, 'published', $5, $5)",
        &[&workspace_id, &entry_id, &title, &body, &account_id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn seed_workspace_member(
    client: &mut Client,
    workspace_id: &str,
    account_id: &str,
    role_id: &str,
) {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspaces (id, slug, name) \
         VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING",
        &[
            &workspace_id,
            &workspace_id.replace('_', "-"),
            &workspace_id,
        ],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspace_memberships \
         (workspace_id, account_id, role_id, granted_by) VALUES ($1, $2, $3, $2) \
         ON CONFLICT (workspace_id, account_id) DO UPDATE SET role_id = EXCLUDED.role_id, \
          status = 'active', removed_at = NULL, updated_at = now()",
        &[&workspace_id, &account_id, &role_id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn app_counts_scoped(db_url: &str, workspace_id: &str) -> (i64, i64) {
    let mut client = connect(db_url).await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .unwrap();
    let row = tx
        .query_one(
            "SELECT (SELECT count(*)::bigint FROM hivepost_app_ref_catalog.entries WHERE workspace_id = $1), \
                    (SELECT count(*)::bigint FROM hivepost_app_ref_catalog.categories WHERE workspace_id = $1)",
            &[&workspace_id],
        )
        .await
        .unwrap();
    let counts = (row.get(0), row.get(1));
    tx.commit().await.unwrap();
    counts
}

async fn assert_app_rls_enforced(db_url: &str, expected_workspace: &str, expected_entries: i64) {
    // 无 scope：应用表 SELECT 0 行
    let mut client = connect(db_url).await;
    let unscoped = client
        .query_one(
            "SELECT (SELECT count(*)::bigint FROM hivepost_app_ref_catalog.entries), \
                    (SELECT count(*)::bigint FROM hivepost_app_ref_catalog.categories)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(unscoped.get::<_, i64>(0), 0);
    assert_eq!(unscoped.get::<_, i64>(1), 0);
    // 指定工作区 scope 可读；其他工作区 scope 不可读
    let counts = app_counts_scoped(db_url, expected_workspace).await;
    assert_eq!(counts.0, expected_entries, "目标工作区应读取应用数据");
    let other = app_counts_scoped(db_url, "ws_s2e_not_member").await;
    assert_eq!(other, (0, 0));
    // ENABLE + FORCE RLS + 策略存在
    for table in ["entries", "categories"] {
        let row = client
            .query_one(
                "SELECT c.relrowsecurity, c.relforcerowsecurity, \
                        (SELECT count(*)::bigint FROM pg_policy p WHERE p.polrelid = c.oid \
                         AND p.polname = $1) \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = 'hivepost_app_ref_catalog' AND c.relname = $2",
                &[&format!("{table}_workspace_scope"), &table],
            )
            .await
            .unwrap();
        assert!(row.get::<_, bool>(0));
        assert!(row.get::<_, bool>(1));
        assert_eq!(row.get::<_, i64>(2), 1);
    }
    // 显式插入越界工作区被 RLS 拒绝（42501）
    let tx = begin_scoped_tx(
        &mut client,
        &DbScope::Workspace(expected_workspace.to_string()),
    )
    .await
    .unwrap();
    let denied = tx
        .execute(
            "INSERT INTO hivepost_app_ref_catalog.categories \
             (workspace_id, id, name, created_by) \
             VALUES ('ws_s2e_other', 'cat_ffffffffffffffff', '越界', 'acc')",
            &[],
        )
        .await
        .unwrap_err();
    assert!(denied
        .as_db_error()
        .is_some_and(|db| db.code().code() == "42501"));
    tx.rollback().await.unwrap();
}

// ───────────────────────── E2EE 工作区准备（单工作区恢复/purge 夹具） ─────────────────────────

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn seed_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

#[derive(Clone)]
struct SourceAccount {
    account_id: String,
    device_id: String,
    sig_secret: String,
    sig_public: String,
    kex_public: String,
    credential: DeviceCredential,
}

async fn prepare_account(
    repo: &WorkspaceE2eeRepository,
    account_id: &str,
    device_num: u64,
    root_seed: u8,
    sig_seed: u8,
    kex_seed: u8,
) -> SourceAccount {
    let root_secret = seed_hex(root_seed);
    let root = AccountRoot::from_secret_hex(&root_secret).unwrap();
    repo.register_account_root(RegisterAccountRootRequest {
        account_id: account_id.to_string(),
        root_public_key: root.public_key_hex(),
        request_id: format!("req-root-{device_num}"),
    })
    .await
    .unwrap();
    let device_id = format!("dv_{:032x}", device_num);
    let sig_secret = seed_hex(sig_seed);
    let kex_secret = seed_hex(kex_seed);
    let keys = DeviceKeys::from_secret_hex(&sig_secret, &kex_secret).unwrap();
    let credential = root
        .issue_credential(&DeviceCredentialParams {
            account_id: account_id.to_string(),
            device_id: device_id.clone(),
            sig_public_key: keys.sig_public_key_hex(),
            kex_public_key: keys.kex_public_key_hex(),
            label: format!("s2e合成设备 {device_num}"),
            issued_at_ms: 1_760_000_000_000,
            expires_at_ms: None,
        })
        .unwrap();
    repo.register_device(RegisterDeviceRequest {
        actor_account_id: account_id.to_string(),
        credential: credential.clone(),
        request_id: format!("req-dev-{device_num}"),
    })
    .await
    .unwrap();
    SourceAccount {
        account_id: account_id.to_string(),
        device_id,
        sig_secret,
        sig_public: keys.sig_public_key_hex(),
        kex_public: keys.kex_public_key_hex(),
        credential,
    }
}

fn directory_member(account: &SourceAccount) -> DirectoryMember {
    DirectoryMember {
        member_id: account.account_id.clone(),
        account_id: account.account_id.clone(),
        role: "workspace_owner".to_string(),
        status: "active".to_string(),
        devices: vec![DirectoryDevice {
            device_id: account.device_id.clone(),
            sig_public_key: account.sig_public.clone(),
            kex_public_key: account.kex_public.clone(),
            credential_sha256: account.credential.credential_sha256().unwrap(),
        }],
    }
}

fn build_initial_directory(
    ws: &str,
    member: DirectoryMember,
    signer: &SourceAccount,
) -> WorkspaceDirectory {
    let mut directory = WorkspaceDirectory {
        format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: ws.to_string(),
        version: 1,
        previous_sha256: None,
        key_epoch: 1,
        rotation_state: "steady".to_string(),
        rotation: None,
        members: vec![member],
        issued_at_ms: 1_760_000_000_100,
        signer_device_id: signer.device_id.clone(),
        signature: String::new(),
    };
    directory.sign(&signer.sig_secret).unwrap();
    directory
}

fn make_envelope(
    ws: &str,
    account: &SourceAccount,
    wk: &[u8; 32],
    seed: u8,
) -> WorkspaceKeyEnvelope {
    let material = EnvelopeSealMaterial {
        envelope_id: format!("we_{}", format!("{seed:02x}").repeat(16)),
        ephemeral_secret_hex: format!("{:02x}", seed.wrapping_add(31)).repeat(32),
        nonce_hex: format!("{:02x}", seed.wrapping_add(47)).repeat(12),
    };
    seal_workspace_key_envelope_with_material(
        &EnvelopeSealInput {
            workspace_id: ws.to_string(),
            member_id: account.account_id.clone(),
            device_id: account.device_id.clone(),
            key_epoch: 1,
            recipient_kex_public_key_hex: account.kex_public.clone(),
            sender_device_id: account.device_id.clone(),
            created_at_ms: 1_760_000_000_300 + u64::from(seed),
        },
        wk,
        &account.sig_secret,
        &material,
    )
    .unwrap()
}

fn make_recovery_package(
    ws: &str,
    account: &SourceAccount,
    wk: &[u8; 32],
    seed: u8,
) -> WorkspaceRecoveryPackage {
    let entries = vec![WorkspaceKeyringEntry {
        key_epoch: 1,
        wk: hex::encode(wk),
    }];
    let plans = vec![
        RecoverySharePlan {
            factor: FACTOR_RECOVERY.to_string(),
            code: Some(RECOVERY_CODE.to_string()),
            hsm_public_key_hex: None,
        },
        RecoverySharePlan {
            factor: FACTOR_KEEPER.to_string(),
            code: Some(KEEPER_CODE.to_string()),
            hsm_public_key_hex: None,
        },
    ];
    let material = RecoverySealMaterial {
        kdf_salt_hex: format!("{:02x}", seed.wrapping_add(1)).repeat(16),
        nonce_hex: format!("{:02x}", seed.wrapping_add(2)).repeat(12),
        share_salts_hex: vec![
            format!("{:02x}", seed.wrapping_add(3)).repeat(16),
            format!("{:02x}", seed.wrapping_add(4)).repeat(16),
        ],
        share_nonces_hex: vec![
            format!("{:02x}", seed.wrapping_add(5)).repeat(12),
            format!("{:02x}", seed.wrapping_add(6)).repeat(12),
        ],
        hsm_ephemeral_secret_hex: None,
    };
    seal_workspace_recovery_package(
        ws,
        1,
        2,
        1_760_000_000_400,
        &account.device_id,
        &entries,
        &[0x44; 32],
        &plans,
        &account.sig_secret,
        Some(&material),
    )
    .unwrap()
}

async fn initialize_workspace(
    repo: &WorkspaceE2eeRepository,
    ws: &str,
    owner: &SourceAccount,
    wk: &[u8; 32],
    seed: u8,
) {
    repo.create_workspace_e2ee(CreateWorkspaceRequest {
        actor_account_id: owner.account_id.clone(),
        actor_device_id: owner.device_id.clone(),
        workspace_id: Some(ws.to_string()),
        slug: format!("slug-{ws}"),
        name: format!("s2e 合成工作区 {ws}"),
        request_id: format!("req-create-{ws}"),
    })
    .await
    .unwrap();
    let directory = build_initial_directory(ws, directory_member(owner), owner);
    let envelope = make_envelope(ws, owner, wk, seed);
    let recovery = make_recovery_package(ws, owner, wk, seed.wrapping_add(0x20));
    repo.initialize_workspace_e2ee(InitializeWorkspaceRequest {
        actor_account_id: owner.account_id.clone(),
        actor_device_id: owner.device_id.clone(),
        workspace_id: ws.to_string(),
        directory,
        envelope,
        recovery_package: recovery,
        request_id: format!("req-init-{ws}"),
    })
    .await
    .unwrap();
}

fn make_object(
    ws: &str,
    object_key: &str,
    wk: &[u8; 32],
    plaintext: &[u8],
    nonce_seed: u8,
) -> Vec<u8> {
    seal_workspace_object_with_material(
        wk,
        ws,
        object_key,
        "record_meta",
        1,
        1,
        plaintext,
        &format!("{nonce_seed:02x}").repeat(12),
    )
    .unwrap()
}

// ───────────────────────── SAP-10 整实例备份/校验/恢复 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_10_full_backup_v3_apps_verify_tamper_restore_rls_and_secret_scan() {
    let Some(db) = test_database("sap_10_full_backup").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("source-data");
    let (_vault_guard, account_id, totp_credentials) = create_vault_and_admin(&db, &data_dir).await;
    let dir10 = tmp.path().join("ref-1.0");
    write_ref_catalog_package(&dir10, "1.0.0").unwrap();
    install_app_cli(&db, &data_dir, &dir10).await;
    seed_workspace_member(
        &mut connect(db.app_url()).await,
        WS_DEFAULT,
        &account_id,
        "workspace_owner",
    )
    .await;
    enable_app(&db, WS_DEFAULT, &account_id).await;
    seed_catalog_entry(
        &db,
        WS_DEFAULT,
        &account_id,
        APP_TITLE_MARKER,
        APP_BODY_MARKER,
    )
    .await;

    let pkg = verify_app_package(&dir10, &seed_registry()).unwrap();
    let package_files_count = 1 + 1 + 1 + 3usize; // manifest/sig/1 migration/3 ui
    let plugins_dir = seed_sources();
    let registry_path = seed_registry_path();
    let password_file = tmp.path().join("backup-password.txt");
    fs::write(&password_file, format!("{VAULT_PASSWORD}\n")).unwrap();
    let backup_dir = tmp.path().join("backup-full");

    // 含应用数据备份缺少注册表 → 拒绝且不留半备份目录
    {
        let out = tmp.path().join("backup-no-registry");
        let args = [
            "backup",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--password-file",
            password_file.to_str().unwrap(),
            "--database-url",
            db.app_url(),
            "--plugins-dir",
            plugins_dir.to_str().unwrap(),
        ];
        ops_err(&args, "app.signature-invalid");
        assert!(!out.exists(), "失败备份不得残留目标目录");
    }
    // 应用快照缺失 → 备份拒绝且不落半备份目录
    {
        let broken_data = tmp.path().join("source-data-missing-snapshot");
        copy_dir_all(&data_dir, &broken_data);
        fs::remove_dir_all(
            broken_data
                .join("apps")
                .join(APP_ID)
                .join(&pkg.artifact_sha256),
        )
        .unwrap();
        let out = tmp.path().join("backup-missing-snapshot");
        let args = [
            "backup",
            "--data-dir",
            broken_data.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--password-file",
            password_file.to_str().unwrap(),
            "--database-url",
            db.app_url(),
            "--plugins-dir",
            plugins_dir.to_str().unwrap(),
            "--publisher-registry",
            registry_path.to_str().unwrap(),
        ];
        ops_err(&args, "server-backup.corrupt");
        assert!(!out.exists(), "失败备份不得残留目标目录");
    }

    let report = ops_ok(&[
        "backup",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--out",
        backup_dir.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        db.app_url(),
        "--plugins-dir",
        seed_sources().to_str().unwrap(),
        "--publisher-registry",
        seed_registry_path().to_str().unwrap(),
    ]);
    assert_eq!(report["manifest"]["format"], "hivepost-server-backup");
    assert_eq!(report["manifest"]["formatVersion"], 5);
    assert_eq!(report["manifest"]["platform"]["schemaVersion"], 14);
    assert_eq!(report["manifest"]["includes"]["appData"], true);
    assert_eq!(report["manifest"]["includes"]["appPackages"], true);
    assert_eq!(report["manifest"]["appData"]["file"], "app-data.enc");
    assert!(backup_dir.join("app-data.enc").is_file());
    assert!(backup_dir.join("platform.enc").is_file());
    // 备份目录不含应用数据正文/口令明文（apps 数据只在加密 app-data.enc 内）
    for needle in [
        APP_TITLE_MARKER.as_bytes(),
        APP_BODY_MARKER.as_bytes(),
        VAULT_PASSWORD.as_bytes(),
    ] {
        assert!(
            !dir_contains_bytes(&backup_dir, needle),
            "备份目录泄露明文标记"
        );
    }
    for text in read_file_strings(&backup_dir) {
        assert!(!text.contains("S2E_APP_TITLE_MARKER_4f8c"));
        assert!(!text.contains("S2E_APP_BODY_SECRET_MARKER_91b2"));
    }

    let verify = ops_ok(&[
        "verify",
        backup_dir.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
    ]);
    assert_eq!(verify["formatVersion"], 5);
    assert_eq!(verify["platform"]["schemaVersion"], 14);
    assert_eq!(verify["platform"]["tables"]["server_apps"], 1);
    assert_eq!(verify["platform"]["tables"]["server_apps"], 1);
    assert_eq!(verify["platform"]["includes"]["appData"], true);
    assert_eq!(verify["appData"]["apps"], 1);
    assert_eq!(
        verify["appData"]["packageFiles"],
        package_files_count as u64
    );
    assert!(verify["appData"]["rows"].as_u64().unwrap() >= 2);

    // 篡改/缺失/错口令 fail-closed
    {
        let tampered = tmp.path().join("backup-tampered");
        copy_dir_all(&backup_dir, &tampered);
        let mut bytes = fs::read(tampered.join("app-data.enc")).unwrap();
        let last = bytes.len() - 3;
        bytes[last] ^= 0x55;
        fs::write(tampered.join("app-data.enc"), bytes).unwrap();
        ops_err(
            &[
                "verify",
                tampered.to_str().unwrap(),
                "--password-file",
                password_file.to_str().unwrap(),
            ],
            "server-backup.checksum",
        );
    }
    {
        let missing = tmp.path().join("backup-missing");
        copy_dir_all(&backup_dir, &missing);
        fs::remove_file(missing.join("app-data.enc")).unwrap();
        ops_err(
            &[
                "verify",
                missing.to_str().unwrap(),
                "--password-file",
                password_file.to_str().unwrap(),
            ],
            "server-backup.invalid",
        );
    }
    {
        let wrong_pw = tmp.path().join("wrong-password.txt");
        fs::write(&wrong_pw, "wrong-password-123\n").unwrap();
        ops_err(
            &[
                "verify",
                backup_dir.to_str().unwrap(),
                "--password-file",
                wrong_pw.to_str().unwrap(),
            ],
            "server-backup.password",
        );
    }

    // 干净主机整实例恢复：23 表 + app-data 闭包 + 包快照 + 应用 schema/RLS
    let Some(target_db) = test_database("sap_10_restore_target").await else {
        return;
    };
    let target_data = tmp.path().join("restored-data");
    let registry_out = tmp.path().join("restored-registry.json");
    let restore = ops_ok(&[
        "restore",
        backup_dir.to_str().unwrap(),
        "--data-dir",
        target_data.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        target_db.app_url(),
        "--plugins-dir",
        seed_sources().to_str().unwrap(),
        "--publisher-registry-out",
        registry_out.to_str().unwrap(),
    ]);
    assert_eq!(restore["formatVersion"], 5);
    assert_eq!(restore["platform"]["schemaVersion"], 14);
    assert_eq!(restore["platform"]["tables"]["server_apps"], 1);
    assert_eq!(restore["platform"]["tables"]["workspace_apps"], 1);
    assert_eq!(restore["platform"]["tables"]["server_app_migrations"], 1);
    assert_eq!(restore["appData"]["apps"], 1);
    let restored_snapshot = target_data
        .join("apps")
        .join(APP_ID)
        .join(&pkg.artifact_sha256);
    assert!(restored_snapshot.join("hivepost-app.json").is_file());
    assert!(restored_snapshot.join("hivepost-app.sig.json").is_file());
    assert!(restored_snapshot
        .join("migrations/0001_create_catalog.sql")
        .is_file());
    assert!(restored_snapshot.join("ui/index.html").is_file());
    assert_eq!(
        fs::read(restored_snapshot.join("hivepost-app.json")).unwrap(),
        fs::read(
            data_dir
                .join("apps")
                .join(APP_ID)
                .join(&pkg.artifact_sha256)
                .join("hivepost-app.json")
        )
        .unwrap()
    );

    let mut target_client = connect(target_db.app_url()).await;
    let app_row = target_client
        .query_one(
            "SELECT version, status, schema_version FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&APP_ID],
        )
        .await
        .unwrap();
    assert_eq!(app_row.get::<_, String>(0), "1.0.0");
    assert_eq!(app_row.get::<_, String>(1), "installed");
    assert_eq!(app_row.get::<_, i32>(2), 1);
    let migrations: i64 = target_client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.server_app_migrations WHERE app_id = $1",
            &[&APP_ID],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(migrations, 1);
    let tx = begin_scoped_tx(&mut target_client, &DbScope::Maintenance)
        .await
        .unwrap();
    let wa = tx
        .query_one(
            "SELECT status, enabled_version, consent_sha256 FROM hivepost_platform.workspace_apps \
             WHERE workspace_id = $1 AND app_id = $2",
            &[&WS_DEFAULT, &APP_ID],
        )
        .await
        .unwrap();
    assert_eq!(wa.get::<_, String>(0), "enabled");
    assert_eq!(
        wa.get::<_, String>(2),
        hivepost_server::platform::apps::compute_app_consent_sha256(&pkg.manifest).unwrap()
    );
    tx.commit().await.unwrap();

    // 数据行逐行恢复（保持 workspace_id），RLS 生效
    let counts = app_counts_scoped(target_db.app_url(), WS_DEFAULT).await;
    assert_eq!(counts, (1, 2));
    assert_app_rls_enforced(target_db.app_url(), WS_DEFAULT, 1).await;
    let title: String = {
        let tx = begin_scoped_tx(
            &mut target_client,
            &DbScope::Workspace(WS_DEFAULT.to_string()),
        )
        .await
        .unwrap();
        let title = tx
            .query_one(
                "SELECT title FROM hivepost_app_ref_catalog.entries WHERE workspace_id = $1",
                &[&WS_DEFAULT],
            )
            .await
            .unwrap()
            .get(0);
        tx.commit().await.unwrap();
        title
    };
    assert_eq!(title, APP_TITLE_MARKER);

    // 恢复后的实例可直接启动并服务应用 API（登录口令沿用源实例）
    {
        let restored_server = spawn_server(&target_db, &target_data);
        if let Some((secret, codes)) = totp_credentials.as_ref() {
            support::auth::register_totp(restored_server.port, ADMIN_USERNAME, secret, codes);
        }
        let restored_admin = login(restored_server.port, ADMIN_USERNAME, ADMIN_PASSWORD);
        let resp = request_with_session(
            restored_server.port,
            &restored_admin,
            "GET",
            &format!("/api/apps/{APP_ID}/workspaces/{WS_DEFAULT}/entries"),
            None,
        );
        assert_eq!(resp.status, 200, "{}", resp.text());
        assert_eq!(resp.json()["entries"][0]["title"], APP_TITLE_MARKER);
    }

    // 目标库已有 schema 时恢复拒绝（不覆盖）
    {
        let second_target = tmp.path().join("restored-data-second");
        ops_err(
            &[
                "restore",
                backup_dir.to_str().unwrap(),
                "--data-dir",
                second_target.to_str().unwrap(),
                "--password-file",
                password_file.to_str().unwrap(),
                "--database-url",
                target_db.app_url(),
                "--plugins-dir",
                seed_sources().to_str().unwrap(),
            ],
            "server-backup.target-not-empty",
        );
        assert!(!second_target.exists());
    }
}

// ───────────────────────── SAP-10 单工作区恢复 + 到期 purge ─────────────────────────

async fn prepare_e2ee_source(
    name: &str,
) -> Option<(TempDir, TestDatabase, PathBuf, String, PathBuf)> {
    let db = test_database(name).await?;
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("source-data");
    let (_vault_guard, account_id, _totp) = create_vault_and_admin(&db, &data_dir).await;
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    let repo = WorkspaceE2eeRepository::new(Arc::new(platform), data_dir.clone());
    let owner = prepare_account(&repo, &account_id, 1, 0x11, 0x21, 0x31).await;
    initialize_workspace(&repo, ALPHA, &owner, &WK_ALPHA, 0x10).await;
    initialize_workspace(&repo, BETA, &owner, &WK_BETA, 0x20).await;
    // 每个工作区各写入一个对象，验证对象闭包与应用闭包互不影响
    for (ws, wk, nonce) in [(ALPHA, &WK_ALPHA, 0xa1u8), (BETA, &WK_BETA, 0xb2u8)] {
        let object_key = format!("record/{ws}-1");
        let container = make_object(ws, &object_key, wk, b"s2e-object-marker", nonce);
        repo.put_object(PutObjectRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.device_id.clone(),
            workspace_id: ws.to_string(),
            container,
            metadata: Some(json!({"marker": ws})),
            request_id: format!("req-obj-{ws}"),
        })
        .await
        .unwrap();
    }
    let dir10 = tmp.path().join("ref-1.0");
    write_ref_catalog_package(&dir10, "1.0.0").unwrap();
    install_app_cli(&db, &data_dir, &dir10).await;
    enable_app(&db, ALPHA, &account_id).await;
    enable_app(&db, BETA, &account_id).await;
    seed_catalog_entry(
        &db,
        ALPHA,
        &account_id,
        ALPHA_TITLE_MARKER,
        "s2e alpha body",
    )
    .await;
    seed_catalog_entry(&db, BETA, &account_id, BETA_TITLE_MARKER, "s2e beta body").await;
    Some((tmp, db, data_dir, account_id, dir10))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_10_single_workspace_restore_apps_filters_and_is_atomic() {
    let Some((tmp, db, data_dir, _account_id, dir10)) =
        prepare_e2ee_source("sap_10_single_ws").await
    else {
        return;
    };
    let pkg = verify_app_package(&dir10, &seed_registry()).unwrap();
    let password_file = tmp.path().join("backup-password.txt");
    fs::write(&password_file, format!("{VAULT_PASSWORD}\n")).unwrap();
    let backup_dir = tmp.path().join("backup-single");
    ops_ok(&[
        "backup",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--out",
        backup_dir.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        db.app_url(),
        "--plugins-dir",
        seed_sources().to_str().unwrap(),
        "--publisher-registry",
        seed_registry_path().to_str().unwrap(),
    ]);

    let Some(target_db) = test_database("sap_10_single_target").await else {
        return;
    };
    let target_data = tmp.path().join("restore-alpha-data");
    let report = ops_ok(&[
        "restore-workspace",
        backup_dir.to_str().unwrap(),
        "--workspace-id",
        ALPHA,
        "--data-dir",
        target_data.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        target_db.app_url(),
    ]);
    assert_eq!(report["workspaceId"], ALPHA);
    assert_eq!(report["schemaVersion"], 14);
    assert_eq!(report["appsRestored"], 1);
    assert_eq!(report["tables"]["workspace_apps"], 1);
    assert_eq!(report["tables"]["server_apps"], 1);
    assert_eq!(report["tables"]["server_app_migrations"], 1);
    assert_eq!(report["tables"]["workspaces"], 1);

    let mut target_client = connect(target_db.app_url()).await;
    // 只恢复目标工作区：workspace_apps/应用数据不含 BETA；应用元数据与快照已恢复
    let ws_rows: Vec<String> = {
        let tx = begin_scoped_tx(&mut target_client, &DbScope::Maintenance)
            .await
            .unwrap();
        let rows: Vec<String> = tx
            .query(
                "SELECT workspace_id FROM hivepost_platform.workspace_apps ORDER BY workspace_id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        tx.commit().await.unwrap();
        rows
    };
    assert_eq!(ws_rows, vec![ALPHA.to_string()]);
    assert_eq!(app_counts_scoped(target_db.app_url(), ALPHA).await, (1, 2));
    assert_eq!(app_counts_scoped(target_db.app_url(), BETA).await, (0, 0));
    let alpha_title: String = {
        let tx = begin_scoped_tx(&mut target_client, &DbScope::Workspace(ALPHA.to_string()))
            .await
            .unwrap();
        let title = tx
            .query_one(
                "SELECT title FROM hivepost_app_ref_catalog.entries WHERE workspace_id = $1",
                &[&ALPHA],
            )
            .await
            .unwrap()
            .get(0);
        tx.commit().await.unwrap();
        title
    };
    assert_eq!(alpha_title, ALPHA_TITLE_MARKER);
    assert!(!dir_contains_bytes(
        &target_data,
        BETA_TITLE_MARKER.as_bytes()
    ));
    assert!(target_data
        .join("apps")
        .join(APP_ID)
        .join(&pkg.artifact_sha256)
        .join("ui/index.html")
        .is_file());
    assert!(target_data
        .join("workspaces")
        .join(ALPHA)
        .join("objects")
        .exists());
    assert_app_rls_enforced(target_db.app_url(), ALPHA, 1).await;

    // 同实例再恢复 BETA：复用既有应用元数据/快照，仅新增 BETA 行且隔离
    let restore_beta = ops_ok(&[
        "restore-workspace",
        backup_dir.to_str().unwrap(),
        "--workspace-id",
        BETA,
        "--data-dir",
        target_data.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        target_db.app_url(),
    ]);
    assert_eq!(restore_beta["workspaceId"], BETA);
    assert_eq!(restore_beta["appsRestored"], 1);
    assert_eq!(app_counts_scoped(target_db.app_url(), ALPHA).await, (1, 2));
    assert_eq!(app_counts_scoped(target_db.app_url(), BETA).await, (1, 2));
    assert_app_rls_enforced(target_db.app_url(), ALPHA, 1).await;
    assert_app_rls_enforced(target_db.app_url(), BETA, 1).await;

    // 重复恢复同一工作区 → 目标已占用，零改动
    let before_counts = app_counts_scoped(target_db.app_url(), ALPHA).await;
    ops_err(
        &[
            "restore-workspace",
            backup_dir.to_str().unwrap(),
            "--workspace-id",
            ALPHA,
            "--data-dir",
            target_data.to_str().unwrap(),
            "--password-file",
            password_file.to_str().unwrap(),
            "--database-url",
            target_db.app_url(),
        ],
        "server-backup.target-not-empty",
    );
    assert_eq!(
        app_counts_scoped(target_db.app_url(), ALPHA).await,
        before_counts
    );

    // 未知工作区 → workspace-not-found 零改动
    let fresh_target = tmp.path().join("restore-unknown-data");
    ops_err(
        &[
            "restore-workspace",
            backup_dir.to_str().unwrap(),
            "--workspace-id",
            "ws_s2e_unknown",
            "--data-dir",
            fresh_target.to_str().unwrap(),
            "--password-file",
            password_file.to_str().unwrap(),
            "--database-url",
            target_db.app_url(),
        ],
        "server-backup.workspace-not-found",
    );
    assert!(!fresh_target.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_10_expired_workspace_purge_removes_only_target_app_rows() {
    let Some((_tmp, db, data_dir, account_id, _dir10)) = prepare_e2ee_source("sap_10_purge").await
    else {
        return;
    };
    // 软删除 ALPHA 并设为已到 purge 期
    {
        let mut client = connect(db.app_url()).await;
        let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
            .await
            .unwrap();
        tx.execute(
            "UPDATE hivepost_platform.workspaces \
             SET status = 'deleted', deleted_at = now(), purge_after = now() - interval '1 hour', \
                 content_restricted = TRUE, name = '已删除', slug = lower(replace(id, '_', '-')), \
                 key_epoch = 0, rotation_state = 'steady', directory_version = 0, \
                 directory_sha256 = NULL, updated_by = NULL, updated_at = now() \
             WHERE id = $1",
            &[&ALPHA],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    let repo = WorkspaceE2eeRepository::new(Arc::new(platform), data_dir.clone());
    let reports = repo
        .purge_expired_deleted_workspaces(now_ms() as i64)
        .await
        .unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].workspace_id, ALPHA);
    assert!(
        reports[0].purged_other_rows >= 3,
        "应清理 workspace_apps 与应用数据行：{}",
        reports[0].purged_other_rows
    );
    // 目标工作区应用数据/workspace_apps 清空；其他工作区数据/应用行保留
    assert_eq!(app_counts_scoped(db.app_url(), ALPHA).await, (0, 0));
    assert_eq!(app_counts_scoped(db.app_url(), BETA).await, (1, 2));
    let mut client = connect(db.app_url()).await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
        .await
        .unwrap();
    let wa: Vec<String> = tx
        .query(
            "SELECT workspace_id FROM hivepost_platform.workspace_apps ORDER BY workspace_id",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(wa, vec![BETA.to_string()]);
    let audit: i64 = tx
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.audit_events \
             WHERE action = 'workspace.purged' AND workspace_id = $1",
            &[&ALPHA],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(audit, 1);
    tx.commit().await.unwrap();
    // 其余工作区（BETA）仍可经 gate 读取；应用 schema 未删除
    let beta_enabled: String = {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(BETA.to_string()))
            .await
            .unwrap();
        let status = tx
            .query_one(
                "SELECT status FROM hivepost_platform.workspace_apps WHERE workspace_id = $1 AND app_id = $2",
                &[&BETA, &APP_ID],
            )
            .await
            .unwrap()
            .get(0);
        tx.commit().await.unwrap();
        status
    };
    assert_eq!(beta_enabled, "enabled");
    let _ = account_id;
}
