//! S2-D 服务端应用生命周期/钩子/CLI/HTTP 真实 PG 测试（ADR 0109 §5.3/§6/§7/§9/§10）。
//! 夹具签名仅使用仓库种子发布者密钥/注册表（仅测试，非生产信任根）。

mod support;

use async_trait::async_trait;
use hivepost_server::first_party_apps::builtin_registry;
use hivepost_server::platform::apps::lifecycle::{
    delete_workspace_app_data, export_workspace_app, set_workspace_app, WorkspaceAppUpdate,
};
use hivepost_server::platform::apps::package::sha256_hex_bytes;
use hivepost_server::platform::apps::runtime::{
    AppHookContext, AppModule, AppRequestContext, AppResponse, AppRuntimeRegistry,
};
use hivepost_server::platform::apps::{
    compute_app_consent_sha256, install_app_package, verify_app_package,
};
use hivepost_server::platform::db::{begin_scoped_tx, DbScope};
use hivepost_server::platform::migrations::{apply_migrations, PLATFORM_MIGRATIONS};
use hivepost_server::platform::PlatformError;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::apps::{
    repo_root, rewrite_manifest_and_resign, seed_registry, write_ref_catalog_package,
};
use support::pg::TestDatabase;
use tempfile::tempdir;
use tokio_postgres::{Client, NoTls};

const APP_ID: &str = "app-ref-catalog";
const WS_A: &str = "ws_s2d_alpha";
const WS_B: &str = "ws_s2d_beta";
const ACC_A: &str = "acc_s2d_alpha";
const ACC_B: &str = "acc_s2d_beta";
const ADMIN_USERNAME: &str = "s2d_admin";
const ADMIN_PASSWORD: &str = "S2dAdminPass123!";
const ACCOUNT_PASSWORD: &str = "S2dUserPass123!";
const WS_DEFAULT: &str = "ws_default";
const TITLE_MARKER: &str = "S2D_EXPORT_TITLE_MARKER_7f3a";
const BODY_MARKER: &str = "S2D_EXPORT_BODY_SECRET_MARKER_9c1e";
const HOOK_MARKER: &str = "S2D_HOOK_ROLLBACK_MARKER_5d2b";

// ───────────────────────── 基础工具 ─────────────────────────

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

async fn platform_client(db: &TestDatabase) -> Client {
    let mut client = connect(db.app_url()).await;
    apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    client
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

fn ops_json(args: &[&str]) -> Value {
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

async fn seed_workspace_account(
    client: &mut Client,
    workspace_id: &str,
    account_id: &str,
    role: &str,
) {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.accounts (id, username, display_name, status) \
         VALUES ($1, $2, $3, 'active') ON CONFLICT (id) DO NOTHING",
        &[&account_id, &workspace_id, &workspace_id],
    )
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
        &[&workspace_id, &account_id, &role],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn app_count(client: &mut Client, workspace_id: &str, table: &str) -> i64 {
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .unwrap();
    let count: i64 = tx
        .query_one(
            &format!("SELECT count(*)::bigint FROM hivepost_app_ref_catalog.{table}"),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    tx.commit().await.unwrap();
    count
}

async fn seed_catalog_data(client: &mut Client, workspace_id: &str, title: &str) {
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .unwrap();
    let cat_id = "cat_00000000000000aa";
    let entry_id = format!("ent_{}", &sha256_hex_bytes(title.as_bytes())[..16]);
    tx.execute(
        "INSERT INTO hivepost_app_ref_catalog.categories \
         (workspace_id, id, name, created_by) VALUES ($1, $2, $3, $4)",
        &[
            &workspace_id,
            &cat_id,
            &format!("分类-{workspace_id}"),
            &ACC_A,
        ],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO hivepost_app_ref_catalog.entries \
         (workspace_id, id, category_id, title, body, status, created_by, updated_by) \
         VALUES ($1, $2, $3, $4, $5, 'published', $6, $6)",
        &[
            &workspace_id,
            &entry_id,
            &cat_id,
            &title,
            &BODY_MARKER,
            &ACC_A,
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn audit_detail_keys_whitelist(detail: &Value) -> bool {
    const ALLOWED: &[&str] = &[
        "appId",
        "appVersion",
        "artifactSha256",
        "code",
        "routeId",
        "workspaceId",
        "counts",
        "bytes",
        "sha256",
    ];
    detail.as_object().is_some_and(|map| {
        map.keys()
            .all(|key| key == "workspaceId" || ALLOWED.contains(&key.as_str()))
    })
}

async fn assert_audit_whitelist(client: &mut Client) {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .unwrap();
    let rows = tx
        .query(
            "SELECT action, detail FROM hivepost_platform.audit_events \
             WHERE target_type = 'app' ORDER BY id ASC",
            &[],
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for row in rows {
        let action: String = row.get(0);
        let detail: Value = row.get(1);
        assert!(
            audit_detail_keys_whitelist(&detail),
            "审计 {action} detail 超出白名单：{detail}"
        );
        let text = detail.to_string();
        for marker in [TITLE_MARKER, BODY_MARKER, HOOK_MARKER] {
            assert!(!text.contains(marker), "审计 {action} 泄露正文标记");
        }
    }
}

async fn server_audit_count(client: &mut Client, action: &str, workspace_id: Option<&str>) -> i64 {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .unwrap();
    let count: i64 = match workspace_id {
        Some(ws) => tx
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.audit_events \
                 WHERE action = $1 AND workspace_id = $2",
                &[&action, &ws],
            )
            .await
            .unwrap()
            .get(0),
        None => tx
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.audit_events \
                 WHERE action = $1 AND scope = 'instance'",
                &[&action],
            )
            .await
            .unwrap()
            .get(0),
    };
    tx.commit().await.unwrap();
    count
}

async fn workspace_app_row(
    client: &mut Client,
    workspace_id: &str,
    app_id: &str,
) -> Option<(String, Option<String>, Option<String>)> {
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .unwrap();
    let row = tx
        .query_opt(
            "SELECT status, enabled_version, consent_sha256 \
             FROM hivepost_platform.workspace_apps WHERE workspace_id = $1 AND app_id = $2",
            &[&workspace_id, &app_id],
        )
        .await
        .unwrap()
        .map(|row| (row.get(0), row.get(1), row.get(2)));
    tx.commit().await.unwrap();
    row
}

async fn workspace_app_count(client: &mut Client, workspace_id: Option<&str>) -> i64 {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .unwrap();
    let count: i64 = match workspace_id {
        Some(ws) => tx
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.workspace_apps WHERE workspace_id = $1",
                &[&ws],
            )
            .await
            .unwrap()
            .get(0),
        None => tx
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.workspace_apps",
                &[],
            )
            .await
            .unwrap()
            .get(0),
    };
    tx.commit().await.unwrap();
    count
}

async fn scoped_app_counts(client: &mut Client, workspace_id: &str) -> (i64, i64) {
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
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

fn write_destructive_v11(tmp: &Path, name: &str) -> PathBuf {
    let dir = tmp.join(name);
    write_ref_catalog_package(&dir, "1.1.0").unwrap();
    rewrite_manifest_and_resign(&dir, |manifest| {
        manifest["migrations"][1]["destructive"] = json!(true);
    })
    .unwrap();
    dir
}

fn write_broken_sql_v11(tmp: &Path, name: &str) -> PathBuf {
    let dir = tmp.join(name);
    write_ref_catalog_package(&dir, "1.1.0").unwrap();
    let bad_sql = "ALTER TABLE hivepost_app_ref_catalog.entries ADD COLUMN priority SMALLINT NOT NULL DEFAULT 0 CHECK (priority BETWEEN 0 AND 5);\n\
ALTER TABLE hivepost_app_ref_catalog.entries ADD COLUMN priority SMALLINT;";
    fs::write(
        dir.join("migrations/0002_add_entry_priority.sql"),
        bad_sql.as_bytes(),
    )
    .unwrap();
    let sha = sha256_hex_bytes(bad_sql.as_bytes());
    rewrite_manifest_and_resign(&dir, |manifest| {
        manifest["migrations"][1]["sha256"] = json!(sha);
    })
    .unwrap();
    dir
}

fn write_synthetic_pre_upgrade_backup(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    let kernel = b"SYNTHETIC-KERNEL-BACKUP-RECEIPT".to_vec();
    let platform = b"SYNTHETIC-PLATFORM-BACKUP-RECEIPT".to_vec();
    let app_data = b"SYNTHETIC-APP-DATA-BACKUP-RECEIPT".to_vec();
    fs::write(dir.join("kernel.hpbak"), &kernel).unwrap();
    fs::write(dir.join("platform.enc"), &platform).unwrap();
    fs::write(dir.join("app-data.enc"), &app_data).unwrap();
    let manifest = json!({
        "format": "hivepost-server-backup",
        "formatVersion": 5,
        "createdAtMs": 1766400000000u64,
        "kernel": {
            "file": "kernel.hpbak",
            "bytes": kernel.len(),
            "sha256": sha256_hex_bytes(&kernel),
            "format": "hivepost-backup",
            "formatVersion": 1,
            "closure": null,
            "vaultSeq": 0,
            "factCount": 0,
            "entryCount": 0
        },
        "platform": {
            "file": "platform.enc",
            "bytes": platform.len(),
            "sha256": sha256_hex_bytes(&platform),
            "schemaVersion": 13
        },
        "appData": {
            "file": "app-data.enc",
            "bytes": app_data.len(),
            "sha256": sha256_hex_bytes(&app_data)
        },
        "media": {
            "file": "media",
            "files": 0,
            "bytes": 0,
            "sha256": sha256_hex_bytes(&[])
        },
        "includes": {
            "publisherRegistry": false,
            "hostPlatformKey": false,
            "appData": false,
            "appPackages": true,
            "mediaFiles": true
        }
    });
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

// ───────────────────────── 网关 HTTP/服务端辅助 ─────────────────────────

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

struct ServerGuard {
    child: Child,
    port: u16,
    data_dir: PathBuf,
    stdout_log: PathBuf,
    stderr_log: PathBuf,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_server(db: &TestDatabase, root: &Path) -> ServerGuard {
    let port = free_port();
    let data_dir = root.join("server-data");
    let stdout_log = root.join("server.stdout.log");
    let stderr_log = root.join("server.stderr.log");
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
        .env("HIVEPOST_PUBLISHER_REGISTRY", seed_registry_path())
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_COOKIE_SECURE")
        .env_remove("HIVEPOST_SYNC_RELAY")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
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
    ServerGuard {
        child,
        port,
        data_dir,
        stdout_log,
        stderr_log,
    }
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

    fn code(&self) -> String {
        self.json()
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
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
    #[allow(dead_code)]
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

async fn setup_admin(db: &TestDatabase, port: u16) -> Session {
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
        &[&session.account_id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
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

fn request_with_session(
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

fn create_account_session(
    port: u16,
    admin: &Session,
    username: &str,
    workspace_role: Option<&str>,
    instance_admin: bool,
) -> Session {
    let created = request_with_session(
        port,
        admin,
        "POST",
        "/api/platform/admin/accounts",
        Some(&json!({
            "username": username,
            "password": ACCOUNT_PASSWORD,
            "instanceAdmin": instance_admin,
            "workspaceRole": workspace_role,
        })),
    );
    assert_eq!(created.status, 200, "创建账号失败：{}", created.text());
    let session = login(port, username, ACCOUNT_PASSWORD);
    if instance_admin {
        support::auth::enroll_totp(
            port,
            username,
            ACCOUNT_PASSWORD,
            &session.cookie,
            &session.csrf,
        );
    }
    session
}

// ───────────────────────── SAP-08 生命周期/钩子/审计（CLI + 引擎） ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_08_cli_lifecycle_state_machine_hooks_export_delete_retention_and_purge() {
    let Some(db) = test_database("sap_08_cli_lifecycle").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;
    let runtime = builtin_registry();
    let registry_path = seed_registry_path();
    let dir10 = tmp.path().join("ref-1.0");
    let dir11 = tmp.path().join("ref-1.1");
    write_ref_catalog_package(&dir10, "1.0.0").unwrap();
    write_ref_catalog_package(&dir11, "1.1.0").unwrap();
    let data_dir = tmp.path().join("data");
    let base_args = |package_dir: &Path, db_url: &str, data: &Path| -> Vec<String> {
        vec![
            "--package-dir".to_string(),
            package_dir.to_string_lossy().to_string(),
            "--publisher-registry".to_string(),
            registry_path.to_string_lossy().to_string(),
            "--data-dir".to_string(),
            data.to_string_lossy().to_string(),
            "--database-url".to_string(),
            db_url.to_string(),
        ]
    };

    // 应用未安装时 app-upgrade 拒绝
    {
        let mut args = vec!["app-upgrade".to_string()];
        args.extend(base_args(&dir11, db.app_url(), &data_dir));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        ops_err(&refs, "app.lifecycle");
    }

    // CLI 安装 v1.0.0：写安装记录/迁移/操作/实例审计/只读快照
    {
        let mut args = vec!["app-install".to_string()];
        args.extend(base_args(&dir10, db.app_url(), &data_dir));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let report = ops_json(&refs);
        assert_eq!(report["appId"], APP_ID);
        assert_eq!(report["operation"], "install");
        assert_eq!(report["toVersion"], "1.0.0");
        assert_eq!(report["idempotent"], false);
        assert_eq!(report["schemaVersion"], 1);
        assert_eq!(report["appliedVersions"], json!([1]));
    }
    let pkg10 = verify_app_package(&dir10, &seed_registry()).unwrap();
    let snapshot10 = data_dir
        .join("apps")
        .join(APP_ID)
        .join(&pkg10.artifact_sha256);
    assert!(snapshot10.join("hivepost-app.json").is_file());
    assert!(snapshot10.join("hivepost-app.sig.json").is_file());
    assert!(snapshot10
        .join("migrations/0001_create_catalog.sql")
        .is_file());
    assert!(snapshot10.join("ui/index.html").is_file());
    let row = client
        .query_one(
            "SELECT status, version, schema_version, publisher_control_epoch \
             FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&APP_ID],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "installed");
    assert_eq!(row.get::<_, String>(1), "1.0.0");
    assert_eq!(row.get::<_, i32>(2), 1);
    assert_eq!(row.get::<_, i64>(3), 1);
    assert_eq!(
        server_audit_count(&mut client, "app.install", None).await,
        1
    );

    // 重复安装同包：幂等成功且不重复写操作/审计
    {
        let mut args = vec!["app-install".to_string()];
        args.extend(base_args(&dir10, db.app_url(), &data_dir));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let report = ops_json(&refs);
        assert_eq!(report["idempotent"], true);
        assert_eq!(report["operation"], "install");
        let ops: i64 = client
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.server_app_operations \
                 WHERE app_id = $1 AND kind = 'install' AND status = 'succeeded'",
                &[&APP_ID],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(ops, 1);
    }

    // app-list 只读输出脱敏摘要
    {
        let report = ops_json(&["app-list", "--database-url", db.app_url()]);
        assert_eq!(report["apps"][0]["appId"], APP_ID);
        assert_eq!(report["apps"][0]["status"], "installed");
        assert!(report["apps"][0].get("manifest").is_none());
    }

    seed_workspace_account(&mut client, WS_A, ACC_A, "workspace_owner").await;
    seed_workspace_account(&mut client, WS_B, ACC_B, "workspace_owner").await;

    // 启用前拒绝非法参数：缺 consent / 能力越界 / 数据域越界
    let valid_update = WorkspaceAppUpdate {
        enabled: true,
        consent: Some(true),
        granted_capabilities: Some(vec!["db.query".to_string()]),
        granted_data_domains: Some(vec!["app-data".to_string()]),
    };
    for (update, code) in [
        (
            WorkspaceAppUpdate {
                consent: Some(false),
                ..valid_update.clone()
            },
            "app.shape",
        ),
        (
            WorkspaceAppUpdate {
                granted_capabilities: Some(vec!["jobs".to_string()]),
                ..valid_update.clone()
            },
            "app.capability-denied",
        ),
        (
            WorkspaceAppUpdate {
                granted_data_domains: Some(vec!["vault".to_string()]),
                ..valid_update.clone()
            },
            "app.data-domain-denied",
        ),
        (
            WorkspaceAppUpdate {
                granted_data_domains: None,
                ..valid_update.clone()
            },
            "app.shape",
        ),
    ] {
        let err = set_workspace_app(
            &mut client,
            &runtime,
            Some(&registry_path),
            WS_A,
            APP_ID,
            ACC_A,
            "req-s2d-invalid",
            &update,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, code);
    }
    assert_eq!(workspace_app_count(&mut client, None).await, 0);

    // Owner 启用 → 写同意指纹/授权 + 同事务 tenantProvision 创建确定性默认分类
    let enabled = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-enable",
        &valid_update,
    )
    .await
    .unwrap();
    assert_eq!(enabled["status"], "enabled");
    assert_eq!(enabled["enabledVersion"], "1.0.0");
    {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
            .await
            .unwrap();
        let wa = tx
            .query_one(
                "SELECT status, enabled_version, consent_sha256, granted_capabilities, \
                        granted_data_domains \
                 FROM hivepost_platform.workspace_apps WHERE workspace_id = $1 AND app_id = $2",
                &[&WS_A, &APP_ID],
            )
            .await
            .unwrap();
        assert_eq!(wa.get::<_, String>(0), "enabled");
        assert_eq!(
            wa.get::<_, String>(2),
            compute_app_consent_sha256(&pkg10.manifest).unwrap()
        );
        assert_eq!(wa.get::<_, Value>(3), json!(["db.query"]));
        assert_eq!(wa.get::<_, Value>(4), json!(["app-data"]));
        tx.commit().await.unwrap();
    }
    let default_cat = {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
            .await
            .unwrap();
        let row = tx
            .query_one(
                "SELECT id, name, created_by FROM hivepost_app_ref_catalog.categories \
                 WHERE workspace_id = $1 ORDER BY id",
                &[&WS_A],
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        (
            row.get::<_, String>(0),
            row.get::<_, String>(1),
            row.get::<_, String>(2),
        )
    };
    assert_eq!(default_cat.0, "cat_0000000000000000");
    assert_eq!(default_cat.1, "默认分类");
    assert_eq!(default_cat.2, ACC_A);
    assert_eq!(
        server_audit_count(&mut client, "app.enabled", Some(WS_A)).await,
        1
    );
    // 重复启用：tenantProvision 幂等不重复创建默认分类
    let _ = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-enable-again",
        &valid_update,
    )
    .await
    .unwrap();
    assert_eq!(app_count(&mut client, WS_A, "categories").await, 1);

    // 工作区 B 也启用并写入数据，验证导出隔离
    let _ = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_B,
        APP_ID,
        ACC_B,
        "req-s2d-enable-b",
        &valid_update,
    )
    .await
    .unwrap();
    seed_catalog_data(&mut client, WS_A, TITLE_MARKER).await;
    seed_catalog_data(&mut client, WS_B, "S2D_OTHER_WORKSPACE_MARKER").await;

    // 导出：格式封装、仅当前工作区数据、审计仅摘要
    let exported =
        export_workspace_app(&mut client, &runtime, WS_A, APP_ID, ACC_A, "req-s2d-export")
            .await
            .unwrap();
    assert_eq!(exported.document["format"], "hivepost-app-export");
    assert_eq!(exported.document["schema"], 1);
    assert_eq!(exported.document["appId"], APP_ID);
    assert_eq!(exported.document["appVersion"], "1.0.0");
    assert_eq!(exported.document["workspaceId"], WS_A);
    assert_eq!(exported.document["manifestSha256"], pkg10.manifest_sha256);
    let data = &exported.document["data"];
    assert_eq!(data["categories"].as_array().unwrap().len(), 2);
    assert_eq!(data["entries"].as_array().unwrap().len(), 1);
    assert_eq!(data["entries"][0]["title"], TITLE_MARKER);
    let text = String::from_utf8(exported.bytes.clone()).unwrap();
    assert!(text.contains(TITLE_MARKER));
    assert!(!text.contains("S2D_OTHER_WORKSPACE_MARKER"));
    assert_eq!(
        server_audit_count(&mut client, "app.exported", Some(WS_A)).await,
        1
    );

    // 升级 v1.1.0：同意/路由变化 → enabled 工作区置 needs-reconsent，数据保留
    {
        let mut args = vec!["app-upgrade".to_string()];
        args.extend(base_args(&dir11, db.app_url(), &data_dir));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let report = ops_json(&refs);
        assert_eq!(report["operation"], "upgrade");
        assert_eq!(report["fromVersion"], "1.0.0");
        assert_eq!(report["toVersion"], "1.1.0");
        assert_eq!(report["appliedVersions"], json!([2]));
        let mut expected = vec![WS_A.to_string(), WS_B.to_string()];
        expected.sort();
        let mut actual: Vec<String> = report["reconsentWorkspaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap().to_string())
            .collect();
        actual.sort();
        assert_eq!(actual, expected);
    }
    let pkg11 = verify_app_package(&dir11, &seed_registry()).unwrap();
    assert!(data_dir
        .join("apps")
        .join(APP_ID)
        .join(&pkg11.artifact_sha256)
        .join("migrations/0002_add_entry_priority.sql")
        .is_file());
    for ws in [WS_A, WS_B] {
        let (status, enabled_version, _) =
            workspace_app_row(&mut client, ws, APP_ID).await.unwrap();
        assert_eq!(status, "needs-reconsent");
        assert_eq!(enabled_version.as_deref(), Some("1.0.0"));
        assert_eq!(
            server_audit_count(&mut client, "app.reconsent-required", Some(ws)).await,
            1
        );
    }
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    assert_eq!(
        server_audit_count(&mut client, "app.upgrade", None).await,
        1
    );
    // needs-reconsent 期间删除数据被拒绝，数据保留
    let err = delete_workspace_app_data(
        &mut client,
        &runtime,
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-del-early",
        APP_ID,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "app.lifecycle");
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);

    // 全局禁用/恢复（CLI 同等路径）与工作区状态保持
    {
        let report = ops_json(&[
            "app-disable",
            "--app",
            APP_ID,
            "--reason",
            "S2D 维护原因",
            "--database-url",
            db.app_url(),
        ]);
        assert_eq!(report["status"], "disabled");
        assert_eq!(report["idempotent"], false);
        let status: String = client
            .query_one(
                "SELECT status FROM hivepost_platform.server_apps WHERE app_id = $1",
                &[&APP_ID],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(status, "disabled");
        assert_eq!(
            server_audit_count(&mut client, "app.global-disabled", None).await,
            1
        );
        // 重复禁用幂等
        let again = ops_json(&[
            "app-disable",
            "--app",
            APP_ID,
            "--database-url",
            db.app_url(),
        ]);
        assert_eq!(again["idempotent"], true);
        let report = ops_json(&[
            "app-enable",
            "--app",
            APP_ID,
            "--database-url",
            db.app_url(),
        ]);
        assert_eq!(report["status"], "installed");
        assert_eq!(
            server_audit_count(&mut client, "app.global-enabled", None).await,
            1
        );
    }

    // 重同意：needs-reconsent → enabled，enabled_version 更新到 1.1.0，旧数据保留
    let reconsented = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-reconsent",
        &valid_update,
    )
    .await
    .unwrap();
    assert_eq!(reconsented["status"], "enabled");
    assert_eq!(reconsented["enabledVersion"], "1.1.0");
    let (wa_status, wa_version, wa_consent) =
        workspace_app_row(&mut client, WS_A, APP_ID).await.unwrap();
    assert_eq!(wa_status, "enabled");
    assert_eq!(wa_version.as_deref(), Some("1.1.0"));
    assert_eq!(
        wa_consent.unwrap(),
        compute_app_consent_sha256(&pkg11.manifest).unwrap()
    );
    assert_eq!(
        server_audit_count(&mut client, "app.reconsented", Some(WS_A)).await,
        1
    );
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    // 新版本导出仍只含本工作区；升级后 priority 列可读
    let exported11 = export_workspace_app(
        &mut client,
        &runtime,
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-export-11",
    )
    .await
    .unwrap();
    assert_eq!(exported11.document["appVersion"], "1.1.0");
    assert!(exported11.document["data"]["entries"][0]
        .get("priority")
        .is_some());

    // 卸载保留：不自动删数据，工作区行置 retained
    let uninstalled = ops_json(&[
        "app-uninstall",
        "--app",
        APP_ID,
        "--confirm",
        APP_ID,
        "--database-url",
        db.app_url(),
    ]);
    assert_eq!(uninstalled["status"], "uninstalled_retained");
    assert_eq!(uninstalled["idempotent"], false);
    assert_eq!(uninstalled["retainedWorkspaces"], 2);
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    assert_eq!(app_count(&mut client, WS_B, "entries").await, 1);
    for ws in [WS_A, WS_B] {
        let (status, _, _) = workspace_app_row(&mut client, ws, APP_ID).await.unwrap();
        assert_eq!(status, "retained");
    }
    assert_eq!(
        server_audit_count(&mut client, "app.uninstall", None).await,
        1
    );
    // 重复卸载幂等
    let again = ops_json(&[
        "app-uninstall",
        "--app",
        APP_ID,
        "--confirm",
        APP_ID,
        "--database-url",
        db.app_url(),
    ]);
    assert_eq!(again["idempotent"], true);

    // 保留态数据权利：导出仍可用；外观错误确认被拒绝
    let exported_retained = export_workspace_app(
        &mut client,
        &runtime,
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-export-retained",
    )
    .await
    .unwrap();
    assert_eq!(exported_retained.document["appVersion"], "1.1.0");
    let err = delete_workspace_app_data(
        &mut client,
        &runtime,
        WS_B,
        APP_ID,
        ACC_B,
        "req-s2d-del-wrong",
        "wrong",
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "app.shape");
    assert_eq!(app_count(&mut client, WS_B, "entries").await, 1);
    // 保留态启用被拒绝（需先重装）
    let err = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_B,
        APP_ID,
        ACC_B,
        "req-s2d-enable-retained",
        &valid_update,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "app.lifecycle");

    // 保留态删除本工作区数据：只删目标工作区、移除 workspace_apps 行
    let deleted = delete_workspace_app_data(
        &mut client,
        &runtime,
        WS_B,
        APP_ID,
        ACC_B,
        "req-s2d-del-b",
        APP_ID,
    )
    .await
    .unwrap();
    assert_eq!(deleted["status"], "removed");
    assert_eq!(deleted["counts"], 3);
    assert_eq!(app_count(&mut client, WS_B, "entries").await, 0);
    assert_eq!(app_count(&mut client, WS_B, "categories").await, 0);
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    assert_eq!(workspace_app_count(&mut client, Some(WS_B)).await, 0);
    assert_eq!(
        server_audit_count(&mut client, "app.data.deleted", Some(WS_B)).await,
        1
    );

    // 仍有工作区数据 → app-purge-schema 拒绝；确认不符 → app.shape
    ops_err(
        &[
            "app-purge-schema",
            "--app",
            APP_ID,
            "--confirm",
            APP_ID,
            "--database-url",
            db.app_url(),
        ],
        "app.lifecycle",
    );
    ops_err(
        &[
            "app-purge-schema",
            "--app",
            APP_ID,
            "--confirm",
            "wrong",
            "--database-url",
            db.app_url(),
        ],
        "app.shape",
    );
    let deleted_a = delete_workspace_app_data(
        &mut client,
        &runtime,
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-del-a",
        APP_ID,
    )
    .await
    .unwrap();
    assert_eq!(deleted_a["status"], "removed");
    let purged = ops_json(&[
        "app-purge-schema",
        "--app",
        APP_ID,
        "--confirm",
        APP_ID,
        "--database-url",
        db.app_url(),
    ]);
    assert_eq!(purged["schemaPurged"], true);
    let gone: (i64, i64, bool) = {
        let row = client
            .query_one(
                "SELECT (SELECT count(*)::bigint FROM hivepost_platform.server_apps WHERE app_id = $1), \
                        (SELECT count(*)::bigint FROM hivepost_platform.server_app_migrations WHERE app_id = $1), \
                        to_regnamespace('hivepost_app_ref_catalog') IS NOT NULL",
                &[&APP_ID],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(gone, (0, 0, false));
    assert_eq!(
        server_audit_count(&mut client, "app.schema-purged", None).await,
        1
    );

    // 全量审计 detail 白名单与无正文泄露
    assert_audit_whitelist(&mut client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_08_reinstall_after_uninstall_retained_and_invalid_transitions() {
    let Some(db) = test_database("sap_08_reinstall").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;
    let runtime = builtin_registry();
    let registry_path = seed_registry_path();
    let dir10 = tmp.path().join("ref-1.0");
    write_ref_catalog_package(&dir10, "1.0.0").unwrap();
    let data_dir = tmp.path().join("data");
    let install_args = |cmd: &str| -> Vec<String> {
        vec![
            cmd.to_string(),
            "--package-dir".to_string(),
            dir10.to_string_lossy().to_string(),
            "--publisher-registry".to_string(),
            registry_path.to_string_lossy().to_string(),
            "--data-dir".to_string(),
            data_dir.to_string_lossy().to_string(),
            "--database-url".to_string(),
            db.app_url().to_string(),
        ]
    };
    let refs = install_args("app-install");
    let ref_strs: Vec<&str> = refs.iter().map(String::as_str).collect();
    ops_json(&ref_strs);
    seed_workspace_account(&mut client, WS_A, ACC_A, "workspace_owner").await;
    let valid_update = WorkspaceAppUpdate {
        enabled: true,
        consent: Some(true),
        granted_capabilities: Some(vec!["db.query".to_string()]),
        granted_data_domains: Some(vec!["app-data".to_string()]),
    };
    let _ = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-re-enable",
        &valid_update,
    )
    .await
    .unwrap();
    seed_catalog_data(&mut client, WS_A, "重装保留数据").await;

    let uninstalled = ops_json(&[
        "app-uninstall",
        "--app",
        APP_ID,
        "--confirm",
        APP_ID,
        "--database-url",
        db.app_url(),
    ]);
    assert_eq!(uninstalled["status"], "uninstalled_retained");
    // 保留态全局启停/工作区启用均拒绝
    ops_err(
        &[
            "app-enable",
            "--app",
            APP_ID,
            "--database-url",
            db.app_url(),
        ],
        "app.lifecycle",
    );
    ops_err(
        &[
            "app-disable",
            "--app",
            APP_ID,
            "--database-url",
            db.app_url(),
        ],
        "app.lifecycle",
    );
    ops_err(
        &["app-list", "--database-url", "not-a-url"],
        "platform.config",
    );
    let err = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-enable-retained",
        &WorkspaceAppUpdate {
            enabled: false,
            ..valid_update.clone()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "app.lifecycle");

    // 同包重装：status=installed、原 retained 工作区行→disabled（不自动启用）、数据保留
    let refs = install_args("app-install");
    let ref_strs: Vec<&str> = refs.iter().map(String::as_str).collect();
    let report = ops_json(&ref_strs);
    assert_eq!(report["operation"], "reinstall");
    assert_eq!(report["idempotent"], false);
    assert_eq!(report["fromVersion"], "1.0.0");
    assert_eq!(report["toVersion"], "1.0.0");
    let server_status: String = client
        .query_one(
            "SELECT status FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&APP_ID],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(server_status, "installed");
    let (wa_status, wa_version, _) = workspace_app_row(&mut client, WS_A, APP_ID).await.unwrap();
    assert_eq!(wa_status, "disabled");
    assert_eq!(wa_version.as_deref(), Some("1.0.0"));
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    let op_kinds: Vec<String> = client
        .query(
            "SELECT kind || ':' || status FROM hivepost_platform.server_app_operations \
             WHERE app_id = $1 ORDER BY started_at ASC, id ASC",
            &[&APP_ID],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get::<_, String>(0))
        .collect();
    assert!(op_kinds.contains(&"install:succeeded".to_string()));
    assert!(op_kinds.contains(&"uninstall:succeeded".to_string()));
    assert!(op_kinds.contains(&"reinstall:succeeded".to_string()));

    // 重装后须重新同意启用（disabled→enabled），数据仍保留
    let enabled = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-re-enable2",
        &valid_update,
    )
    .await
    .unwrap();
    assert_eq!(enabled["status"], "enabled");
    assert_eq!(
        server_audit_count(&mut client, "app.enabled", Some(WS_A)).await,
        2
    );
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    assert_audit_whitelist(&mut client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_08_failed_upgrade_destructive_gate_and_zero_residue_audits() {
    let Some(db) = test_database("sap_08_failed_upgrade").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;
    let runtime = builtin_registry();
    let registry_path = seed_registry_path();
    let dir10 = tmp.path().join("ref-1.0");
    write_ref_catalog_package(&dir10, "1.0.0").unwrap();
    let data_dir = tmp.path().join("data");
    {
        let pkg10 = verify_app_package(&dir10, &seed_registry()).unwrap();
        install_app_package(&mut client, &pkg10, false)
            .await
            .unwrap();
        // 直接写快照（CLI 入口也会自动写，此用例走引擎/CLI 混合）
        hivepost_server::platform::apps::write_app_snapshot(&dir10, &data_dir, &pkg10).unwrap();
    }
    seed_workspace_account(&mut client, WS_A, ACC_A, "workspace_owner").await;
    let valid_update = WorkspaceAppUpdate {
        enabled: true,
        consent: Some(true),
        granted_capabilities: Some(vec!["db.query".to_string()]),
        granted_data_domains: Some(vec!["app-data".to_string()]),
    };
    let _ = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-en",
        &valid_update,
    )
    .await
    .unwrap();
    seed_catalog_data(&mut client, WS_A, "升级失败保留数据").await;

    // 校验失败包：无新快照残留、实例失败审计与失败操作记录
    let bad_sig = tmp.path().join("bad-sig");
    write_ref_catalog_package(&bad_sig, "1.1.0").unwrap();
    fs::remove_file(bad_sig.join("hivepost-app.sig.json")).unwrap();
    {
        let args = vec![
            "app-upgrade",
            "--package-dir",
            bad_sig.to_str().unwrap(),
            "--publisher-registry",
            registry_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--database-url",
            db.app_url(),
        ];
        ops_err(&args, "app.signature-invalid");
    }
    assert_eq!(
        server_audit_count(&mut client, "app.upgrade-failed", None).await,
        1
    );

    // 迁移执行失败：事务回滚零 schema/数据残留，写失败操作/审计，旧版本/数据保留
    let broken = write_broken_sql_v11(tmp.path(), "broken-1.1");
    let broken_pkg = verify_app_package(&broken, &seed_registry()).unwrap();
    let broken_snapshot = data_dir
        .join("apps")
        .join(APP_ID)
        .join(&broken_pkg.artifact_sha256);
    assert!(!broken_snapshot.exists());
    {
        let args = vec![
            "app-upgrade",
            "--package-dir",
            broken.to_str().unwrap(),
            "--publisher-registry",
            registry_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--database-url",
            db.app_url(),
        ];
        ops_err(&args, "app.migration");
    }
    assert!(!broken_snapshot.exists(), "失败升级不得残留快照目录");
    let row = client
        .query_one(
            "SELECT version, schema_version, status FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&APP_ID],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "1.0.0");
    assert_eq!(row.get::<_, i32>(1), 1);
    assert_eq!(row.get::<_, String>(2), "installed");
    let priority_cols: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM information_schema.columns \
             WHERE table_schema = 'hivepost_app_ref_catalog' AND table_name = 'entries' \
               AND column_name = 'priority'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(priority_cols, 0);
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    let failed_upgrade_ops: Vec<(String, Option<String>)> = client
        .query(
            "SELECT status, error_code FROM hivepost_platform.server_app_operations \
             WHERE app_id = $1 AND kind = 'upgrade' ORDER BY started_at ASC, id ASC",
            &[&APP_ID],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert!(failed_upgrade_ops
        .iter()
        .any(|(status, code)| status == "failed" && code.as_deref() == Some("app.migration")));
    assert_eq!(
        server_audit_count(&mut client, "app.migration-failed", None).await,
        1
    );
    // 迁移失败后工作区保持 enabled 且旧版本可用
    let (wa_status, _, _) = workspace_app_row(&mut client, WS_A, APP_ID).await.unwrap();
    assert_eq!(wa_status, "enabled");

    // 破坏性迁移：缺确认/缺升级前备份/两者齐全
    let destr = write_destructive_v11(tmp.path(), "destr-1.1");
    let receipt = tmp.path().join("pre-upgrade-backup");
    write_synthetic_pre_upgrade_backup(&receipt);
    let upgrade_args = |extra: &[&str]| -> Vec<String> {
        let mut args = vec![
            "app-upgrade".to_string(),
            "--package-dir".to_string(),
            destr.to_string_lossy().to_string(),
            "--publisher-registry".to_string(),
            registry_path.to_string_lossy().to_string(),
            "--data-dir".to_string(),
            data_dir.to_string_lossy().to_string(),
            "--database-url".to_string(),
            db.app_url().to_string(),
        ];
        args.extend(extra.iter().map(|item| item.to_string()));
        args
    };
    {
        let args = upgrade_args(&[]);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        ops_err(&refs, "app.migration");
    }
    {
        let args = upgrade_args(&[
            "--confirm-destructive",
            "--pre-upgrade-backup",
            receipt.to_str().unwrap(),
        ]);
        // 先测只缺确认
        let mut only_backup = args.clone();
        only_backup.retain(|item| item != "--confirm-destructive");
        let refs: Vec<&str> = only_backup.iter().map(String::as_str).collect();
        ops_err(&refs, "app.migration");
    }
    {
        let args = upgrade_args(&["--confirm-destructive"]);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        ops_err(&refs, "app.migration");
    }
    {
        let args = upgrade_args(&[
            "--confirm-destructive",
            "--pre-upgrade-backup",
            receipt.to_str().unwrap(),
        ]);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let report = ops_json(&refs);
        assert_eq!(report["operation"], "upgrade");
        assert_eq!(report["toVersion"], "1.1.0");
    }
    let (wa_status, wa_version, _) = workspace_app_row(&mut client, WS_A, APP_ID).await.unwrap();
    assert_eq!(wa_status, "needs-reconsent");
    assert_eq!(wa_version.as_deref(), Some("1.0.0"));
    assert_eq!(
        server_audit_count(&mut client, "app.upgrade", None).await,
        1
    );
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    assert_audit_whitelist(&mut client).await;
}

// ───────────────────────── 钩子失败回滚/失败审计 ─────────────────────────

enum HookFailMode {
    ProvisionInsertThenFail,
    ProvisionPanic,
    ExportFail,
    DeleteAfterPartialDelete,
}

struct FailingHookModule {
    mode: HookFailMode,
}

#[async_trait]
impl AppModule for FailingHookModule {
    fn id(&self) -> &'static str {
        APP_ID
    }

    fn supported_versions(&self) -> &'static [&'static str] {
        &["1.0.0", "1.1.0"]
    }

    async fn handle_request(
        &self,
        _ctx: AppRequestContext<'_, '_, '_>,
    ) -> Result<AppResponse, PlatformError> {
        Err(PlatformError::new("app.not-found", "not used"))
    }

    async fn provision(&self, ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        match self.mode {
            HookFailMode::ProvisionInsertThenFail => {
                ctx.db()
                    .insert(
                        "categories",
                        &json!({
                            "id": "cat_0000000000000000",
                            "name": "半写入分类",
                            "created_by": ctx.account_id(),
                        }),
                    )
                    .await?;
                Err(PlatformError::new("app.migration", HOOK_MARKER))
            }
            HookFailMode::ProvisionPanic => panic!("S2D_HOOK_PANIC_SECRET"),
            _ => Ok(json!({"ok": true})),
        }
    }

    async fn export(&self, _ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        match self.mode {
            HookFailMode::ExportFail => Err(PlatformError::new("app.shape", HOOK_MARKER)),
            _ => Ok(json!({"categories": [], "entries": []})),
        }
    }

    async fn delete(&self, ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        match self.mode {
            HookFailMode::DeleteAfterPartialDelete => {
                let rows = ctx.db().list("entries", Some(10), Some(0)).await?;
                if let Some(row) = rows.first() {
                    let id = row["id"].as_str().unwrap();
                    let _ = ctx.db().delete("entries", &json!({"id": id})).await?;
                }
                Err(PlatformError::new("app.migration", HOOK_MARKER))
            }
            _ => Ok(json!({"categories": 0, "entries": 0})),
        }
    }
}

fn failing_runtime(mode: HookFailMode) -> AppRuntimeRegistry {
    let mut registry = AppRuntimeRegistry::new();
    registry.register(Arc::new(FailingHookModule { mode }));
    registry
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_09_hook_failures_rollback_and_audit_without_leaking_markers() {
    let Some(db) = test_database("sap_09_hook_failures").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;
    let runtime = builtin_registry();
    let registry_path = seed_registry_path();
    let dir10 = tmp.path().join("ref-1.0");
    write_ref_catalog_package(&dir10, "1.0.0").unwrap();
    let pkg = verify_app_package(&dir10, &seed_registry()).unwrap();
    install_app_package(&mut client, &pkg, false).await.unwrap();
    seed_workspace_account(&mut client, WS_A, ACC_A, "workspace_owner").await;
    let update = WorkspaceAppUpdate {
        enabled: true,
        consent: Some(true),
        granted_capabilities: Some(vec!["db.query".to_string()]),
        granted_data_domains: Some(vec!["app-data".to_string()]),
    };

    // provision 已写入半行后失败 → 事务回滚无分类/无 workspace_apps 行；审计脱敏且无正文
    let failing_provision = failing_runtime(HookFailMode::ProvisionInsertThenFail);
    let err = set_workspace_app(
        &mut client,
        &failing_provision,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-hook1",
        &update,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "app.hook");
    assert!(!err.message.contains(HOOK_MARKER));
    assert_eq!(workspace_app_count(&mut client, Some(WS_A)).await, 0);
    assert_eq!(app_count(&mut client, WS_A, "categories").await, 0);
    assert_eq!(
        server_audit_count(&mut client, "app.hook-failed", Some(WS_A)).await,
        1
    );
    let audit_text: String = {
        let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
            .await
            .unwrap();
        let text: String = tx
            .query_one(
                "SELECT detail::text FROM hivepost_platform.audit_events \
                 WHERE action = 'app.hook-failed' ORDER BY id DESC LIMIT 1",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        tx.commit().await.unwrap();
        text
    };
    assert!(audit_text.contains("app.hook"));
    assert!(!audit_text.contains(HOOK_MARKER));

    // provision panic → 仍折 app.hook，无半状态
    let panicking = failing_runtime(HookFailMode::ProvisionPanic);
    let err = set_workspace_app(
        &mut client,
        &panicking,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-hook2",
        &update,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "app.hook");
    assert!(!err.message.contains("S2D_HOOK_PANIC_SECRET"));
    assert_eq!(app_count(&mut client, WS_A, "categories").await, 0);

    // 正常启用并写入数据；禁用后导出/删除钩子失败均整体回滚并写 app.hook-failed
    let _ = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-enable",
        &update,
    )
    .await
    .unwrap();
    seed_catalog_data(&mut client, WS_A, "钩子回滚数据").await;
    let _ = set_workspace_app(
        &mut client,
        &runtime,
        Some(&registry_path),
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-disable",
        &WorkspaceAppUpdate {
            enabled: false,
            consent: None,
            granted_capabilities: None,
            granted_data_domains: None,
        },
    )
    .await
    .unwrap();
    let failing_export = failing_runtime(HookFailMode::ExportFail);
    let err = export_workspace_app(
        &mut client,
        &failing_export,
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-export-fail",
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "app.hook");
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    assert_eq!(
        server_audit_count(&mut client, "app.hook-failed", Some(WS_A)).await,
        3
    );

    // delete 钩子删除部分行后失败 → 整体回滚保留全部行且不删 workspace_apps 行
    let failing_delete = failing_runtime(HookFailMode::DeleteAfterPartialDelete);
    let err = delete_workspace_app_data(
        &mut client,
        &failing_delete,
        WS_A,
        APP_ID,
        ACC_A,
        "req-s2d-delete-fail",
        APP_ID,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "app.hook");
    assert_eq!(app_count(&mut client, WS_A, "entries").await, 1);
    assert_eq!(app_count(&mut client, WS_A, "categories").await, 2);
    let (status, _, _) = workspace_app_row(&mut client, WS_A, APP_ID).await.unwrap();
    assert_eq!(status, "disabled");
    assert_eq!(
        server_audit_count(&mut client, "app.hook-failed", Some(WS_A)).await,
        4
    );
    assert_audit_whitelist(&mut client).await;
}

// ───────────────────────── HTTP 管理/工作区治理/网关联动 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_08_http_admin_workspace_lifecycle_auth_roles_export_delete_and_corrupt_schema() {
    let Some(db) = test_database("sap_08_http").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let admin = setup_admin(&db, port).await;
    let dir10 = tmp.path().join("ref-1.0");
    write_ref_catalog_package(&dir10, "1.0.0").unwrap();
    {
        let registry_path = seed_registry_path();
        let args = [
            "app-install",
            "--package-dir",
            dir10.to_str().unwrap(),
            "--publisher-registry",
            registry_path.to_str().unwrap(),
            "--data-dir",
            server.data_dir.to_str().unwrap(),
            "--database-url",
            db.app_url(),
        ];
        ops_json(&args);
    }
    let ws_admin =
        create_account_session(port, &admin, "s2d_ws_admin", Some("workspace_admin"), false);
    let editor = create_account_session(
        port,
        &admin,
        "s2d_ws_editor",
        Some("workspace_editor"),
        false,
    );
    let viewer = create_account_session(
        port,
        &admin,
        "s2d_ws_viewer",
        Some("workspace_viewer"),
        false,
    );
    let nonmember = create_account_session(port, &admin, "s2d_nonmember", None, false);
    let other_admin = create_account_session(port, &admin, "s2d_other_admin", None, true);

    // 实例管理路由：仅实例管理员；详情含 manifest/迁移摘要/操作/下架状态，不含 SQL/正文
    let apps_resp = request_with_session(port, &admin, "GET", "/api/platform/admin/apps", None);
    assert_eq!(apps_resp.status, 200, "{}", apps_resp.text());
    let apps = apps_resp.json();
    assert_eq!(apps["apps"][0]["appId"], APP_ID);
    assert_eq!(apps["apps"][0]["status"], "installed");
    let detail = request_with_session(
        port,
        &admin,
        "GET",
        &format!("/api/platform/admin/apps/{APP_ID}"),
        None,
    );
    assert_eq!(detail.status, 200, "{}", detail.text());
    let detail_json = detail.json();
    assert_eq!(detail_json["manifest"]["id"], APP_ID);
    assert_eq!(detail_json["migrations"].as_array().unwrap().len(), 1);
    assert!(detail_json["migrations"][0].get("sql_text").is_none());
    assert_eq!(detail_json["registry"]["configured"], true);
    assert_eq!(detail_json["registry"]["delisted"], false);
    assert!(!detail.text().contains("CREATE TABLE"));
    let forbidden_admin =
        request_with_session(port, &editor, "GET", "/api/platform/admin/apps", None);
    assert_eq!(forbidden_admin.status, 403);
    let forbidden_admin2 = request_with_session(
        port,
        &other_admin,
        "GET",
        &format!("/api/platform/admin/apps/{APP_ID}"),
        None,
    );
    assert_eq!(forbidden_admin2.status, 200, "实例管理员可读详情");
    // 未兼任工作区成员的其他实例管理员不得读取工作区应用列表
    let other_admin_ws = request_with_session(
        port,
        &other_admin,
        "GET",
        &format!("/api/workspaces/{WS_DEFAULT}/apps"),
        None,
    );
    assert_eq!(other_admin_ws.status, 403);
    assert_eq!(other_admin_ws.code(), "workspace.forbidden");

    // 工作区列表：成员可读摘要；非成员 workspace.forbidden；不含授权细项
    let list_view = request_with_session(
        port,
        &viewer,
        "GET",
        &format!("/api/workspaces/{WS_DEFAULT}/apps"),
        None,
    );
    assert_eq!(list_view.status, 200, "{}", list_view.text());
    let list_json = list_view.json();
    assert_eq!(list_json["apps"][0]["appId"], APP_ID);
    assert!(list_json["apps"][0].get("workspaceStatus").is_none());
    assert!(!list_view.text().contains("grantedCapabilities"));
    assert!(!list_view.text().contains("consentSha256"));
    let list_nonmember = request_with_session(
        port,
        &nonmember,
        "GET",
        &format!("/api/workspaces/{WS_DEFAULT}/apps"),
        None,
    );
    assert_eq!(list_nonmember.status, 403);
    assert_eq!(list_nonmember.code(), "workspace.forbidden");

    // 角色门控：Editor/Viewer 不能启停；缺 CSRF 被守卫拒绝
    let app_path = format!("/api/workspaces/{WS_DEFAULT}/apps/{APP_ID}");
    let editor_enable = request_with_session(
        port,
        &editor,
        "PUT",
        &app_path,
        Some(&json!({
            "enabled": true,
            "consent": true,
            "grantedCapabilities": ["db.query"],
            "grantedDataDomains": ["app-data"]
        })),
    );
    assert_eq!(editor_enable.status, 403);
    assert_eq!(editor_enable.code(), "app.permission-denied");
    let viewer_disable = request_with_session(
        port,
        &viewer,
        "PUT",
        &app_path,
        Some(&json!({"enabled": false})),
    );
    assert_eq!(viewer_disable.status, 403);
    assert_eq!(viewer_disable.code(), "app.permission-denied");
    let no_csrf = http(
        port,
        "PUT",
        &app_path,
        &[
            ("Cookie".to_string(), ws_admin.cookie.clone()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ],
        Some(&json_bytes(&json!({
            "enabled": true,
            "consent": true,
            "grantedCapabilities": ["db.query"],
            "grantedDataDomains": ["app-data"]
        }))),
    );
    assert_eq!(no_csrf.status, 403);
    assert_eq!(no_csrf.code(), "auth.csrf");

    // Workspace admin 启用成功；重复启用幂等且 provision 不重复
    let enabled = request_with_session(
        port,
        &ws_admin,
        "PUT",
        &app_path,
        Some(&json!({
            "enabled": true,
            "consent": true,
            "grantedCapabilities": ["db.query"],
            "grantedDataDomains": ["app-data"]
        })),
    );
    assert_eq!(enabled.status, 200, "{}", enabled.text());
    assert_eq!(enabled.json()["status"], "enabled");
    assert_eq!(enabled.json()["enabledVersion"], "1.0.0");
    let enabled_again = request_with_session(
        port,
        &ws_admin,
        "PUT",
        &app_path,
        Some(&json!({
            "enabled": true,
            "consent": true,
            "grantedCapabilities": ["db.query"],
            "grantedDataDomains": ["app-data"]
        })),
    );
    assert_eq!(enabled_again.status, 200);
    let mut client = connect(db.app_url()).await;
    let (default_id, default_name) = {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_DEFAULT.to_string()))
            .await
            .unwrap();
        let rows = tx
            .query(
                "SELECT id, name FROM hivepost_app_ref_catalog.categories \
                 WHERE workspace_id = $1 ORDER BY id",
                &[&WS_DEFAULT],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        let value = (rows[0].get::<_, String>(0), rows[0].get::<_, String>(1));
        tx.commit().await.unwrap();
        value
    };
    assert_eq!(default_id, "cat_0000000000000000");
    assert_eq!(default_name, "默认分类");

    // 非法授权/未知字段拒绝且不改变已启用状态
    for (body, status, code) in [
        (
            json!({"enabled": true, "consent": false, "grantedCapabilities": ["db.query"], "grantedDataDomains": ["app-data"]}),
            400,
            "app.shape",
        ),
        (
            json!({"enabled": true, "consent": true, "grantedCapabilities": ["jobs"], "grantedDataDomains": ["app-data"]}),
            403,
            "app.capability-denied",
        ),
        (
            json!({"enabled": true, "consent": true, "grantedCapabilities": ["db.query"], "grantedDataDomains": ["vault"]}),
            403,
            "app.data-domain-denied",
        ),
        (
            json!({"enabled": true, "consent": true, "grantedCapabilities": ["db.query"], "grantedDataDomains": ["app-data"], "extra": 1}),
            400,
            "app.shape",
        ),
    ] {
        let resp = request_with_session(port, &ws_admin, "PUT", &app_path, Some(&body));
        assert_eq!(resp.status, status, "{body}: {}", resp.text());
        assert_eq!(resp.code(), code, "{body}");
    }

    // 经应用网关创建条目；导出为附件、no-store、不写日志正文
    let entries_path = format!("/api/apps/{APP_ID}/workspaces/{WS_DEFAULT}/entries");
    let created = request_with_session(
        port,
        &admin,
        "POST",
        &entries_path,
        Some(&json!({
            "categoryId": "cat_0000000000000000",
            "title": TITLE_MARKER,
            "body": BODY_MARKER,
            "status": "published"
        })),
    );
    assert_eq!(created.status, 201, "{}", created.text());
    let export_path = format!("/api/workspaces/{WS_DEFAULT}/apps/{APP_ID}/export");
    let exported = request_with_session(port, &admin, "POST", &export_path, Some(&json!({})));
    assert_eq!(exported.status, 200, "{}", exported.text());
    assert_eq!(
        exported.header("content-type").unwrap_or(""),
        "application/json"
    );
    assert_eq!(exported.header("cache-control").unwrap_or(""), "no-store");
    assert!(exported
        .header("content-disposition")
        .unwrap_or("")
        .starts_with("attachment; filename=\"hivepost-app-export-"));
    let export_json = exported.json();
    assert_eq!(export_json["format"], "hivepost-app-export");
    assert_eq!(export_json["data"]["entries"][0]["title"], TITLE_MARKER);
    let audit_exported: (String, Value) = {
        let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
            .await
            .unwrap();
        let row = tx
            .query_one(
                "SELECT detail::text, detail FROM hivepost_platform.audit_events \
                 WHERE action = 'app.exported' AND workspace_id = $1 \
                 ORDER BY id DESC LIMIT 1",
                &[&WS_DEFAULT],
            )
            .await
            .unwrap();
        let value = (row.get(0), row.get(1));
        tx.commit().await.unwrap();
        value
    };
    assert!(audit_detail_keys_whitelist(&audit_exported.1));
    assert!(!audit_exported.0.contains(TITLE_MARKER));
    assert!(!audit_exported.0.contains(BODY_MARKER));

    // schema/RLS 损坏：请求与导出均返回 app.migration（非 app.hook）并留失败审计
    {
        let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
            .await
            .unwrap();
        tx.batch_execute("ALTER TABLE hivepost_app_ref_catalog.entries DISABLE ROW LEVEL SECURITY")
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let corrupt_req = request_with_session(port, &admin, "GET", &entries_path, None);
    assert_eq!(corrupt_req.status, 500);
    assert_eq!(corrupt_req.code(), "app.migration");
    let corrupt_export = request_with_session(port, &admin, "POST", &export_path, Some(&json!({})));
    assert_eq!(corrupt_export.status, 500, "{}", corrupt_export.text());
    assert_eq!(corrupt_export.code(), "app.migration");
    assert_eq!(
        server_audit_count(&mut client, "app.migration-failed", Some(WS_DEFAULT)).await,
        2
    );
    {
        let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
            .await
            .unwrap();
        tx.batch_execute(
            "ALTER TABLE hivepost_app_ref_catalog.entries ENABLE ROW LEVEL SECURITY; \
             ALTER TABLE hivepost_app_ref_catalog.entries FORCE ROW LEVEL SECURITY",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let healthy = request_with_session(port, &admin, "GET", &entries_path, None);
    assert_eq!(healthy.status, 200, "{}", healthy.text());

    // Workspace admin 禁用（忽略授权字段）→ 网关 app.not-enabled；导出仍可用
    let disabled = request_with_session(
        port,
        &ws_admin,
        "PUT",
        &app_path,
        Some(&json!({
            "enabled": false,
            "consent": false,
            "grantedCapabilities": ["jobs"],
            "grantedDataDomains": ["vault"]
        })),
    );
    assert_eq!(disabled.status, 200, "{}", disabled.text());
    assert_eq!(disabled.json()["status"], "disabled");
    let gated = request_with_session(port, &admin, "GET", &entries_path, None);
    assert_eq!(gated.status, 403);
    assert_eq!(gated.code(), "app.not-enabled");
    let exported_disabled =
        request_with_session(port, &admin, "POST", &export_path, Some(&json!({})));
    assert_eq!(
        exported_disabled.status,
        200,
        "{}",
        exported_disabled.text()
    );

    // 显式删除数据：确认不符 app.shape；成功只删本工作区数据并保留 disabled 行
    let delete_path = format!("/api/workspaces/{WS_DEFAULT}/apps/{APP_ID}/delete-data");
    let wrong_confirm = request_with_session(
        port,
        &admin,
        "POST",
        &delete_path,
        Some(&json!({"confirm": "wrong"})),
    );
    assert_eq!(wrong_confirm.status, 400);
    assert_eq!(wrong_confirm.code(), "app.shape");
    let deleted = request_with_session(
        port,
        &admin,
        "POST",
        &delete_path,
        Some(&json!({"confirm": APP_ID})),
    );
    assert_eq!(deleted.status, 200, "{}", deleted.text());
    assert_eq!(deleted.json()["status"], "disabled");
    let (entries_left, cats_left) = scoped_app_counts(&mut client, WS_DEFAULT).await;
    let (wa_status, _, _) = workspace_app_row(&mut client, WS_DEFAULT, APP_ID)
        .await
        .unwrap();
    assert_eq!((entries_left, cats_left), (0, 0));
    assert_eq!(wa_status, "disabled");

    // 重新启用：重新写入同意并重建默认分类
    let re_enabled = request_with_session(
        port,
        &ws_admin,
        "PUT",
        &app_path,
        Some(&json!({
            "enabled": true,
            "consent": true,
            "grantedCapabilities": ["db.query"],
            "grantedDataDomains": ["app-data"]
        })),
    );
    assert_eq!(re_enabled.status, 200, "{}", re_enabled.text());
    let recreated = scoped_app_counts(&mut client, WS_DEFAULT).await.1;
    assert_eq!(recreated, 1);

    // 实例管理员全局禁用/恢复：业务网关停用，数据权利入口仍可用（工作区行不变）
    let admin_disable = request_with_session(
        port,
        &admin,
        "POST",
        &format!("/api/platform/admin/apps/{APP_ID}/disable"),
        Some(&json!({"disabled": true, "reason": "维护演练"})),
    );
    assert_eq!(admin_disable.status, 200, "{}", admin_disable.text());
    assert_eq!(admin_disable.json()["status"], "disabled");
    assert_eq!(admin_disable.json()["disabledReason"], "维护演练");
    let gated_global = request_with_session(port, &admin, "GET", &entries_path, None);
    assert_eq!(gated_global.status, 403);
    assert_eq!(gated_global.code(), "app.not-enabled");
    let export_global_disabled =
        request_with_session(port, &admin, "POST", &export_path, Some(&json!({})));
    assert_eq!(
        export_global_disabled.status,
        200,
        "{}",
        export_global_disabled.text()
    );
    let disable_again = request_with_session(
        port,
        &admin,
        "POST",
        &format!("/api/platform/admin/apps/{APP_ID}/disable"),
        Some(&json!({"disabled": true})),
    );
    assert_eq!(disable_again.status, 200);
    assert_eq!(disable_again.json()["idempotent"], true);
    let admin_enable = request_with_session(
        port,
        &admin,
        "POST",
        &format!("/api/platform/admin/apps/{APP_ID}/disable"),
        Some(&json!({"disabled": false})),
    );
    assert_eq!(admin_enable.status, 200, "{}", admin_enable.text());
    assert_eq!(admin_enable.json()["status"], "installed");

    // 全局卸载保留：工作区行 retained；网关停用/工作区重启用拒绝/导出删除可用
    let uninstall_path = format!("/api/platform/admin/apps/{APP_ID}/uninstall");
    let wrong_uninstall = request_with_session(
        port,
        &admin,
        "POST",
        &uninstall_path,
        Some(&json!({"confirm": "x"})),
    );
    assert_eq!(wrong_uninstall.status, 400);
    assert_eq!(wrong_uninstall.code(), "app.shape");
    let uninstalled = request_with_session(
        port,
        &admin,
        "POST",
        &uninstall_path,
        Some(&json!({"confirm": APP_ID})),
    );
    assert_eq!(uninstalled.status, 200, "{}", uninstalled.text());
    assert_eq!(uninstalled.json()["status"], "uninstalled_retained");
    let gated_uninstall = request_with_session(port, &admin, "GET", &entries_path, None);
    assert_eq!(gated_uninstall.status, 403);
    assert_eq!(gated_uninstall.code(), "app.not-enabled");
    let enable_retained = request_with_session(
        port,
        &ws_admin,
        "PUT",
        &app_path,
        Some(&json!({
            "enabled": true,
            "consent": true,
            "grantedCapabilities": ["db.query"],
            "grantedDataDomains": ["app-data"]
        })),
    );
    assert_eq!(enable_retained.status, 409);
    assert_eq!(enable_retained.code(), "app.lifecycle");
    let export_retained =
        request_with_session(port, &admin, "POST", &export_path, Some(&json!({})));
    assert_eq!(export_retained.status, 200, "{}", export_retained.text());
    let delete_retained = request_with_session(
        port,
        &admin,
        "POST",
        &delete_path,
        Some(&json!({"confirm": APP_ID})),
    );
    assert_eq!(delete_retained.status, 200, "{}", delete_retained.text());
    assert_eq!(delete_retained.json()["status"], "removed");
    assert_eq!(workspace_app_count(&mut client, Some(WS_DEFAULT)).await, 0);
    let uninstall_again = request_with_session(
        port,
        &admin,
        "POST",
        &uninstall_path,
        Some(&json!({"confirm": APP_ID})),
    );
    assert_eq!(uninstall_again.status, 200);
    assert_eq!(uninstall_again.json()["idempotent"], true);

    // 日志/错误/审计无正文/密钥泄露
    for log_path in [&server.stdout_log, &server.stderr_log] {
        let log = fs::read_to_string(log_path).unwrap_or_default();
        for marker in [
            TITLE_MARKER,
            BODY_MARKER,
            HOOK_MARKER,
            ACCOUNT_PASSWORD,
            ADMIN_PASSWORD,
        ] {
            assert!(
                !log.contains(marker),
                "日志 {} 泄露标记",
                log_path.display()
            );
        }
    }
    assert_audit_whitelist(&mut client).await;
}
