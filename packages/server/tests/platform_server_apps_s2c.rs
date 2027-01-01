//! S2-C Runtime A 通用分发与参考应用 `app-ref-catalog` API/页面真实 PG + HTTP 测试
//! （ADR 0109 §4/§5/§9/§10；用例命名映射 SAP-01..10）。
//! 夹具签名仅用仓库种子发布者密钥/种子注册表（仅测试，非生产信任根）。

mod support;

use async_trait::async_trait;
use hivepost_server::first_party_apps::builtin_registry;
use hivepost_server::platform::apps::http::error_http_status;
use hivepost_server::platform::apps::runtime::PLATFORM_APP_REQUEST_TIMEOUT;
use hivepost_server::platform::apps::{
    compute_app_consent_sha256, install_app_package, install_app_package_with_runtime,
    verify_app_package, write_app_snapshot, AppModule, AppRequestContext, AppResponse,
    AppRuntimeRegistry, VerifiedAppPackage,
};
use hivepost_server::platform::db::{begin_scoped_tx, DbScope, PlatformDb};
use hivepost_server::platform::migrations::{apply_migrations, PLATFORM_MIGRATIONS};
use hivepost_server::platform::web::PLATFORM_APP_CSP;
use hivepost_server::platform::PlatformError;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::apps::{repo_root, seed_registry, write_minimal_package, write_ref_catalog_package};
use support::pg::TestDatabase;
use tempfile::tempdir;
use tokio_postgres::{Client, NoTls};

const ADMIN_USERNAME: &str = "s2c_admin";
const ADMIN_PASSWORD: &str = "S2cAdminPass123!";
const ACCOUNT_PASSWORD: &str = "SynthPass123!";
const APP_ID: &str = "app-ref-catalog";
const WS_DEFAULT: &str = "ws_default";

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

#[track_caller]
fn expect_code<T>(result: Result<T, PlatformError>, code: &str) {
    match result {
        Err(error) => assert_eq!(
            error.code, code,
            "期望错误码 {code}，实际 {}：{}",
            error.code, error.message
        ),
        Ok(_) => panic!("期望错误码 {code}，实际成功"),
    }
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
    token: String,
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
        token,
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
    // 本文件验证旧 S0 ws_default 工作区上的应用包路径：空白档建实例后显式建立 legacy_seed ws_default 夹具。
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
    tx.execute(
        "UPDATE hivepost_platform.sessions SET workspace_id = 'ws_default'
         WHERE account_id = $1 AND revoked_at IS NULL",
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
        token,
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

fn api_path(workspace_id: &str, app_id: &str, rest: &str) -> String {
    format!("/api/apps/{app_id}/workspaces/{workspace_id}/{rest}")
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

// ───────────────────────── 应用安装/工作区数据夹具 ─────────────────────────

async fn install_ref_package(
    db: &TestDatabase,
    data_dir: &Path,
    tmp: &Path,
    version: &str,
) -> (String, VerifiedAppPackage) {
    let dir = tmp.join(format!("ref-{version}"));
    write_ref_catalog_package(&dir, version).unwrap();
    let package = verify_app_package(&dir, &seed_registry()).unwrap();
    let mut client = connect(db.app_url()).await;
    install_app_package(&mut client, &package, false)
        .await
        .unwrap();
    write_app_snapshot(&dir, data_dir, &package).unwrap();
    let root = hivepost_server::platform::apps::snapshot_root(
        data_dir,
        &package.manifest.id,
        &package.artifact_sha256,
    )
    .unwrap();
    (root.to_string_lossy().to_string(), package)
}

async fn enable_ref_app(
    db: &TestDatabase,
    workspace_id: &str,
    account_id: &str,
    manifest: &hivepost_server::platform::apps::AppManifest,
    granted: &[&str],
) {
    let mut client = connect(db.app_url()).await;
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut client,
        &hivepost_server::platform::db::DbScope::Maintenance,
    )
    .await
    .unwrap();
    let consent = compute_app_consent_sha256(manifest).unwrap();
    let granted_value = json!(granted);
    tx.execute(
        "INSERT INTO hivepost_platform.workspace_apps \
         (workspace_id, app_id, status, enabled_version, consent_sha256, granted_capabilities, \
          granted_data_domains, consented_by, consented_at, updated_by) \
         VALUES ($1, $2, 'enabled', $3, $4, $5, '[\"app-data\"]'::jsonb, $6, now(), $6) \
         ON CONFLICT (workspace_id, app_id) DO UPDATE SET status = 'enabled', \
          enabled_version = EXCLUDED.enabled_version, consent_sha256 = EXCLUDED.consent_sha256, \
          granted_capabilities = EXCLUDED.granted_capabilities, \
          granted_data_domains = EXCLUDED.granted_data_domains, \
          consented_by = EXCLUDED.consented_by, consented_at = now(), \
          updated_by = EXCLUDED.updated_by, updated_at = now()",
        &[
            &workspace_id,
            &manifest.id,
            &manifest.version,
            &consent,
            &granted_value,
            &account_id,
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn set_workspace_app_state(
    db: &TestDatabase,
    workspace_id: &str,
    app_id: &str,
    status: &str,
    enabled_version: Option<&str>,
    consent: Option<&str>,
    granted: Option<Value>,
) {
    let mut client = connect(db.app_url()).await;
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut client,
        &hivepost_server::platform::db::DbScope::Maintenance,
    )
    .await
    .unwrap();
    tx.execute(
        "UPDATE hivepost_platform.workspace_apps SET status = $3, enabled_version = $4, \
         consent_sha256 = $5, granted_capabilities = COALESCE($6, granted_capabilities), \
         updated_at = now() WHERE workspace_id = $1 AND app_id = $2",
        &[
            &workspace_id,
            &app_id,
            &status,
            &enabled_version,
            &consent,
            &granted,
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn set_server_app_status(db: &TestDatabase, app_id: &str, status: &str) {
    let mut client = connect(db.app_url()).await;
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut client,
        &hivepost_server::platform::db::DbScope::Maintenance,
    )
    .await
    .unwrap();
    if status == "uninstalled_retained" {
        tx.execute(
            "UPDATE hivepost_platform.server_apps SET status = 'uninstalled_retained', \
             uninstalled_at = now(), updated_at = now() WHERE app_id = $1",
            &[&app_id],
        )
        .await
        .unwrap();
    } else {
        tx.execute(
            "UPDATE hivepost_platform.server_apps SET status = $2, uninstalled_at = NULL, \
             updated_at = now() WHERE app_id = $1",
            &[&app_id, &status],
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

async fn seed_extra_workspace(
    db: &TestDatabase,
    workspace_id: &str,
    slug: &str,
    account_id: &str,
    role_id: &str,
    status: &str,
    content_restricted: bool,
) {
    let mut client = connect(db.app_url()).await;
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut client,
        &hivepost_server::platform::db::DbScope::Maintenance,
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspaces (id, slug, name, status, content_restricted) \
         VALUES ($1, $2, $1, $3, $4) ON CONFLICT (id) DO NOTHING",
        &[&workspace_id, &slug, &status, &content_restricted],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspace_memberships \
         (workspace_id, account_id, role_id, granted_by, status) \
         VALUES ($1, $2, $3, $2, 'active') \
         ON CONFLICT (workspace_id, account_id) DO UPDATE SET role_id = EXCLUDED.role_id, \
          status = 'active', removed_at = NULL, updated_at = now()",
        &[&workspace_id, &account_id, &role_id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn app_table_count(db: &TestDatabase, workspace_id: &str, table: &str) -> i64 {
    let mut client = connect(db.app_url()).await;
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut client,
        &hivepost_server::platform::db::DbScope::Workspace(workspace_id.to_string()),
    )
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

// ───────────────────────── 版本受限测试模块 ─────────────────────────

struct VersionLimitedModule {
    versions: &'static [&'static str],
}

#[async_trait]
impl AppModule for VersionLimitedModule {
    fn id(&self) -> &'static str {
        "app-ref-catalog"
    }

    fn supported_versions(&self) -> &'static [&'static str] {
        self.versions
    }

    async fn handle_request(
        &self,
        _ctx: AppRequestContext<'_, '_, '_>,
    ) -> Result<AppResponse, PlatformError> {
        Err(PlatformError::new(
            "app.not-found",
            "version-limited module",
        ))
    }
}

// ───────────────────────── SAP-01 Runtime A 模块注册/版本/不假安装 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_01_runtime_a_registry_module_version_match_and_no_fake_install() {
    let Some(db) = test_database("sap_01_runtime_registry").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;

    let builtin = builtin_registry();
    let module = builtin.module(APP_ID).expect("参考应用模块必须编入服务端");
    assert_eq!(module.id(), APP_ID);
    assert_eq!(module.supported_versions(), &["1.0.0", "1.1.0"]);

    let dir10 = tmp.path().join("ref10");
    write_ref_catalog_package(&dir10, "1.0.0").unwrap();
    let pkg10 = verify_app_package(&dir10, &seed_registry()).unwrap();
    let dir11 = tmp.path().join("ref11");
    write_ref_catalog_package(&dir11, "1.1.0").unwrap();
    let pkg11 = verify_app_package(&dir11, &seed_registry()).unwrap();
    assert!(builtin.validate_module(&pkg10.manifest).is_ok());
    assert!(builtin.validate_module(&pkg11.manifest).is_ok());

    // 未编入模块：app.compat 且零记录/零 schema（不能假安装）
    let empty = AppRuntimeRegistry::new();
    expect_code(
        install_app_package_with_runtime(&mut client, &pkg10, false, &empty).await,
        "app.compat",
    );
    let residue = client
        .query_one(
            "SELECT (SELECT count(*) FROM hivepost_platform.server_apps WHERE app_id = $1), \
                    to_regnamespace('hivepost_app_ref_catalog') IS NOT NULL, \
                    (SELECT count(*) FROM hivepost_platform.server_app_migrations WHERE app_id = $1)",
            &[&APP_ID],
        )
        .await
        .unwrap();
    assert_eq!(residue.get::<_, i64>(0), 0);
    assert!(!residue.get::<_, bool>(1));
    assert_eq!(residue.get::<_, i64>(2), 0);

    // 模块只支持 1.0.0：1.1.0 安装 app.compat 不落假记录；1.0.0 可安装
    let mut limited = AppRuntimeRegistry::new();
    limited.register(Arc::new(VersionLimitedModule {
        versions: &["1.0.0"],
    }));
    expect_code(
        install_app_package_with_runtime(&mut client, &pkg11, false, &limited).await,
        "app.compat",
    );
    let residue = client
        .query_one(
            "SELECT (SELECT count(*) FROM hivepost_platform.server_apps WHERE app_id = $1), \
                    to_regnamespace('hivepost_app_ref_catalog') IS NOT NULL",
            &[&APP_ID],
        )
        .await
        .unwrap();
    assert_eq!(residue.get::<_, i64>(0), 0);
    assert!(!residue.get::<_, bool>(1));

    let report = install_app_package_with_runtime(&mut client, &pkg10, false, &limited)
        .await
        .unwrap();
    assert_eq!(report.to_version, "1.0.0");
    assert_eq!(report.schema_version, 1);

    // 升级到模块不支持版本：app.compat 且旧版本记录/schema 不变
    expect_code(
        install_app_package_with_runtime(&mut client, &pkg11, false, &limited).await,
        "app.compat",
    );
    let row = client
        .query_one(
            "SELECT version, schema_version FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&APP_ID],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "1.0.0");
    assert_eq!(row.get::<_, i32>(1), 1);
    let priority_columns: i64 = client
        .query_one(
            "SELECT count(*) FROM information_schema.columns \
             WHERE table_schema = 'hivepost_app_ref_catalog' AND table_name = 'entries' \
               AND column_name = 'priority'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(priority_columns, 0);

    // 清单 entry.runtimeModule 与 id 不一致：严格解析拒绝（app.install-invalid）
    let mut mismatch: Value =
        serde_json::from_slice(&fs::read(dir10.join("hivepost-app.json")).unwrap()).unwrap();
    mismatch["entry"]["runtimeModule"] = json!("app-other-module");
    let parsed = hivepost_server::platform::apps::parse_app_manifest_shape(
        &serde_json::to_vec(&mismatch).unwrap(),
    );
    expect_code(parsed, "app.install-invalid");
}

// ───────────────────────── SAP-02 网关鉴权/Host/Origin/成员/跨工作区 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_02_gateway_auth_csrf_host_origin_membership_and_workspace_gates() {
    let Some(db) = test_database("sap_02_gateway_auth").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let admin = setup_admin(&db, port).await;
    let (_, package) = install_ref_package(&db, &server.data_dir, tmp.path(), "1.0.0").await;
    enable_ref_app(
        &db,
        WS_DEFAULT,
        &admin.account_id,
        &package.manifest,
        &["db.query"],
    )
    .await;

    // 未登录 API → 401 auth.required
    let unauth = http(
        port,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        &[],
        None,
    );
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.code(), "auth.required");

    // 无 CSRF 的写请求 → 403 auth.csrf
    let payload = json_bytes(&json!({"name": "缺少CSRF"}));
    let no_csrf = http(
        port,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        &[
            ("Cookie".to_string(), admin.cookie.clone()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ],
        Some(&payload),
    );
    assert_eq!(no_csrf.status, 403);
    assert_eq!(no_csrf.code(), "auth.csrf");

    // 错误 Content-Type → 415 auth.content-type
    let bad_ct = http(
        port,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        &[
            ("Cookie".to_string(), admin.cookie.clone()),
            ("X-Hivepost-CSRF".to_string(), admin.csrf.clone()),
            ("Content-Type".to_string(), "text/plain".to_string()),
        ],
        Some(&payload),
    );
    assert_eq!(bad_ct.status, 415);
    assert_eq!(bad_ct.code(), "auth.content-type");

    // 错误 Host → 403 auth.host；错误 Origin → 403 auth.origin
    let bad_host = http(
        port,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        &[
            ("Cookie".to_string(), admin.cookie.clone()),
            ("Host".to_string(), "evil.example".to_string()),
        ],
        None,
    );
    assert_eq!(bad_host.status, 403);
    assert_eq!(bad_host.code(), "auth.host");
    let bad_origin = http(
        port,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        &[
            ("Cookie".to_string(), admin.cookie.clone()),
            ("Origin".to_string(), "https://evil.example".to_string()),
        ],
        None,
    );
    assert_eq!(bad_origin.status, 403);
    assert_eq!(bad_origin.code(), "auth.origin");

    // 正常成员访问
    let ok = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(ok.status, 200, "{}", ok.text());

    // 非成员普通账号 → workspace.forbidden（不泄露工作区/应用存在性）
    let non_member = create_account_session(port, &admin, "s2c_nonmember", None, false);
    let denied = request_with_session(
        port,
        &non_member,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(denied.status, 403);
    assert_eq!(denied.code(), "workspace.forbidden");

    // 未兼任工作区角色的实例管理员不继承工作区角色/数据访问
    let other_admin = create_account_session(port, &admin, "s2c_other_admin", None, true);
    let denied = request_with_session(
        port,
        &other_admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(denied.status, 403);
    assert_eq!(denied.code(), "workspace.forbidden");

    // 跨工作区：账号属于 B 但访问 A → workspace.forbidden；实例管理员非 B 成员访问 B 也拒绝
    let owner_b = create_account_session(port, &admin, "s2c_owner_b", None, false);
    seed_extra_workspace(
        &db,
        "ws_s2c_beta",
        "s2c-beta",
        &owner_b.account_id,
        "workspace_owner",
        "active",
        false,
    )
    .await;
    let cross = request_with_session(
        port,
        &owner_b,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(cross.status, 403);
    assert_eq!(cross.code(), "workspace.forbidden");
    let admin_beta = request_with_session(
        port,
        &admin,
        "GET",
        &api_path("ws_s2c_beta", APP_ID, "entries"),
        None,
    );
    assert_eq!(admin_beta.status, 403);
    assert_eq!(admin_beta.code(), "workspace.forbidden");

    // B 中已安装但未启用 → app.not-enabled
    let not_enabled = request_with_session(
        port,
        &owner_b,
        "GET",
        &api_path("ws_s2c_beta", APP_ID, "entries"),
        None,
    );
    assert_eq!(not_enabled.status, 403);
    assert_eq!(not_enabled.code(), "app.not-enabled");

    // 未知工作区 → workspace.forbidden
    let unknown_ws = request_with_session(
        port,
        &admin,
        "GET",
        &api_path("ws_s2c_missing", APP_ID, "entries"),
        None,
    );
    assert_eq!(unknown_ws.status, 403);
    assert_eq!(unknown_ws.code(), "workspace.forbidden");

    // 已删除/内容受限工作区 → 410 workspace.deleted
    for (ws, restricted) in [("ws_s2c_deleted", false), ("ws_s2c_restricted", true)] {
        seed_extra_workspace(
            &db,
            ws,
            &ws.replace('_', "-"),
            &admin.account_id,
            "workspace_owner",
            if restricted { "active" } else { "deleted" },
            restricted,
        )
        .await;
        let deleted =
            request_with_session(port, &admin, "GET", &api_path(ws, APP_ID, "entries"), None);
        assert_eq!(deleted.status, 410);
        assert_eq!(deleted.code(), "workspace.deleted");
    }

    // 未知应用 → app.not-found
    let unknown_app = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, "app-s2c-missing", "entries"),
        None,
    );
    assert_eq!(unknown_app.status, 404);
    assert_eq!(unknown_app.code(), "app.not-found");

    // 页面未登录 → 302 /login?next=...；非成员 → 403 workspace.forbidden
    let page_path = format!("/apps/{WS_DEFAULT}/{APP_ID}");
    let page_unauth = http(port, "GET", &page_path, &[], None);
    assert_eq!(page_unauth.status, 302);
    let location = page_unauth.header("location").unwrap_or("");
    assert!(location.starts_with("/login?next="), "location={location}");
    let page_nonmember = request_with_session(port, &non_member, "GET", &page_path, None);
    assert_eq!(page_nonmember.status, 403);
    assert_eq!(page_nonmember.code(), "workspace.forbidden");
}

// ───────────────────────── SAP-03 启停/重同意/路由/角色/能力门控 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_03_gateway_enabled_route_role_permission_and_capability_gates() {
    let Some(db) = test_database("sap_03_gateway_gates").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let admin = setup_admin(&db, port).await;
    let (_, package) = install_ref_package(&db, &server.data_dir, tmp.path(), "1.0.0").await;
    let manifest = package.manifest.clone();
    let consent = compute_app_consent_sha256(&manifest).unwrap();
    enable_ref_app(&db, WS_DEFAULT, &admin.account_id, &manifest, &["db.query"]).await;

    // 未启用/禁用/重同意/保留/版本不符 → app.not-enabled
    for (label, status, version, consent_value) in [
        ("disabled", "disabled", None, None),
        (
            "needs-reconsent",
            "needs-reconsent",
            Some("1.0.0"),
            Some(consent.as_str()),
        ),
        (
            "retained",
            "retained",
            Some("1.0.0"),
            Some(consent.as_str()),
        ),
        (
            "version-mismatch",
            "enabled",
            Some("0.9.0"),
            Some(consent.as_str()),
        ),
    ] {
        set_workspace_app_state(
            &db,
            WS_DEFAULT,
            APP_ID,
            status,
            version,
            consent_value,
            None,
        )
        .await;
        let resp = request_with_session(
            port,
            &admin,
            "GET",
            &api_path(WS_DEFAULT, APP_ID, "entries"),
            None,
        );
        assert_eq!(resp.status, 403, "{label}: {}", resp.text());
        assert_eq!(resp.code(), "app.not-enabled", "{label}");
    }
    enable_ref_app(&db, WS_DEFAULT, &admin.account_id, &manifest, &["db.query"]).await;

    // 实例全局禁用/卸载保留 → app.not-enabled；恢复后可用
    set_server_app_status(&db, APP_ID, "disabled").await;
    let resp = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(resp.status, 403);
    assert_eq!(resp.code(), "app.not-enabled");
    set_server_app_status(&db, APP_ID, "uninstalled_retained").await;
    let resp = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(resp.status, 403);
    assert_eq!(resp.code(), "app.not-enabled");
    set_server_app_status(&db, APP_ID, "installed").await;
    let resp = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(resp.status, 200, "{}", resp.text());

    // 未声明路由/方法 → app.not-found
    let empty_body = json!({});
    for (method, rest) in [
        ("GET", "unknown"),
        ("POST", "categories/extra"),
        ("DELETE", "categories"),
        ("PUT", "entries"),
        ("PATCH", "entries/ent_0000000000000001/priority"),
    ] {
        let body = if method == "GET" {
            None
        } else {
            Some(&empty_body)
        };
        let resp = request_with_session(
            port,
            &admin,
            method,
            &api_path(WS_DEFAULT, APP_ID, rest),
            body,
        );
        assert_eq!(resp.status, 404, "{method} {rest}: {}", resp.text());
        assert_eq!(resp.code(), "app.not-found", "{method} {rest}");
    }
    // 路径穿越/非法段 → app.not-found
    for rest in ["../entries", "entries/..", "entries//x", "entries%2f"] {
        let resp = request_with_session(
            port,
            &admin,
            "GET",
            &api_path(WS_DEFAULT, APP_ID, rest),
            None,
        );
        assert_eq!(resp.status, 404, "rest={rest}: {}", resp.text());
        assert_eq!(resp.code(), "app.not-found", "rest={rest}");
    }

    // 角色裁剪：viewer / contributor / manager / owner
    let viewer =
        create_account_session(port, &admin, "s2c_viewer", Some("workspace_viewer"), false);
    let contributor = create_account_session(
        port,
        &admin,
        "s2c_contributor",
        Some("workspace_editor"),
        false,
    );
    let manager =
        create_account_session(port, &admin, "s2c_manager", Some("workspace_admin"), false);

    // viewer 只读；写请求以下均 403 app.permission-denied
    let got = request_with_session(
        port,
        &viewer,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(got.status, 200, "{}", got.text());
    for (method, rest, body) in [
        ("POST", "categories", Some(json!({"name": "viewer-denied"}))),
        (
            "POST",
            "entries",
            Some(json!({"categoryId": "cat_0000000000000001", "title": "x"})),
        ),
        (
            "PATCH",
            "entries/ent_0000000000000001",
            Some(json!({"title": "x"})),
        ),
        ("DELETE", "entries/ent_0000000000000001", None),
    ] {
        let resp = request_with_session(
            port,
            &viewer,
            method,
            &api_path(WS_DEFAULT, APP_ID, rest),
            body.as_ref(),
        );
        assert_eq!(resp.status, 403, "viewer {method} {rest}: {}", resp.text());
        assert_eq!(resp.code(), "app.permission-denied");
    }

    // contributor 可创建分类/条目/更新，但无 delete 权限
    let created_cat = request_with_session(
        port,
        &contributor,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        Some(&json!({"name": "贡献者分类"})),
    );
    assert_eq!(created_cat.status, 201, "{}", created_cat.text());
    let cat_id = created_cat.json()["category"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let created_entry = request_with_session(
        port,
        &contributor,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        Some(&json!({
            "categoryId": cat_id,
            "title": "贡献者条目",
            "body": "正文",
            "status": "draft"
        })),
    );
    assert_eq!(created_entry.status, 201, "{}", created_entry.text());
    let entry_id = created_entry.json()["entry"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let patched = request_with_session(
        port,
        &contributor,
        "PATCH",
        &api_path(WS_DEFAULT, APP_ID, &format!("entries/{entry_id}")),
        Some(&json!({"title": "贡献者更新"})),
    );
    assert_eq!(patched.status, 200, "{}", patched.text());
    let denied_delete = request_with_session(
        port,
        &contributor,
        "DELETE",
        &api_path(WS_DEFAULT, APP_ID, &format!("entries/{entry_id}")),
        None,
    );
    assert_eq!(denied_delete.status, 403);
    assert_eq!(denied_delete.code(), "app.permission-denied");

    // manager（admin 基础角色）可删除
    let deleted = request_with_session(
        port,
        &manager,
        "DELETE",
        &api_path(WS_DEFAULT, APP_ID, &format!("entries/{entry_id}")),
        None,
    );
    assert_eq!(deleted.status, 200, "{}", deleted.text());

    // 能力未授权：granted=[] → 路由/角色通过后 SDK 拒绝 app.capability-denied
    set_workspace_app_state(
        &db,
        WS_DEFAULT,
        APP_ID,
        "enabled",
        Some("1.0.0"),
        Some(&consent),
        Some(json!([])),
    )
    .await;
    let resp = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(resp.status, 403);
    assert_eq!(resp.code(), "app.capability-denied");
    // 授权包含未声明/白名单外能力 → 网关 capability-denied
    set_workspace_app_state(
        &db,
        WS_DEFAULT,
        APP_ID,
        "enabled",
        Some("1.0.0"),
        Some(&consent),
        Some(json!(["jobs"])),
    )
    .await;
    let resp = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(resp.status, 403);
    assert_eq!(resp.code(), "app.capability-denied");
    enable_ref_app(&db, WS_DEFAULT, &admin.account_id, &manifest, &["db.query"]).await;

    // 请求体超 maxRequestBytes（65536）→ 413 app.quota；畸形 JSON/未知字段 → 400 app.shape
    let huge = "x".repeat(70_000);
    let quota_resp = request_with_session(
        port,
        &admin,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        Some(&json!({"name": huge})),
    );
    assert_eq!(quota_resp.status, 413);
    assert_eq!(quota_resp.code(), "app.quota");
    let malformed = http(
        port,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        &[
            ("Cookie".to_string(), admin.cookie.clone()),
            ("X-Hivepost-CSRF".to_string(), admin.csrf.clone()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ],
        Some(b"{not-json"),
    );
    assert_eq!(malformed.status, 400);
    assert_eq!(malformed.code(), "app.shape");
    let unknown_field = request_with_session(
        port,
        &admin,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        Some(&json!({"name": "ok", "secret": "SHOULD_NOT_ECHO"})),
    );
    assert_eq!(unknown_field.status, 400);
    assert_eq!(unknown_field.code(), "app.shape");
    assert!(!unknown_field.text().contains("SHOULD_NOT_ECHO"));
}

// ───────────────────────── SAP-04 参考应用 CRUD/分页/约束/校验 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_04_reference_catalog_crud_pagination_validation_and_constraints() {
    let Some(db) = test_database("sap_04_ref_crud").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let admin = setup_admin(&db, port).await;
    let (_, package) = install_ref_package(&db, &server.data_dir, tmp.path(), "1.0.0").await;
    enable_ref_app(
        &db,
        WS_DEFAULT,
        &admin.account_id,
        &package.manifest,
        &["db.query"],
    )
    .await;

    // 创建分类
    let created = request_with_session(
        port,
        &admin,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        Some(&json!({"name": "分类 Alpha"})),
    );
    assert_eq!(created.status, 201, "{}", created.text());
    let category = created.json()["category"].clone();
    let cat_id = category["id"].as_str().unwrap().to_string();
    assert!(cat_id.starts_with("cat_") && cat_id.len() == 20);
    assert_eq!(category["name"], "分类 Alpha");
    assert_eq!(category["created_by"], admin.account_id.as_str());
    assert!(category.get("workspace_id").is_none());

    // 唯一约束（忽略大小写）与输入校验
    let dup = request_with_session(
        port,
        &admin,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        Some(&json!({"name": "分类 alpha"})),
    );
    assert_eq!(dup.status, 400);
    assert_eq!(dup.code(), "app.shape");
    for body in [
        json!({"name": ""}),
        json!({"name": "x".repeat(81)}),
        json!({"name": "ok", "extra": true}),
        json!({}),
        json!({"name": 123}),
    ] {
        let resp = request_with_session(
            port,
            &admin,
            "POST",
            &api_path(WS_DEFAULT, APP_ID, "categories"),
            Some(&body),
        );
        assert_eq!(resp.status, 400, "body={body}: {}", resp.text());
        assert_eq!(resp.code(), "app.shape");
    }

    // 列分类
    let listed = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        None,
    );
    assert_eq!(listed.status, 200);
    let categories = listed.json()["categories"].as_array().unwrap().clone();
    assert_eq!(categories.len(), 1);
    assert_eq!(categories[0]["id"], cat_id.as_str());

    // 创建 3 个条目，测试默认值与分页
    let mut entry_ids = Vec::new();
    for idx in 0..3 {
        let body = json!({
            "categoryId": cat_id,
            "title": format!("条目 {idx}"),
            "body": format!("正文 {idx}"),
            "status": if idx == 0 { "published" } else { "draft" }
        });
        let resp = request_with_session(
            port,
            &admin,
            "POST",
            &api_path(WS_DEFAULT, APP_ID, "entries"),
            Some(&body),
        );
        assert_eq!(resp.status, 201, "{}", resp.text());
        let entry = resp.json()["entry"].clone();
        let id = entry["id"].as_str().unwrap().to_string();
        assert!(id.starts_with("ent_") && id.len() == 20);
        assert_eq!(entry["category_id"], cat_id.as_str());
        assert_eq!(entry["created_by"], admin.account_id.as_str());
        assert_eq!(entry["updated_by"], admin.account_id.as_str());
        assert!(entry.get("workspace_id").is_none());
        assert!(entry.get("priority").is_none());
        entry_ids.push(id);
    }

    // 条目输入校验/约束错误脱敏（不泄露存在性/SQL/列名）
    for body in [
        json!({"title": "缺分类"}),
        json!({"categoryId": "cat_00000000000000aa", "title": "不存在分类"}),
        json!({"categoryId": "bad", "title": "格式错误"}),
        json!({"categoryId": cat_id, "title": ""}),
        json!({"categoryId": cat_id, "title": "x".repeat(161)}),
        json!({"categoryId": cat_id, "title": "ok", "body": "b".repeat(10_001)}),
        json!({"categoryId": cat_id, "title": "ok", "status": "archived"}),
        json!({"categoryId": cat_id, "title": "ok", "extra": "marker"}),
        json!({"categoryId": cat_id, "title": "ok", "priority": 3}),
    ] {
        let resp = request_with_session(
            port,
            &admin,
            "POST",
            &api_path(WS_DEFAULT, APP_ID, "entries"),
            Some(&body),
        );
        assert_eq!(resp.status, 400, "body={body}: {}", resp.text());
        assert_eq!(resp.code(), "app.shape");
        let text = resp.text();
        assert!(!text.contains("marker"));
        assert!(!text.contains("hivepost_app_ref_catalog"));
        assert!(!text.contains("entries"));
    }

    // 分页 limit ≤ 100/offset 与非法查询参数
    let page1 = request_with_session(
        port,
        &admin,
        "GET",
        &format!(
            "{}?limit=2&offset=0",
            api_path(WS_DEFAULT, APP_ID, "entries")
        ),
        None,
    );
    assert_eq!(page1.status, 200, "{}", page1.text());
    let value1 = page1.json();
    assert_eq!(value1["limit"], 2);
    assert_eq!(value1["offset"], 0);
    assert_eq!(value1["total"], 3);
    let page_entries = value1["entries"].as_array().unwrap().clone();
    assert_eq!(page_entries.len(), 2);
    let page2 = request_with_session(
        port,
        &admin,
        "GET",
        &format!(
            "{}?limit=2&offset=2",
            api_path(WS_DEFAULT, APP_ID, "entries")
        ),
        None,
    );
    assert_eq!(page2.status, 200);
    assert_eq!(page2.json()["entries"].as_array().unwrap().len(), 1);
    for query in [
        "limit=0",
        "limit=101",
        "limit=abc",
        "limit=-1",
        "offset=-1",
        "offset=abc",
        "limit=1&extra=1",
    ] {
        let resp = request_with_session(
            port,
            &admin,
            "GET",
            &format!("/api/apps/{APP_ID}/workspaces/{WS_DEFAULT}/entries?{query}"),
            None,
        );
        assert_eq!(resp.status, 400, "query={query}: {}", resp.text());
        assert_eq!(resp.code(), "app.shape");
    }

    // 单条读取/更新/删除
    let first_id = entry_ids[0].clone();
    let got = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, &format!("entries/{first_id}")),
        None,
    );
    assert_eq!(got.status, 200);
    assert_eq!(got.json()["entry"]["title"], "条目 0");
    let bad_id = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries/ent_bad"),
        None,
    );
    assert_eq!(bad_id.status, 400);
    assert_eq!(bad_id.code(), "app.shape");
    let missing = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries/ent_00000000000000aa"),
        None,
    );
    assert_eq!(missing.status, 404);
    assert_eq!(missing.code(), "app.not-found");

    let patched = request_with_session(
        port,
        &admin,
        "PATCH",
        &api_path(WS_DEFAULT, APP_ID, &format!("entries/{first_id}")),
        Some(&json!({"title": "更新后标题", "status": "published", "body": "更新正文"})),
    );
    assert_eq!(patched.status, 200, "{}", patched.text());
    assert_eq!(patched.json()["entry"]["title"], "更新后标题");
    assert_eq!(patched.json()["entry"]["status"], "published");
    for body in [
        json!({}),
        json!({"extra": 1}),
        json!({"title": ""}),
        json!({"priority": 1}),
        json!({"status": "bad"}),
    ] {
        let resp = request_with_session(
            port,
            &admin,
            "PATCH",
            &api_path(WS_DEFAULT, APP_ID, &format!("entries/{first_id}")),
            Some(&body),
        );
        assert_eq!(resp.status, 400, "body={body}: {}", resp.text());
        assert_eq!(resp.code(), "app.shape");
    }
    let patch_missing = request_with_session(
        port,
        &admin,
        "PATCH",
        &api_path(WS_DEFAULT, APP_ID, "entries/ent_00000000000000aa"),
        Some(&json!({"title": "x"})),
    );
    assert_eq!(patch_missing.status, 404);
    assert_eq!(patch_missing.code(), "app.not-found");

    let deleted = request_with_session(
        port,
        &admin,
        "DELETE",
        &api_path(WS_DEFAULT, APP_ID, &format!("entries/{first_id}")),
        None,
    );
    assert_eq!(deleted.status, 200, "{}", deleted.text());
    assert_eq!(deleted.json()["deleted"], true);
    let deleted_again = request_with_session(
        port,
        &admin,
        "DELETE",
        &api_path(WS_DEFAULT, APP_ID, &format!("entries/{first_id}")),
        None,
    );
    assert_eq!(deleted_again.status, 404);
    assert_eq!(deleted_again.code(), "app.not-found");

    // 跨工作区引用隔离：另一工作区启用应用后不能引用 A 的分类；同名分类可在 B 创建
    seed_extra_workspace(
        &db,
        "ws_s2c_beta",
        "s2c-beta",
        &admin.account_id,
        "workspace_owner",
        "active",
        false,
    )
    .await;
    enable_ref_app(
        &db,
        "ws_s2c_beta",
        &admin.account_id,
        &package.manifest,
        &["db.query"],
    )
    .await;
    let cross_ref = request_with_session(
        port,
        &admin,
        "POST",
        &api_path("ws_s2c_beta", APP_ID, "entries"),
        Some(&json!({"categoryId": cat_id, "title": "跨区引用"})),
    );
    assert_eq!(cross_ref.status, 400);
    assert_eq!(cross_ref.code(), "app.shape");
    let cross_text = cross_ref.text();
    assert!(!cross_text.contains("categories"));
    assert!(!cross_text.contains("entries"));
    assert_eq!(app_table_count(&db, "ws_s2c_beta", "entries").await, 0);
    let same_name_other_ws = request_with_session(
        port,
        &admin,
        "POST",
        &api_path("ws_s2c_beta", APP_ID, "categories"),
        Some(&json!({"name": "分类 Alpha"})),
    );
    assert_eq!(
        same_name_other_ws.status,
        201,
        "{}",
        same_name_other_ws.text()
    );
    let other_cat = same_name_other_ws.json()["category"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(other_cat, cat_id);
    // 跨工作区读取 A 条目 → 404（不泄露存在性）
    let second_id = entry_ids[1].clone();
    let cross_get = request_with_session(
        port,
        &admin,
        "GET",
        &api_path("ws_s2c_beta", APP_ID, &format!("entries/{second_id}")),
        None,
    );
    assert_eq!(cross_get.status, 404);
    assert_eq!(cross_get.code(), "app.not-found");
}

// ───────────────────────── SAP-05 租户隔离/RLS/跨工作区 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_05_tenant_isolation_rls_and_cross_workspace_http_isolation() {
    let Some(db) = test_database("sap_05_isolation").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let admin = setup_admin(&db, port).await;
    let (_, package) = install_ref_package(&db, &server.data_dir, tmp.path(), "1.0.0").await;
    enable_ref_app(
        &db,
        WS_DEFAULT,
        &admin.account_id,
        &package.manifest,
        &["db.query"],
    )
    .await;

    let owner_b = create_account_session(port, &admin, "s2c_iso_b", None, false);
    seed_extra_workspace(
        &db,
        "ws_s2c_iso_b",
        "s2c-iso-b",
        &owner_b.account_id,
        "workspace_owner",
        "active",
        false,
    )
    .await;
    enable_ref_app(
        &db,
        "ws_s2c_iso_b",
        &owner_b.account_id,
        &package.manifest,
        &["db.query"],
    )
    .await;

    // A/B 各自创建分类与条目
    for (session, ws, name) in [
        (&admin, WS_DEFAULT, "A 分类"),
        (&owner_b, "ws_s2c_iso_b", "B 分类"),
    ] {
        let created = request_with_session(
            port,
            session,
            "POST",
            &api_path(ws, APP_ID, "categories"),
            Some(&json!({"name": name})),
        );
        assert_eq!(created.status, 201, "{}", created.text());
        let cat_id = created.json()["category"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let entry = request_with_session(
            port,
            session,
            "POST",
            &api_path(ws, APP_ID, "entries"),
            Some(&json!({"categoryId": cat_id, "title": format!("{name} 条目")})),
        );
        assert_eq!(entry.status, 201, "{}", entry.text());
    }

    // HTTP 隔离：A 不能访问 B 路径；B 也不能访问 A
    let cross = request_with_session(
        port,
        &admin,
        "GET",
        &api_path("ws_s2c_iso_b", APP_ID, "entries"),
        None,
    );
    assert_eq!(cross.status, 403);
    assert_eq!(cross.code(), "workspace.forbidden");
    let cross = request_with_session(
        port,
        &owner_b,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(cross.status, 403);
    assert_eq!(cross.code(), "workspace.forbidden");

    // 直接数据库验证应用表 FORCE RLS：无 scope 0 行；workspace A 只见 A；写 B 行 42501
    let mut client = connect(db.app_url()).await;
    let tx = client.transaction().await.unwrap();
    let count: i64 = tx
        .query_one("SELECT count(*) FROM hivepost_app_ref_catalog.entries", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
    tx.rollback().await.unwrap();

    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut client,
        &hivepost_server::platform::db::DbScope::Workspace(WS_DEFAULT.to_string()),
    )
    .await
    .unwrap();
    let rows = tx
        .query(
            "SELECT workspace_id, title FROM hivepost_app_ref_catalog.entries",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, String>(0), WS_DEFAULT);
    let mismatch = tx
        .execute(
            "INSERT INTO hivepost_app_ref_catalog.categories \
             (workspace_id, id, name, created_by) \
             VALUES ('ws_s2c_iso_b', 'cat_00000000000000ee', '越界', $1)",
            &[&admin.account_id],
        )
        .await;
    assert!(mismatch.is_err());
    tx.rollback().await.unwrap();

    // maintenance scope 可读两个工作区行
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut client,
        &hivepost_server::platform::db::DbScope::Maintenance,
    )
    .await
    .unwrap();
    let all: i64 = tx
        .query_one("SELECT count(*) FROM hivepost_app_ref_catalog.entries", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(all, 2);
    tx.commit().await.unwrap();
    assert_eq!(app_table_count(&db, WS_DEFAULT, "entries").await, 1);
    assert_eq!(app_table_count(&db, "ws_s2c_iso_b", "entries").await, 1);
}

// ───────────────────────── SAP-06 页面/资产/CSP/路径穿越 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_06_readonly_page_assets_csp_and_path_traversal() {
    let Some(db) = test_database("sap_06_page").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let admin = setup_admin(&db, port).await;
    let (_snapshot, package) =
        install_ref_package(&db, &server.data_dir, tmp.path(), "1.0.0").await;
    enable_ref_app(
        &db,
        WS_DEFAULT,
        &admin.account_id,
        &package.manifest,
        &["db.query"],
    )
    .await;
    let fixture = support::apps::ref_catalog_root();
    let expected_html = fs::read(fixture.join("ui").join("index.html")).unwrap();
    let expected_js = fs::read(fixture.join("ui").join("app.js")).unwrap();
    let expected_css = fs::read(fixture.join("ui").join("app.css")).unwrap();

    let page_path = format!("/apps/{WS_DEFAULT}/{APP_ID}");
    let page = request_with_session(port, &admin, "GET", &page_path, None);
    assert_eq!(page.status, 200, "{}", page.text());
    assert_eq!(page.body, expected_html);
    assert!(page
        .header("content-type")
        .unwrap_or("")
        .starts_with("text/html"));
    assert_eq!(
        page.header("content-security-policy"),
        Some(PLATFORM_APP_CSP)
    );
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(page.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(page.header("x-frame-options"), Some("DENY"));

    for (rel, expected, content_type) in [
        ("app.js", expected_js.as_slice(), "text/javascript"),
        ("app.css", expected_css.as_slice(), "text/css"),
    ] {
        let asset = request_with_session(
            port,
            &admin,
            "GET",
            &format!("{page_path}/assets/{rel}"),
            None,
        );
        assert_eq!(asset.status, 200, "{rel}: {}", asset.text());
        assert_eq!(asset.body, expected);
        assert!(asset
            .header("content-type")
            .unwrap_or("")
            .starts_with(content_type));
        assert_eq!(
            asset.header("content-security-policy"),
            Some(PLATFORM_APP_CSP)
        );
        assert_eq!(asset.header("cache-control"), Some("no-store"));
    }

    // 路径穿越/未列入白名单文件拒绝（不泄露包内清单/签名/迁移）
    for path in [
        "..%2fhivepost-app.json",
        "../hivepost-app.json",
        "%2e%2e/hivepost-app.json",
        "sub/../../hivepost-app.json",
        "nested/app.js",
        "unknown.txt",
        "hivepost-app.json",
    ] {
        let resp = request_with_session(
            port,
            &admin,
            "GET",
            &format!("{page_path}/assets/{path}"),
            None,
        );
        assert_ne!(resp.status, 200, "path={path}");
        let text = resp.text();
        assert!(!text.contains("hivepost-app"), "path={path}: {text}");
        assert!(!text.contains("signature"), "path={path}: {text}");
        assert!(!text.contains("create_catalog"), "path={path}: {text}");
    }

    // 非成员/未启用状态拒绝；写方法不开放
    let non_member = create_account_session(port, &admin, "s2c_page_nonmember", None, false);
    let denied = request_with_session(port, &non_member, "GET", &page_path, None);
    assert_eq!(denied.status, 403);
    assert_eq!(denied.code(), "workspace.forbidden");
    set_workspace_app_state(
        &db,
        WS_DEFAULT,
        APP_ID,
        "disabled",
        Some("1.0.0"),
        None,
        None,
    )
    .await;
    let denied = request_with_session(port, &admin, "GET", &page_path, None);
    assert_eq!(denied.status, 403);
    assert_eq!(denied.code(), "app.not-enabled");
    let asset_denied = request_with_session(
        port,
        &admin,
        "GET",
        &format!("{page_path}/assets/app.js"),
        None,
    );
    assert_eq!(asset_denied.status, 403);
    assert_eq!(asset_denied.code(), "app.not-enabled");
    enable_ref_app(
        &db,
        WS_DEFAULT,
        &admin.account_id,
        &package.manifest,
        &["db.query"],
    )
    .await;
    let write_page = request_with_session(
        port,
        &admin,
        "POST",
        &page_path,
        Some(&json!({"name": "不应写入"})),
    );
    assert_eq!(write_page.status, 405);
    assert_eq!(app_table_count(&db, WS_DEFAULT, "categories").await, 0);

    // 夹具页面无内联脚本/第三方资源（严格 CSP 自洽）
    let html = String::from_utf8(expected_html).unwrap();
    assert!(!html.contains("http://") && !html.contains("https://"));
    assert!(!html.contains("onclick") && !html.contains("<style"));
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script>"));
}

// ───────────────────────── SAP-07 超时/panic 边界 ─────────────────────────

struct BoundaryModule;

#[async_trait]
impl AppModule for BoundaryModule {
    fn id(&self) -> &'static str {
        "app-boundary-probe"
    }

    fn supported_versions(&self) -> &'static [&'static str] {
        &["1.0.0"]
    }

    async fn handle_request(
        &self,
        ctx: AppRequestContext<'_, '_, '_>,
    ) -> Result<AppResponse, PlatformError> {
        match ctx.query("mode") {
            Some("panic") => {
                ctx.db()
                    .insert("items", &json!({"id": ctx.new_id("itm")}))
                    .await?;
                panic!("BOUNDARY_PANIC_SECRET_MARKER");
            }
            Some("sleep") => {
                ctx.db()
                    .insert("items", &json!({"id": ctx.new_id("itm")}))
                    .await?;
                tokio::time::sleep(Duration::from_secs(3)).await;
                Ok(AppResponse::ok(json!({"items": []})))
            }
            _ => {
                let items = ctx.db().list("items", None, None).await?;
                Ok(AppResponse::ok(json!({"items": items})))
            }
        }
    }
}

async fn router_request(
    router: &axum::Router,
    token: Option<&str>,
    csrf: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, Vec<u8>) {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:4318");
    if let Some(token) = token {
        builder = builder.header("cookie", format!("hivepost_session={token}"));
    }
    if method != "GET" {
        builder = builder
            .header("x-hivepost-csrf", csrf.unwrap_or(""))
            .header("content-type", "application/json");
    }
    let request = builder
        .body(axum::body::Body::from(body.unwrap_or("").to_string()))
        .unwrap();
    let response = tower::ServiceExt::oneshot(router.clone(), request)
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_07_timeout_panic_boundary_rolls_back_and_keeps_process_healthy() {
    let Some(db) = test_database("sap_07_boundary").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("boundary-data");
    fs::create_dir_all(&data_dir).unwrap();
    let (platform_db, _) = PlatformDb::open(
        hivepost_server::platform::config::DatabaseConfig::parse(db.app_url()).unwrap(),
    )
    .await
    .unwrap();
    let platform_db = Arc::new(platform_db);
    let auth = Arc::new(hivepost_server::platform::auth::PlatformAuth::new(
        platform_db.clone(),
        [0u8; 32],
        Arc::new(hivepost_server::platform::metrics::Metrics::new()),
    ));
    let issued = auth
        .setup(
            "boundary_admin",
            "BoundaryPass123!",
            hivepost_server::platform::auth::SetupOptions {
                install_profile: hivepost_server::platform::instance::InstallProfile::Team,
                agent_workbench: false,
                workspace_name: None,
                email: None,
            },
            "req_boundary_setup",
        )
        .await
        .unwrap()
        .issued;
    let token = issued.token.clone();
    let csrf = issued.csrf_token.clone();
    let account_id = issued.session.account_id.clone();
    {
        let mut seed_client = connect(db.app_url()).await;
        let tx = begin_scoped_tx(&mut seed_client, &DbScope::Maintenance)
            .await
            .unwrap();
        tx.execute(
            "INSERT INTO hivepost_platform.workspaces (id, slug, name, status)
             VALUES ('ws_default', 'legacy-default', '默认工作区', 'active')
             ON CONFLICT (id) DO NOTHING",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO hivepost_platform.workspace_memberships
             (workspace_id, account_id, role_id, granted_by)
             VALUES ('ws_default', $1, 'workspace_owner', $1)
             ON CONFLICT (workspace_id, account_id) DO NOTHING",
            &[&account_id],
        )
        .await
        .unwrap();
        tx.execute(
            "UPDATE hivepost_platform.sessions SET workspace_id = 'ws_default'
             WHERE account_id = $1 AND revoked_at IS NULL",
            &[&account_id],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 安装边界测试应用（真实 PG schema + 迁移器 + 自定义已编入测试模块）
    let pkg_dir = tmp.path().join("boundary-pkg");
    write_minimal_package(
        &pkg_dir,
        "app-boundary-probe",
        &["items"],
        &[(
            "create_items",
            "CREATE TABLE hivepost_app_boundary_probe.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id));",
            false,
        )],
    )
    .unwrap();
    let package = verify_app_package(&pkg_dir, &seed_registry()).unwrap();
    let mut runtime = AppRuntimeRegistry::new();
    runtime.register(Arc::new(BoundaryModule));
    let runtime = Arc::new(runtime);
    let mut seed_client = connect(db.app_url()).await;
    install_app_package_with_runtime(&mut seed_client, &package, false, &runtime)
        .await
        .unwrap();
    let mut seed_client = connect(db.app_url()).await;
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut seed_client,
        &hivepost_server::platform::db::DbScope::Maintenance,
    )
    .await
    .unwrap();
    let consent = compute_app_consent_sha256(&package.manifest).unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspace_apps \
         (workspace_id, app_id, status, enabled_version, consent_sha256, granted_capabilities, \
          granted_data_domains, consented_by, consented_at, updated_by) \
         VALUES ($1, $2, 'enabled', '1.0.0', $3, '[\"db.query\"]'::jsonb, \
                 '[\"app-data\"]'::jsonb, $4, now(), $4)",
        &[&WS_DEFAULT, &package.manifest.id, &consent, &account_id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let kernel = hivepost_core::kernel::Kernel::new(
        data_dir.clone(),
        seed_sources(),
        hivepost_core::kernel::HostProfile::new("s2c-boundary", "0.3.0", &[]),
    )
    .unwrap();
    let state = hivepost_server::platform::web::PlatformWebState {
        auth: auth.clone(),
        db: platform_db.clone(),
        e2ee: Arc::new(
            hivepost_server::platform::workspace_e2ee::WorkspaceE2eeRepository::new(
                platform_db.clone(),
                data_dir.clone(),
            ),
        ),
        kernel: Arc::new(std::sync::Mutex::new(kernel)),
        cookie_secure: false,
        allowed_hosts: Arc::new(BTreeSet::from([
            "127.0.0.1:4318".to_string(),
            "localhost:4318".to_string(),
        ])),
        bind_host_loopback: true,
        recovery_rate_limiter: Arc::new(
            hivepost_server::platform::recovery_rate::PgRecoveryRateLimiter::with_defaults(
                platform_db.clone(),
            ),
        ),
        web_app: Arc::new(hivepost_server::platform::web::WebAppAssets::new(None)),
        data_dir: data_dir.clone(),
        app_runtime: runtime,
        app_request_timeout: Duration::from_millis(150),
        app_publisher_registry: Some(seed_registry_path()),
        metrics: Arc::new(hivepost_server::platform::metrics::Metrics::new()),
        mcp_token: None,
        host_tools: Arc::new(std::sync::Mutex::new(
            hivepost_server::platform::host_tools::HostToolRegistry::load(&data_dir),
        )),
        agent: hivepost_server::platform::agent::load_store(&data_dir),
        bridge: hivepost_server::platform::agent_bridge::load_store(&data_dir),
        api_tokens: hivepost_server::platform::api_tokens::load_store(&data_dir),
        webhooks: hivepost_server::platform::webhooks::load_store(&data_dir),
        routing: hivepost_server::platform::routing::RoutingStore::in_memory_default(),
    };
    let router = hivepost_server::platform::web::router(state);
    // 新管理员会话可先完成 TOTP 绑定（可选安全设置），随后访问受保护接口。
    let totp_setup_body = json!({ "password": "BoundaryPass123!" }).to_string();
    let (status, setup_body) = router_request(
        &router,
        Some(&token),
        Some(&csrf),
        "POST",
        "/api/auth/totp/setup",
        Some(&totp_setup_body),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&setup_body));
    let totp_secret = serde_json::from_slice::<Value>(&setup_body).unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let secret_bytes = hivepost_server::platform::totp::base32_decode(&totp_secret).unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let step = now_ms / 1000 / 30;
    let confirm_body = json!({
        "code": hivepost_server::platform::totp::totp_code_at_step(&secret_bytes, step)
    })
    .to_string();
    let (status, confirm_resp) = router_request(
        &router,
        Some(&token),
        Some(&csrf),
        "POST",
        "/api/auth/totp/confirm",
        Some(&confirm_body),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&confirm_resp));
    let path = api_path(WS_DEFAULT, "app-boundary-probe", "items");

    // 未登录仍 401
    let (status, body) = router_request(&router, None, None, "GET", &path, None).await;
    assert_eq!(status, 401);
    assert!(String::from_utf8_lossy(&body).contains("auth.required"));

    // 正常请求
    let (status, body) = router_request(&router, Some(&token), None, "GET", &path, None).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["items"],
        json!([])
    );

    // panic：事务回滚（无半写入）、响应脱敏 internal.error、进程/后续请求正常
    let panic_path = format!("{path}?mode=panic");
    let (status, body) =
        router_request(&router, Some(&token), None, "GET", &panic_path, None).await;
    assert_eq!(status, 500);
    let text = String::from_utf8_lossy(&body).to_string();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["code"], "internal.error");
    assert!(!text.contains("BOUNDARY_PANIC_SECRET_MARKER"));
    assert!(!text.contains("panicked"));
    assert!(!text.contains("sap_07"));
    let mut check_client = connect(db.app_url()).await;
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut check_client,
        &hivepost_server::platform::db::DbScope::Workspace(WS_DEFAULT.to_string()),
    )
    .await
    .unwrap();
    let count: i64 = tx
        .query_one(
            "SELECT count(*) FROM hivepost_app_boundary_probe.items",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
    tx.commit().await.unwrap();
    let (status, _) = router_request(&router, Some(&token), None, "GET", &path, None).await;
    assert_eq!(status, 200);

    // 超时：墙钟超时折 internal.error、事务回滚、后续请求正常
    let sleep_path = format!("{path}?mode=sleep");
    let started = Instant::now();
    let (status, body) =
        router_request(&router, Some(&token), None, "GET", &sleep_path, None).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(status, 500);
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["code"], "internal.error");
    let tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut check_client,
        &hivepost_server::platform::db::DbScope::Workspace(WS_DEFAULT.to_string()),
    )
    .await
    .unwrap();
    let count: i64 = tx
        .query_one(
            "SELECT count(*) FROM hivepost_app_boundary_probe.items",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
    tx.commit().await.unwrap();
    let (status, body) = router_request(&router, Some(&token), None, "GET", &path, None).await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["items"],
        json!([])
    );
    let _ = (csrf, PLATFORM_APP_REQUEST_TIMEOUT);
}

// ───────────────────────── SAP-08 审计/日志/响应脱敏 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_08_audit_whitelist_logs_and_response_redaction() {
    let Some(db) = test_database("sap_08_redaction").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let admin = setup_admin(&db, port).await;
    let (_, package) = install_ref_package(&db, &server.data_dir, tmp.path(), "1.0.0").await;
    let manifest = package.manifest.clone();
    let consent = compute_app_consent_sha256(&manifest).unwrap();
    enable_ref_app(&db, WS_DEFAULT, &admin.account_id, &manifest, &["db.query"]).await;

    let body_marker = "AUDIT_BODY_SECRET_7f1a";
    let query_marker = "AUDIT_QUERY_SECRET_8b2c";
    let header_marker = "AUDIT_HEADER_SECRET_9c3d";
    let viewer = create_account_session(
        port,
        &admin,
        "s2c_audit_viewer",
        Some("workspace_viewer"),
        false,
    );

    // 权限拒绝（请求体含标记、附加头含标记）→ app.permission-denied 审计 + 固定错误消息
    let denied = http(
        port,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        &[
            ("Cookie".to_string(), viewer.cookie.clone()),
            ("X-Hivepost-CSRF".to_string(), viewer.csrf.clone()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-App-Secret".to_string(), header_marker.to_string()),
        ],
        Some(&json_bytes(
            &json!({"name": body_marker, "extra": body_marker}),
        )),
    );
    assert_eq!(denied.status, 403);
    assert_eq!(denied.code(), "app.permission-denied");
    let denied_text = denied.text();
    for needle in [
        body_marker,
        header_marker,
        &viewer.token,
        &viewer.csrf,
        "SELECT ",
        "hivepost_app_ref_catalog",
    ] {
        assert!(
            !denied_text.contains(needle),
            "响应泄露 {needle}: {denied_text}"
        );
    }

    // 能力未授权 → app.capability-denied 审计
    set_workspace_app_state(
        &db,
        WS_DEFAULT,
        APP_ID,
        "enabled",
        Some("1.0.0"),
        Some(&consent),
        Some(json!([])),
    )
    .await;
    let cap_resp = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(cap_resp.status, 403);
    assert_eq!(cap_resp.code(), "app.capability-denied");
    enable_ref_app(&db, WS_DEFAULT, &admin.account_id, &manifest, &["db.query"]).await;

    // 未启用 → app.api-denied 审计
    set_workspace_app_state(
        &db,
        WS_DEFAULT,
        APP_ID,
        "disabled",
        Some("1.0.0"),
        Some(&consent),
        None,
    )
    .await;
    let not_enabled = request_with_session(
        port,
        &admin,
        "GET",
        &api_path(WS_DEFAULT, APP_ID, "entries"),
        None,
    );
    assert_eq!(not_enabled.status, 403);
    assert_eq!(not_enabled.code(), "app.not-enabled");
    enable_ref_app(&db, WS_DEFAULT, &admin.account_id, &manifest, &["db.query"]).await;

    // 未声明路由 + 畸形请求体（含标记）→ app.api-denied 审计且响应脱敏
    let no_route = request_with_session(
        port,
        &admin,
        "GET",
        &format!(
            "{}?marker={query_marker}",
            api_path(WS_DEFAULT, APP_ID, "unknown-route")
        ),
        None,
    );
    assert_eq!(no_route.status, 404);
    assert_eq!(no_route.code(), "app.not-found");
    assert!(!no_route.text().contains(query_marker));
    let shape_resp = request_with_session(
        port,
        &admin,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        Some(&json!({"name": "ok", "secret": body_marker})),
    );
    assert_eq!(shape_resp.status, 400);
    assert_eq!(shape_resp.code(), "app.shape");
    assert!(!shape_resp.text().contains(body_marker));

    // 正常成功请求（数据正文合法入库应用数据域，但不得出现于审计/日志）
    let ok = request_with_session(
        port,
        &admin,
        "POST",
        &api_path(WS_DEFAULT, APP_ID, "categories"),
        Some(&json!({"name": "正常分类"})),
    );
    assert_eq!(ok.status, 201, "{}", ok.text());

    // 审计白名单断言：action 存在、outcome=denied、detail 仅白名单键、无标记/秘密
    let mut admin_client = connect(db.app_url()).await;
    let audit_tx = hivepost_server::platform::db::begin_scoped_tx(
        &mut admin_client,
        &hivepost_server::platform::db::DbScope::Maintenance,
    )
    .await
    .unwrap();
    let audit_rows = audit_tx
        .query(
            "SELECT action, outcome, detail::text, actor_id, target_id \
             FROM hivepost_platform.audit_events \
             WHERE scope = 'workspace' AND workspace_id = $1 AND action LIKE 'app.%' \
             ORDER BY id ASC",
            &[&WS_DEFAULT],
        )
        .await
        .unwrap();
    let actions: Vec<String> = audit_rows
        .iter()
        .map(|row| row.get::<_, String>(0))
        .collect();
    for expected in [
        "app.permission-denied",
        "app.capability-denied",
        "app.api-denied",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "缺少审计动作 {expected}：{actions:?}"
        );
    }
    let allowed_keys: BTreeSet<&str> = ["appId", "appVersion", "code", "routeId", "workspaceId"]
        .into_iter()
        .collect();
    for row in &audit_rows {
        let action: String = row.get(0);
        let outcome: String = row.get(1);
        let detail_text: String = row.get(2);
        assert_eq!(outcome, "denied");
        let detail: Value = serde_json::from_str(&detail_text).unwrap();
        let map = detail.as_object().unwrap();
        for key in map.keys() {
            assert!(
                allowed_keys.contains(key.as_str()),
                "审计 detail 含非白名单键 {key}: {detail_text}"
            );
        }
        for needle in [
            body_marker,
            query_marker,
            header_marker,
            &viewer.token,
            &viewer.csrf,
            &admin.token,
            &admin.csrf,
            "hivepost_app_ref_catalog",
            "SELECT ",
        ] {
            assert!(
                !detail_text.contains(needle),
                "审计 detail 泄露 {needle}（action={action}）"
            );
        }
    }

    // 日志脱敏扫描：stdout/stderr 不得含请求体/查询串/头标记/Cookie/CSRF/口令/表名
    let mut log_text = String::new();
    for path in [&server.stdout_log, &server.stderr_log] {
        if let Ok(text) = fs::read_to_string(path) {
            log_text.push_str(&text);
            log_text.push('\n');
        }
    }
    assert!(!log_text.is_empty(), "服务器日志为空");
    for needle in [
        body_marker,
        query_marker,
        header_marker,
        &viewer.token,
        &viewer.csrf,
        &admin.token,
        &admin.csrf,
        ADMIN_PASSWORD,
        ACCOUNT_PASSWORD,
        "hivepost_app_ref_catalog",
        "hivepost_platform.",
    ] {
        assert!(!log_text.contains(needle), "服务日志泄露 {needle}");
    }
    audit_tx.commit().await.unwrap();
}

// ───────────────────────── SAP-09 核心/内核中立性与模块边界静态检查 ─────────────────────────

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }
}

#[test]
fn sap_09_core_kernel_neutrality_and_runtime_module_boundary() {
    let repo = repo_root();
    let mut files = Vec::new();
    collect_rs_files(&repo.join("packages/server/src/platform"), &mut files);
    collect_rs_files(&repo.join("packages").join("core").join("src"), &mut files);
    files.push(repo.join("packages/server/src/main.rs"));
    files.push(repo.join("packages/server/src/lib.rs"));
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        for needle in [
            "app-ref-catalog",
            "hivepost_app_ref_catalog",
            "create_catalog",
            "catalog.read",
            "catalog.write",
            "catalog.delete",
            "catalog.prioritize",
            "ref_catalog",
        ] {
            assert!(
                !text.contains(needle),
                "平台核心/内核源码 {} 不得包含参考应用词 {needle}",
                file.display()
            );
        }
    }

    // 参考应用模块只依赖窄上下文/SDK，不接触裸数据库/事务/内核/文件系统/网络/环境变量/axum
    let module_src =
        fs::read_to_string(repo.join("packages/server/src/first_party_apps/ref_catalog.rs"))
            .unwrap();
    for forbidden in [
        "PlatformDb",
        "Transaction",
        "tokio_postgres",
        "Kernel",
        "std::fs",
        "std::net",
        "std::env",
        "std::process",
        "axum",
        "reqwest",
        "hyper::",
        "workspace_objects",
        "hivepost_platform.",
    ] {
        assert!(
            !module_src.contains(forbidden),
            "参考应用模块不得出现 {forbidden}"
        );
    }
    // S2-D：参考应用通过窄 AppHookContext 实现生命周期钩子
    assert!(module_src.contains("async fn provision("));
    assert!(module_src.contains("async fn export("));
    assert!(module_src.contains("async fn delete("));
    // Runtime A 注册表只按编译内嵌模块登记，支持版本固定
    let registry = builtin_registry();
    let module = registry.module(APP_ID).expect("内置模块缺失");
    assert_eq!(module.id(), APP_ID);
    assert_eq!(module.supported_versions(), &["1.0.0", "1.1.0"]);
    assert!(registry.module("app-unknown-does-not-exist").is_none());
}

// ───────────────────────── SAP-10 错误映射/兼容/既有语义不回归 ─────────────────────────

#[test]
fn sap_10_error_status_mapping_and_compatibility_constants() {
    let cases = [
        ("workspace.forbidden", 403, "workspace.forbidden"),
        ("workspace.deleted", 410, "workspace.deleted"),
        ("app.not-found", 404, "app.not-found"),
        ("app.install-invalid", 400, "app.install-invalid"),
        ("app.signature-invalid", 403, "app.signature-invalid"),
        ("app.compat", 409, "app.compat"),
        ("app.not-enabled", 403, "app.not-enabled"),
        ("app.permission-denied", 403, "app.permission-denied"),
        ("app.capability-denied", 403, "app.capability-denied"),
        ("app.data-domain-denied", 403, "app.data-domain-denied"),
        ("app.delisted", 403, "app.delisted"),
        ("app.advisory-blocked", 403, "app.advisory-blocked"),
        ("app.migration", 500, "app.migration"),
        ("app.hook", 500, "app.hook"),
        ("app.lifecycle", 409, "app.lifecycle"),
        ("app.quota", 413, "app.quota"),
        ("app.shape", 400, "app.shape"),
    ];
    for (code, status, expected_code) in cases {
        let error = PlatformError::new(code, "internal detail should not leak");
        let (mapped_status, mapped_code, message) = error_http_status(&error);
        assert_eq!(mapped_status.as_u16(), status, "{code}");
        assert_eq!(mapped_code, expected_code);
        assert!(!message.contains("internal detail"));
        assert!(!message.contains("SELECT"));
    }
    let unknown = PlatformError::new("some.unmapped.code", "secret detail");
    let (status, code, message) = error_http_status(&unknown);
    assert_eq!(status.as_u16(), 500);
    assert_eq!(code, "internal.error");
    assert_eq!(message, "内部错误，请稍后重试");
    assert!(!message.contains("secret detail"));

    // 既有签名域/备份/内核常量不变
    assert_eq!(
        hivepost_core::publish::PUBLISH_SIGN_DOMAIN,
        "hivepost-publish/v1"
    );
    assert_eq!(
        hivepost_server::platform::apps::manifest::APP_SIGN_DOMAIN,
        "hivepost-app-publish/v1"
    );
    assert_eq!(
        hivepost_server::platform::backup::SERVER_BACKUP_FORMAT,
        "hivepost-server-backup"
    );
    assert_eq!(hivepost_server::platform::backup::SERVER_BACKUP_VERSION, 5);
    assert_eq!(
        hivepost_server::platform::migrations::PLATFORM_SCHEMA_VERSION,
        16
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_10_existing_workspace_routes_and_lifecycle_routes_absence() {
    let Some(db) = test_database("sap_10_compat").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path());
    let port = server.port;
    let admin = setup_admin(&db, port).await;
    let (_, package) = install_ref_package(&db, &server.data_dir, tmp.path(), "1.0.0").await;
    enable_ref_app(
        &db,
        WS_DEFAULT,
        &admin.account_id,
        &package.manifest,
        &["db.query"],
    )
    .await;

    // 既有路由语义保持
    let me = http(
        port,
        "GET",
        "/api/auth/me",
        &[("Cookie".to_string(), admin.cookie.clone())],
        None,
    );
    assert_eq!(me.status, 200);
    assert_eq!(me.json()["authenticated"], true);
    let state_resp = request_with_session(port, &admin, "GET", "/api/state", None);
    assert_eq!(state_resp.status, 200, "{}", state_resp.text());
    let workspaces = request_with_session(port, &admin, "GET", "/api/workspaces", None);
    assert_eq!(workspaces.status, 200, "{}", workspaces.text());

    // S2-D 生命周期 HTTP 路由已接入（S2-D 专项矩阵见 platform_server_apps_s2d）
    let apps_list = request_with_session(
        port,
        &admin,
        "GET",
        &format!("/api/workspaces/{WS_DEFAULT}/apps"),
        None,
    );
    assert_eq!(apps_list.status, 200, "{}", apps_list.text());
    let admin_apps = request_with_session(port, &admin, "GET", "/api/platform/admin/apps", None);
    assert_eq!(admin_apps.status, 200, "{}", admin_apps.text());
    let export_route = request_with_session(
        port,
        &admin,
        "POST",
        &format!("/api/workspaces/{WS_DEFAULT}/apps/{APP_ID}/export"),
        Some(&json!({})),
    );
    assert_eq!(export_route.status, 200, "{}", export_route.text());

    // 应用数据域不能经保险柜/旧对象路由读走
    let objects = request_with_session(
        port,
        &admin,
        "GET",
        &format!("/api/workspaces/{WS_DEFAULT}/objects"),
        None,
    );
    assert_ne!(objects.status, 200);
}
