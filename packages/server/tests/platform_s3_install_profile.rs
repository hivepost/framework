//! S3-C 安装档位/首次体验/Agent 工作台/迁移 8/备份 v4：真实 PG + 真实 `hivepost-server` / ops CLI。
//! 覆盖：迁移 v7→v8（幂等/失败回滚/旧 v7 程序 platform.schema-ahead）、备份 formatVersion=4/25 表、
//! verify/整实例恢复/旧 v1 与 v7 备份续迁 v8/旧 v7 单工作区拒绝、personal/team/blank 三档 setup、
//! 默认 E2EE 空壳（无 legacy_seed）、切档约束与审计、Agent 勾选/取消/验签失败降级/不自动授权。
//! 仅合成数据。

mod support;

use hivepost_server::platform::config::DatabaseConfig;
use hivepost_server::platform::db::{begin_scoped_tx, DbScope, PlatformDb};
use hivepost_server::platform::migrations::{
    apply_migrations, PLATFORM_MIGRATIONS, PLATFORM_SCHEMA_VERSION,
};
use hivepost_server::platform::workspace_e2ee::{
    CreateInvitationRequest, CreateOrdinaryWorkspaceRequest, CreateWorkspaceRequest,
    WorkspaceE2eeRepository,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;
use tokio_postgres::NoTls;

const OWNER_PASSWORD: &str = "Maple-Vault-Pass-2026";
const SETUP_TOKEN: &str = "setup-token-s3c-e2e";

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
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct SpawnOptions {
    plugins_dir: PathBuf,
    with_registry: bool,
    setup_token: Option<&'static str>,
}

impl Default for SpawnOptions {
    fn default() -> Self {
        Self {
            plugins_dir: seed_sources(),
            with_registry: true,
            setup_token: None,
        }
    }
}

fn spawn_server(db: &TestDatabase, root: &Path, options: SpawnOptions) -> Server {
    let port = free_port();
    let data_dir = root.join("data");
    let stdout = fs::File::create(root.join("server.stdout.log")).unwrap();
    let stderr = fs::File::create(root.join("server.stderr.log")).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_hivepost-server"));
    command
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--plugins-dir")
        .arg(&options.plugins_dir)
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env("HIVEPOST_DATABASE_URL", db.app_url())
        .env("HIVEPOST_LOG_LEVEL", "info")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_SYNC_RELAY")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_COOKIE_SECURE");
    if options.with_registry {
        command.env("HIVEPOST_PUBLISHER_REGISTRY", publisher_registry_fixture());
    } else {
        command.env_remove("HIVEPOST_PUBLISHER_REGISTRY");
    }
    if let Some(token) = options.setup_token {
        command.env("HIVEPOST_SETUP_TOKEN", token);
    }
    let child = command
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn hivepost-server");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            let stderr_text =
                fs::read_to_string(root.join("server.stderr.log")).unwrap_or_default();
            let stdout_text =
                fs::read_to_string(root.join("server.stdout.log")).unwrap_or_default();
            panic!(
                "hivepost-server 未在 20s 内启动（port {port}）\n--- stderr ---\n{stderr_text}\n--- stdout ---\n{stdout_text}"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Server { child, port }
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

fn enroll(port: u16, session: &Session, username: &str, password: &str) {
    support::auth::enroll_totp(port, username, password, &session.cookie, &session.csrf);
}

fn setup_request(port: u16, token: Option<&str>, body: &Value) -> Resp {
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(token) = token {
        headers.push(("X-Hivepost-Setup-Token".to_string(), token.to_string()));
    }
    http(
        port,
        "POST",
        "/api/auth/setup",
        &headers,
        Some(&json_bytes(body)),
    )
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

fn session_request(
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

async fn convert_default_to_legacy_ws(db_url: &str) {
    let client = connect(db_url).await;
    client
        .batch_execute(
            "BEGIN;
             UPDATE hivepost_platform.sessions SET workspace_id = NULL
              WHERE workspace_id IN (SELECT id FROM hivepost_platform.workspaces
                                      WHERE slug = 'default' AND vault_mode IN ('ordinary', 'workspace_e2ee'));
             DELETE FROM hivepost_platform.workspace_quotas
              WHERE workspace_id IN (SELECT id FROM hivepost_platform.workspaces
                                      WHERE slug = 'default' AND vault_mode IN ('ordinary', 'workspace_e2ee'));
             DELETE FROM hivepost_platform.workspace_memberships
              WHERE workspace_id IN (SELECT id FROM hivepost_platform.workspaces
                                      WHERE slug = 'default' AND vault_mode IN ('ordinary', 'workspace_e2ee'));
             DELETE FROM hivepost_platform.workspaces
              WHERE slug = 'default' AND vault_mode IN ('ordinary', 'workspace_e2ee');
             INSERT INTO hivepost_platform.workspaces (id, slug, name, status)
             VALUES ('ws_default', 'default', '默认工作区', 'active')
             ON CONFLICT (id) DO NOTHING;
             INSERT INTO hivepost_platform.workspace_memberships
              (workspace_id, account_id, role_id, granted_by)
             SELECT 'ws_default', id, 'workspace_owner', id FROM hivepost_platform.accounts WHERE username = 'owner'
             ON CONFLICT (workspace_id, account_id) DO NOTHING;
             UPDATE hivepost_platform.sessions SET workspace_id = 'ws_default'
              WHERE account_id = (SELECT id FROM hivepost_platform.accounts WHERE username = 'owner');
             COMMIT;",
        )
        .await
        .unwrap();
}

async fn insert_fake_device(db_url: &str, account_id: &str, tag: &str) -> String {
    let device_id = format!("dv_{tag}");
    let mut client = connect(db_url).await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
        .await
        .unwrap();
    let sig = format!("{:0>64}", format!("{tag}a"))
        .chars()
        .take(64)
        .collect::<String>();
    let kex = format!("{:0>64}", format!("{tag}b"))
        .chars()
        .take(64)
        .collect::<String>();
    let sha = "0".repeat(64);
    tx.execute(
        "INSERT INTO hivepost_platform.account_devices
         (device_id, account_id, sig_public_key, kex_public_key, credential_json, credential_sha256, label)
         VALUES ($1, $2, $3, $4, '{}', $5, 'synthetic device')
         ON CONFLICT (device_id) DO NOTHING",
        &[&device_id, &account_id, &sig, &kex, &sha],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    device_id
}

async fn repo_for(db: &TestDatabase, data_dir: &Path) -> WorkspaceE2eeRepository {
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    WorkspaceE2eeRepository::new(Arc::new(platform), data_dir.to_path_buf())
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

async fn audit_count(client: &tokio_postgres::Client, action: &str) -> i64 {
    client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.audit_events WHERE action = $1",
            &[&action],
        )
        .await
        .unwrap()
        .get(0)
}

async fn table_count(client: &tokio_postgres::Client, table: &str) -> i64 {
    let sql = format!("SELECT count(*)::bigint FROM hivepost_platform.{table}");
    client.query_one(&sql, &[]).await.unwrap().get(0)
}

// ───────────────────────── 迁移 8：升级/幂等/回滚/schema-ahead ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_v7_to_v8_idempotent_rollback_and_old_program_schema_ahead() {
    let Some(db) = test_database("s3c_migration_v8").await else {
        return;
    };
    let mut client = connect(db.app_url()).await;
    let v7 = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..7])
        .await
        .unwrap();
    assert_eq!(v7.to_version, 7);
    client
        .execute(
            "INSERT INTO hivepost_platform.accounts (id, username, display_name, status)
             VALUES ('acc_legacy_upgrade', 'legacy_user', 'legacy', 'active')",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO hivepost_platform.workspaces (id, slug, name, status)
             VALUES ('ws_default', 'default', '默认工作区', 'active')",
            &[],
        )
        .await
        .unwrap();

    let report = apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    assert_eq!(report.from_version, 7);
    assert_eq!(report.to_version, 17);
    assert_eq!(report.applied, vec![8, 9, 10, 11, 12, 13, 14, 15, 16, 17]);
    assert_eq!(PLATFORM_SCHEMA_VERSION, 17);
    for table in [
        "instance_settings",
        "account_totp",
        "account_action_tokens",
        "login_throttle",
        "login_challenges",
        "content_types",
        "content_entries",
        "content_terms",
        "content_entry_terms",
        "media_assets",
    ] {
        let exists: Option<String> = client
            .query_one(
                "SELECT to_regclass(format('hivepost_platform.%I', $1::text))::text",
                &[&table],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(exists, Some(format!("hivepost_platform.{table}")));
        let rls: (bool, bool) = {
            let row = client
                .query_one(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                     WHERE oid = format('hivepost_platform.%I', $1::text)::regclass",
                    &[&table],
                )
                .await
                .unwrap();
            (row.get(0), row.get(1))
        };
        assert_eq!(rls, (false, false), "{table} 不得启用工作区 RLS");
    }
    let settings: (String, Option<String>, bool) = {
        let row = client
            .query_one(
                "SELECT install_profile, default_workspace_id, agent_workbench_selected
                 FROM hivepost_platform.instance_settings WHERE id = 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(settings, ("team".to_string(), None, false));
    let policy: i32 = client
        .query_one(
            "SELECT password_policy_version FROM hivepost_platform.accounts WHERE id = 'acc_legacy_upgrade'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(policy, 0);
    let legacy_ws: (String, i64, i64) = {
        let row = client
            .query_one(
                "SELECT vault_mode, key_epoch, directory_version FROM hivepost_platform.workspaces WHERE id = 'ws_default'",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(legacy_ws, ("legacy_seed".to_string(), 0, 0));
    assert_eq!(table_count(&client, "login_throttle").await, 0);
    assert_eq!(table_count(&client, "login_challenges").await, 0);
    assert_eq!(table_count(&client, "account_totp").await, 0);

    // 幂等重跑。
    let again = apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    assert_eq!(again.from_version, 17);
    assert_eq!(again.to_version, 17);
    assert!(again.applied.is_empty());

    // 旧 v7 程序（仅知迁移 1–7）遇更新的 schema 11 以 platform.schema-ahead 拒绝。
    let ahead = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..7])
        .await
        .expect_err("old v7 program must reject newer schema");
    assert_eq!(ahead.code, "platform.schema-ahead");
    drop(client);

    // 失败回滚：迁移 8 中途失败不得留下半建表/半加列。
    let Some(rollback_db) = test_database("s3c_migration_v8_rollback").await else {
        return;
    };
    let mut client = connect(rollback_db.app_url()).await;
    apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..7])
        .await
        .unwrap();
    client
        .batch_execute("CREATE TABLE hivepost_platform.account_totp (probe TEXT)")
        .await
        .unwrap();
    let err = apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .expect_err("migration 8 must fail on conflicting table");
    assert_eq!(err.code, "platform.migration");
    let max_version: i64 = client
        .query_one(
            "SELECT MAX(version)::bigint FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(max_version, 7);
    let instance_table: Option<String> = client
        .query_one(
            "SELECT to_regclass('hivepost_platform.instance_settings')::text",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(instance_table, None, "失败迁移不得留下半建表");
    let policy_column: i64 = client
        .query_one(
            "SELECT count(*) FROM information_schema.columns
             WHERE table_schema = 'hivepost_platform' AND table_name = 'accounts'
               AND column_name = 'password_policy_version'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(policy_column, 0, "失败迁移不得留下半加列");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_empty_database_has_no_instance_settings_before_setup() {
    let Some(db) = test_database("s3c_fresh_empty").await else {
        return;
    };
    let mut client = connect(db.app_url()).await;
    let report = apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    assert_eq!(report.to_version, 17);
    assert_eq!(table_count(&client, "instance_settings").await, 0);
    assert_eq!(table_count(&client, "login_throttle").await, 0);
    assert_eq!(table_count(&client, "login_challenges").await, 0);
    assert_eq!(table_count(&client, "account_totp").await, 0);
}

// ───────────────────────── setup：personal 默认 + Agent 默认勾选/不自动授权 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_personal_default_creates_e2ee_shell_installs_agent_without_permissions() {
    let Some(db) = test_database("s3c_setup_personal").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(
        &db,
        tmp.path(),
        SpawnOptions {
            setup_token: Some(SETUP_TOKEN),
            ..SpawnOptions::default()
        },
    );
    let port = server.port;

    let resp = http(port, "GET", "/api/auth/me", &[], None);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.json()["setupRequired"], true);

    // 无/错 setup token 403；非法字段/档位/口令/工作区名 400 auth.validation。
    let valid = json!({"username": "owner", "password": OWNER_PASSWORD});
    let resp = setup_request(port, None, &valid);
    assert_eq!(resp.status, 403, "{}", resp.text());
    assert_eq!(resp.code(), "auth.setup-forbidden");
    let resp = setup_request(port, Some("wrong-token"), &valid);
    assert_eq!(resp.status, 403);
    for (label, body) in [
        (
            "unknown field",
            json!({"username":"owner","password":OWNER_PASSWORD,"extra":1}),
        ),
        (
            "bad profile",
            json!({"username":"owner","password":OWNER_PASSWORD,"installProfile":"enterprise"}),
        ),
        (
            "weak password",
            json!({"username":"owner","password":"short"}),
        ),
        (
            "too long name",
            json!({"username":"owner","password":OWNER_PASSWORD,"workspaceName":"x".repeat(81)}),
        ),
        (
            "control-only name",
            json!({"username":"owner","password":OWNER_PASSWORD,"workspaceName":"\u{7}\u{1b}"}),
        ),
    ] {
        let resp = setup_request(port, Some(SETUP_TOKEN), &body);
        assert_eq!(resp.status, 400, "{label}: {}", resp.text());
        let expected_code = if label == "weak password" {
            "auth.password-policy"
        } else {
            "auth.validation"
        };
        assert_eq!(resp.code(), expected_code, "{label}: {}", resp.text());
    }
    assert_eq!(resp_status_body_count(&db).await, 0);

    // 个人档默认（缺省 installProfile=personal、agentWorkbench=true、workspaceName 默认我的工作区）。
    let resp = setup_request(
        port,
        Some(SETUP_TOKEN),
        &json!({
            "username": "owner",
            "password": OWNER_PASSWORD,
            "workspaceName": "  合成个人工作区  ",
        }),
    );
    assert_eq!(resp.status, 200, "{}", resp.text());
    let body = resp.json();
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["redirectTo"], "/console");
    assert!(body.get("totpSetupRequired").is_none());
    assert_eq!(body["totpEnabled"], false);
    assert_eq!(body["installProfile"], "personal");
    assert_eq!(body["defaultWorkspaceName"], "合成个人工作区");
    assert_eq!(body["agentWorkbench"]["selected"], true);
    assert_eq!(body["agentWorkbench"]["installed"], true);
    assert_eq!(body["agentWorkbench"]["enabled"], true);
    assert_eq!(body["agentWorkbench"]["installFailed"], false);
    assert_eq!(body["agentWorkbench"]["retryable"], false);
    let workspace_id = body["user"]["workspaceId"].as_str().unwrap().to_string();
    assert!(workspace_id.starts_with("ws_"));
    assert_ne!(workspace_id, "ws_default");
    assert_eq!(body["defaultWorkspaceId"], workspace_id);
    assert_eq!(body["user"]["workspaceRole"], "workspace_owner");
    let session = parse_session(&resp);
    enroll(port, &session, "owner", OWNER_PASSWORD);

    // 重复 setup 409；重复不产生新账号。
    let resp = setup_request(
        port,
        Some(SETUP_TOKEN),
        &json!({"username":"other","password":"Tundra-River-Pass-2026"}),
    );
    assert_eq!(resp.status, 409, "{}", resp.text());
    assert_eq!(resp.code(), "auth.already-initialized");

    // 数据库持久化与秘密边界。
    let client = connect(db.app_url()).await;
    let ws_row: (String, String, String, i64, i64, Option<String>, String) = {
        let row = client
            .query_one(
                "SELECT slug, name, vault_mode, key_epoch, directory_version, directory_sha256, rotation_state
                 FROM hivepost_platform.workspaces WHERE id = $1",
                &[&workspace_id],
            )
            .await
            .unwrap();
        (
            row.get(0),
            row.get(1),
            row.get(2),
            row.get(3),
            row.get(4),
            row.get(5),
            row.get(6),
        )
    };
    assert_eq!(ws_row.0, "default");
    assert_eq!(ws_row.1, "合成个人工作区");
    assert_eq!(ws_row.2, "ordinary");
    assert_eq!(
        (ws_row.3, ws_row.4, ws_row.5, ws_row.6.as_str()),
        (0, 0, None, "steady")
    );
    let settings: (String, Option<String>, bool) = {
        let row = client
            .query_one(
                "SELECT install_profile, default_workspace_id, agent_workbench_selected
                 FROM hivepost_platform.instance_settings WHERE id = 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(
        settings,
        ("personal".to_string(), Some(workspace_id.clone()), true)
    );
    assert_eq!(
        client
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.workspaces WHERE id = 'ws_default' OR vault_mode = 'legacy_seed'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    let quota: (i64, i64, i32, i32) = {
        let row = client
            .query_one(
                "SELECT max_bytes, max_objects, max_members, max_plugins FROM hivepost_platform.workspace_quotas WHERE workspace_id = $1",
                &[&workspace_id],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2), row.get(3))
    };
    assert_eq!(quota, (64 * 1024 * 1024 * 1024, 200_000, 64, 64));
    let setup_audit: (Value, String) = {
        let row = client
            .query_one(
                "SELECT detail, action FROM hivepost_platform.audit_events
                 WHERE action = 'platform.setup' ORDER BY id DESC LIMIT 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(setup_audit.1, "platform.setup");
    assert_eq!(setup_audit.0["installProfile"], "personal");
    assert_eq!(setup_audit.0["agentWorkbench"], true);
    assert_eq!(setup_audit.0["workspaceId"], workspace_id);
    assert!(!setup_audit.0.to_string().contains(OWNER_PASSWORD));
    assert_eq!(table_count(&client, "workspace_plugins").await, 0);
    assert_eq!(table_count(&client, "account_totp").await, 1);
    assert_eq!(table_count(&client, "login_throttle").await, 0);

    // /me 公开字段；Agent 已安装启用但未自动授予任何权限。
    let me = session_request(port, &session, "GET", "/api/auth/me", None);
    assert_eq!(me.status, 200);
    let me = me.json();
    assert_eq!(me["setupRequired"], false);
    assert_eq!(me["installProfile"], "personal");
    assert_eq!(me["defaultWorkspaceId"], workspace_id);
    assert_eq!(me["agentWorkbenchInstalled"], true);
    assert_eq!(me["passwordChangeRequired"], false);
    assert!(me.get("totpSetupRequired").is_none());
    assert_eq!(me["totpEnabled"], true);

    let profile = session_request(
        port,
        &session,
        "GET",
        "/api/platform/admin/instance/profile",
        None,
    );
    assert_eq!(profile.status, 200);
    let profile = profile.json();
    assert_eq!(profile["installProfile"], "personal");
    assert_eq!(profile["workspaceMode"], "single");
    assert_eq!(profile["defaultWorkspaceId"], workspace_id);
    assert_eq!(profile["agentWorkbenchSelected"], true);
    assert_eq!(profile["legacySeedPresent"], false);

    let plugins = session_request(port, &session, "GET", "/api/platform/admin/plugins", None);
    assert_eq!(plugins.status, 200);
    let plugins = plugins.json();
    let agent = plugins["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|plugin| plugin["manifest"]["id"] == "agent-workbench")
        .expect("setup 后应已安装 agent-workbench");
    assert_eq!(agent["enabled"], true);
    assert!(agent["grantedPermissions"].as_array().unwrap().is_empty());
    assert_eq!(audit_count(&client, "plugin.install").await, 1);
    assert_eq!(audit_count(&client, "plugin.enable").await, 1);
    assert_eq!(
        audit_count(&client, "instance.agent-workbench.install-failed").await,
        0
    );
}

async fn resp_status_body_count(db: &TestDatabase) -> i64 {
    let client = connect(db.app_url()).await;
    client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.accounts",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

// ───────────────────────── team/blank 档位、切档约束、取消 Agent 与后续安装 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profiles_team_blank_switch_constraints_agent_opt_out_and_later_install() {
    let Some(db) = test_database("s3c_profiles_team").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path(), SpawnOptions::default());
    let port = server.port;

    // team + 取消 Agent；空 workspaceName 400；默认名称团队工作区。
    let resp = setup_request(
        port,
        None,
        &json!({"username":"owner","password":OWNER_PASSWORD,"installProfile":"team","agentWorkbench":false,"workspaceName":"   "}),
    );
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert_eq!(resp.code(), "auth.validation");
    let resp = setup_request(
        port,
        None,
        &json!({"username":"owner","password":OWNER_PASSWORD,"installProfile":"team","agentWorkbench":false}),
    );
    assert_eq!(resp.status, 200, "{}", resp.text());
    let body = resp.json();
    assert_eq!(body["installProfile"], "team");
    assert_eq!(body["defaultWorkspaceName"], "团队工作区");
    assert_eq!(body["agentWorkbench"]["selected"], false);
    assert_eq!(body["agentWorkbench"]["installed"], false);
    assert_eq!(body["agentWorkbench"]["installFailed"], false);
    let session = parse_session(&resp);
    enroll(port, &session, "owner", OWNER_PASSWORD);
    let first_ws = body["user"]["workspaceId"].as_str().unwrap().to_string();

    let client = connect(db.app_url()).await;
    assert_eq!(
        client
            .query_one(
                "SELECT name FROM hivepost_platform.workspaces WHERE id = $1",
                &[&first_ws],
            )
            .await
            .unwrap()
            .get::<_, String>(0),
        "团队工作区"
    );
    assert_eq!(table_count(&client, "workspace_plugins").await, 0);
    assert_eq!(
        audit_count(&client, "instance.agent-workbench.install-failed").await,
        0
    );
    let plugins = session_request(port, &session, "GET", "/api/platform/admin/plugins", None);
    assert_eq!(plugins.status, 200);
    assert!(plugins.json()["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .all(|p| p["manifest"]["id"] != "agent-workbench"));

    // 取消后可在管理 API 安装并启用，仍不自动授予权限，也不写 workspace_plugins 行。
    let install = session_request(
        port,
        &session,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&json!({"sourceId": "agent-workbench"})),
    );
    assert_eq!(install.status, 200, "{}", install.text());
    let enable = session_request(
        port,
        &session,
        "POST",
        "/api/platform/admin/plugins/agent-workbench/enable",
        Some(&json!({})),
    );
    assert_eq!(enable.status, 200, "{}", enable.text());
    assert_eq!(table_count(&client, "workspace_plugins").await, 0);
    let plugins =
        session_request(port, &session, "GET", "/api/platform/admin/plugins", None).json();
    let agent = plugins["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["manifest"]["id"] == "agent-workbench")
        .unwrap();
    assert_eq!(agent["enabled"], true);
    assert!(agent["grantedPermissions"].as_array().unwrap().is_empty());

    // 档位 API：非法/未知字段 400；team→personal 1 个工作区允许并写审计；重复同档不重复审计。
    let resp = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile": "enterprise"})),
    );
    assert_eq!(resp.status, 400);
    assert_eq!(resp.code(), "auth.validation");
    let resp = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile": "personal", "extra": true})),
    );
    assert_eq!(resp.status, 400);
    assert_eq!(resp.code(), "auth.validation");
    let resp = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile": "personal"})),
    );
    assert_eq!(resp.status, 200, "{}", resp.text());
    let personal = resp.json();
    assert_eq!(personal["installProfile"], "personal");
    assert_eq!(personal["workspaceMode"], "single");
    assert_eq!(audit_count(&client, "instance.profile.changed").await, 1);
    let audit_detail: Value = client
        .query_one(
            "SELECT detail FROM hivepost_platform.audit_events WHERE action = 'instance.profile.changed' ORDER BY id DESC LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(audit_detail["oldProfile"], "team");
    assert_eq!(audit_detail["newProfile"], "personal");
    let resp = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile": "personal"})),
    );
    assert_eq!(resp.status, 200);
    assert_eq!(audit_count(&client, "instance.profile.changed").await, 1);

    // 个人档：创建第二个工作区 / 邀请均 409 workspace.mode。
    let device_id = insert_fake_device(db.app_url(), &session.account_id, "switch").await;
    let repo = repo_for(&db, tmp.path()).await;
    let err = repo
        .create_workspace_ordinary(CreateOrdinaryWorkspaceRequest {
            actor_account_id: session.account_id.clone(),
            workspace_id: None,
            slug: "second".to_string(),
            name: "第二工作区".to_string(),
            request_id: "req-ws-mode-personal".to_string(),
        })
        .await
        .expect_err("personal must reject second ordinary workspace");
    assert_eq!(err.code, "workspace.mode");
    let err = repo
        .create_invitation(CreateInvitationRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: device_id.clone(),
            workspace_id: first_ws.clone(),
            invitee_account_id: "acc_none".to_string(),
            role: "workspace_viewer".to_string(),
            history_scope: "from_now".to_string(),
            grant_history: false,
            expires_in_secs: None,
            request_id: "req-invite-mode-personal".to_string(),
        })
        .await
        .expect_err("personal must reject invitation");
    assert_eq!(err.code, "workspace.mode");
    assert_eq!(table_count(&client, "workspace_invitations").await, 0);

    // 切回 team 后可创建第二工作区；再切 personal 因 >1 活动工作区 409 workspace.mode 且审计不增。
    let resp = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile": "team"})),
    );
    assert_eq!(resp.status, 200);
    let created = repo
        .create_workspace_ordinary(CreateOrdinaryWorkspaceRequest {
            actor_account_id: session.account_id.clone(),
            workspace_id: None,
            slug: "second".to_string(),
            name: "第二工作区".to_string(),
            request_id: "req-ws-team-second".to_string(),
        })
        .await
        .expect("team must allow second workspace");
    assert!(created.id.starts_with("ws_"));
    let resp = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile": "personal"})),
    );
    assert_eq!(resp.status, 409, "{}", resp.text());
    assert_eq!(resp.code(), "workspace.mode");
    assert_eq!(
        client
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.workspaces WHERE status = 'active'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
    assert_eq!(audit_count(&client, "instance.profile.changed").await, 2);

    // 删除（墓碑）一个工作区后 active 计数为 1，允许切回 personal；切档不删数据。
    client
        .execute(
            "UPDATE hivepost_platform.workspaces SET status = 'deleted' WHERE id = $1",
            &[&created.id],
        )
        .await
        .unwrap();
    let resp = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile": "personal"})),
    );
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        client
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.workspaces",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
    drop(client);

    // 空白档独立实例：不建默认工作区、忽略 workspaceName、不默认勾选 Agent。
    let Some(blank_db) = test_database("s3c_profiles_blank").await else {
        return;
    };
    let blank_tmp = tempdir().unwrap();
    let blank_server = spawn_server(&blank_db, blank_tmp.path(), SpawnOptions::default());
    let resp = setup_request(
        blank_server.port,
        None,
        &json!({
            "username": "owner",
            "password": OWNER_PASSWORD,
            "installProfile": "blank",
            "workspaceName": "x".repeat(200),
        }),
    );
    assert_eq!(resp.status, 200, "{}", resp.text());
    let blank_body = resp.json();
    assert_eq!(blank_body["installProfile"], "blank");
    assert!(blank_body["defaultWorkspaceId"].is_null());
    assert!(blank_body["user"]["workspaceId"].is_null());
    assert!(blank_body["user"]["workspaceRole"].is_null());
    assert_eq!(blank_body["agentWorkbench"]["selected"], false);
    assert_eq!(blank_body["agentWorkbench"]["installed"], false);
    let blank_session = parse_session(&resp);
    enroll(blank_server.port, &blank_session, "owner", OWNER_PASSWORD);
    let blank_client = connect(blank_db.app_url()).await;
    assert_eq!(table_count(&blank_client, "workspaces").await, 0);
    assert_eq!(table_count(&blank_client, "workspace_memberships").await, 0);
    let blank_settings: (String, Option<String>, bool) = {
        let row = blank_client
            .query_one(
                "SELECT install_profile, default_workspace_id, agent_workbench_selected
                 FROM hivepost_platform.instance_settings WHERE id = 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(blank_settings, ("blank".to_string(), None, false));
    let me = session_request(
        blank_server.port,
        &blank_session,
        "GET",
        "/api/auth/me",
        None,
    )
    .json();
    assert_eq!(me["installProfile"], "blank");
    assert!(me["defaultWorkspaceId"].is_null());
    assert_eq!(me["agentWorkbenchInstalled"], false);
    // 空白档允许之后创建工作区。
    let blank_device =
        insert_fake_device(blank_db.app_url(), &blank_session.account_id, "blank").await;
    let blank_repo = repo_for(&blank_db, blank_tmp.path()).await;
    let created = blank_repo
        .create_workspace_e2ee(CreateWorkspaceRequest {
            actor_account_id: blank_session.account_id.clone(),
            actor_device_id: blank_device,
            workspace_id: None,
            slug: "first".to_string(),
            name: "首个工作区".to_string(),
            request_id: "req-blank-first".to_string(),
        })
        .await
        .expect("blank must allow creating first workspace");
    assert!(created.id.starts_with("ws_"));
}

// ───────────────────────── Agent 验签失败降级 + 可重试提示 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_precheck_failure_degrades_setup_with_failure_audit() {
    let Some(db) = test_database("s3c_agent_degrade").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    // 仅保留被篡改签名的 agent-workbench 包：预检只读验签失败，不落盘。
    let plugins = tmp.path().join("plugins");
    let target = plugins.join("agent-workbench");
    copy_dir(&seed_sources().join("agent-workbench"), &target);
    let sig_path = target.join("publisher.sig.json");
    let mut sig: Value = serde_json::from_str(&fs::read_to_string(&sig_path).unwrap()).unwrap();
    let original_len = sig["signature"].as_str().unwrap().len();
    sig["signature"] = json!("A".repeat(original_len));
    fs::write(&sig_path, serde_json::to_vec(&sig).unwrap()).unwrap();

    let server = spawn_server(
        &db,
        tmp.path(),
        SpawnOptions {
            plugins_dir: plugins,
            with_registry: true,
            setup_token: None,
        },
    );
    let resp = setup_request(
        server.port,
        None,
        &json!({"username":"owner","password":OWNER_PASSWORD,"installProfile":"personal","agentWorkbench":true}),
    );
    assert_eq!(resp.status, 200, "{}", resp.text());
    let body = resp.json();
    assert_eq!(body["agentWorkbench"]["selected"], true);
    assert_eq!(body["agentWorkbench"]["installed"], false);
    assert_eq!(body["agentWorkbench"]["enabled"], false);
    assert_eq!(body["agentWorkbench"]["installFailed"], true);
    assert_eq!(body["agentWorkbench"]["retryable"], true);
    assert_eq!(body["agentWorkbenchInstalled"], false);
    let session = parse_session(&resp);
    enroll(server.port, &session, "owner", OWNER_PASSWORD);
    let workspace_id = body["user"]["workspaceId"].as_str().unwrap().to_string();
    let client = connect(db.app_url()).await;
    assert_eq!(
        client
            .query_one(
                "SELECT vault_mode FROM hivepost_platform.workspaces WHERE id = $1",
                &[&workspace_id],
            )
            .await
            .unwrap()
            .get::<_, String>(0),
        "ordinary"
    );
    let failure: (String, Value) = {
        let row = client
            .query_one(
                "SELECT outcome, detail FROM hivepost_platform.audit_events
                 WHERE action = 'instance.agent-workbench.install-failed' ORDER BY id DESC LIMIT 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(failure.0, "failure");
    assert_eq!(failure.1["sourceId"], "agent-workbench");
    assert_eq!(failure.1["installProfile"], "personal");
    assert!(failure.1["code"].is_string());
    let detail_text = failure.1.to_string();
    assert!(!detail_text.contains(&tmp.path().display().to_string()));
    assert!(!detail_text.contains(OWNER_PASSWORD));
    let me = session_request(server.port, &session, "GET", "/api/auth/me", None).json();
    assert_eq!(me["agentWorkbenchInstalled"], false);
    let plugins = session_request(
        server.port,
        &session,
        "GET",
        "/api/platform/admin/plugins",
        None,
    )
    .json();
    assert!(plugins["plugins"].as_array().unwrap().is_empty());
    let profile = session_request(
        server.port,
        &session,
        "GET",
        "/api/platform/admin/instance/profile",
        None,
    )
    .json();
    assert_eq!(profile["agentWorkbenchSelected"], true);
    // 旧 /admin 已并入控制台；Agent 工作台重试入口由控制台「扩展」页按同一份实例档位数据渲染。
    let console = session_request(server.port, &session, "GET", "/console", None);
    assert_eq!(console.status, 200);
    assert!(console.text().contains("console-root"));
    let legacy_admin = session_request(server.port, &session, "GET", "/admin", None);
    assert_eq!(legacy_admin.status, 404);
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let src = entry.path();
        let dst = to.join(entry.file_name());
        if src.is_dir() {
            copy_dir(&src, &dst);
        } else {
            fs::copy(&src, &dst).unwrap();
        }
    }
}

// ───────────────────────── Q5：普通工作区默认 + 保险柜可选 + 既有 E2EE 兼容 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_workspace_default_api_vault_coexistence_and_existing_e2ee_compat() {
    let Some(db) = test_database("q5_ordinary_default").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path(), SpawnOptions::default());
    let port = server.port;

    // 登录/初始化页不出现保险柜/端到端加密提示。
    let login = http(port, "GET", "/login", &[], None);
    assert_eq!(login.status, 200);
    let login_text = login.text();
    assert!(!login_text.contains("保险柜"), "初始化页不应出现保险柜提示");
    assert!(
        !login_text.contains("端到端加密"),
        "初始化页不应出现端到端加密提示"
    );

    let resp = setup_request(
        port,
        None,
        &json!({"username":"owner","password":OWNER_PASSWORD,"agentWorkbench":false}),
    );
    assert_eq!(resp.status, 200, "{}", resp.text());
    let body = resp.json();
    let ws_id = body["defaultWorkspaceId"].as_str().unwrap().to_string();
    let session = parse_session(&resp);
    enroll(port, &session, "owner", OWNER_PASSWORD);

    // 默认工作区为 ordinary；列表/详情可用且不需要设备/密钥。
    let listed = session_request(port, &session, "GET", "/api/workspaces", None);
    assert_eq!(listed.status, 200, "{}", listed.text());
    let list = listed.json();
    let arr = list["workspaces"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["workspaceId"], ws_id);
    assert_eq!(arr[0]["vaultMode"], "ordinary");
    assert_eq!(arr[0]["keyEpoch"], 0);
    assert_eq!(arr[0]["directoryVersion"], 0);
    assert_eq!(arr[0]["role"], "workspace_owner");

    let detail = session_request(
        port,
        &session,
        "GET",
        &format!("/api/workspaces/{ws_id}"),
        None,
    );
    assert_eq!(detail.status, 200, "{}", detail.text());
    let detail_json = detail.json();
    assert_eq!(detail_json["workspace"]["vaultMode"], "ordinary");
    assert_eq!(detail_json["role"], "workspace_owner");
    assert_eq!(detail_json["members"].as_array().unwrap().len(), 1);
    assert!(detail_json["directoryHead"].is_null());
    assert!(detail_json["keyEpochs"].as_array().unwrap().is_empty());

    // 个人档：第二个普通工作区 409 workspace.mode；可选保险柜工作区可并存（至多 1 个）。
    let second = session_request(
        port,
        &session,
        "POST",
        "/api/workspaces/ordinary",
        Some(&json!({"slug":"second","name":"第二普通工作区"})),
    );
    assert_eq!(second.status, 409, "{}", second.text());
    assert_eq!(second.code(), "workspace.mode");
    let device_id = insert_fake_device(db.app_url(), &session.account_id, "q5vault").await;
    let repo = repo_for(&db, tmp.path()).await;
    let vault_ws = repo
        .create_workspace_e2ee(CreateWorkspaceRequest {
            actor_account_id: session.account_id.clone(),
            actor_device_id: device_id,
            workspace_id: None,
            slug: "vault-one".to_string(),
            name: "保险柜工作区".to_string(),
            request_id: "req-q5-vault-personal".to_string(),
        })
        .await
        .expect("personal profile should allow one optional vault workspace");
    assert_eq!(vault_ws.vault_mode, "workspace_e2ee");
    let listed = session_request(port, &session, "GET", "/api/workspaces", None).json();
    let arr = listed["workspaces"].as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(arr
        .iter()
        .any(|item| item["workspaceId"] == ws_id && item["vaultMode"] == "ordinary"));
    assert!(arr
        .iter()
        .any(|item| item["workspaceId"] == vault_ws.id && item["vaultMode"] == "workspace_e2ee"));

    // 团队档可创建第二个普通工作区；再切个人档因 >1 普通工作区 409。
    let to_team = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile":"team"})),
    );
    assert_eq!(to_team.status, 200, "{}", to_team.text());
    let created = session_request(
        port,
        &session,
        "POST",
        "/api/workspaces/ordinary",
        Some(&json!({"slug":"second","name":"第二普通工作区"})),
    );
    assert_eq!(created.status, 200, "{}", created.text());
    let created = created.json();
    assert_eq!(created["vaultMode"], "ordinary");
    assert_eq!(created["keyEpoch"], 0);
    let to_personal = session_request(
        port,
        &session,
        "PUT",
        "/api/platform/admin/instance/profile",
        Some(&json!({"installProfile":"personal"})),
    );
    assert_eq!(to_personal.status, 409, "{}", to_personal.text());
    assert_eq!(to_personal.code(), "workspace.mode");

    // 既有 E2EE 实例兼容：把默认工作区视为既有 workspace_e2ee，登录/列表/详情保持原样，
    // 新建工作区默认普通工作区，不迁移/不转换既有 E2EE 行。
    let client = connect(db.app_url()).await;
    client
        .execute(
            "UPDATE hivepost_platform.workspaces SET vault_mode = 'workspace_e2ee' WHERE id = $1",
            &[&ws_id],
        )
        .await
        .unwrap();
    let listed = session_request(port, &session, "GET", "/api/workspaces", None).json();
    let arr = listed["workspaces"].as_array().unwrap();
    let existing = arr
        .iter()
        .find(|item| item["workspaceId"] == ws_id)
        .expect("existing E2EE workspace must stay listed");
    assert_eq!(existing["vaultMode"], "workspace_e2ee");
    let existing_detail = session_request(
        port,
        &session,
        "GET",
        &format!("/api/workspaces/{ws_id}"),
        None,
    );
    assert_eq!(existing_detail.status, 200, "{}", existing_detail.text());
    assert_eq!(
        existing_detail.json()["workspace"]["vaultMode"],
        "workspace_e2ee"
    );
    let new_ws = session_request(
        port,
        &session,
        "POST",
        "/api/workspaces/ordinary",
        Some(&json!({"slug":"third","name":"新普通工作区"})),
    );
    assert_eq!(new_ws.status, 200, "{}", new_ws.text());
    assert_eq!(new_ws.json()["vaultMode"], "ordinary");
    let row: (String, i64, i64) = {
        let r = client
            .query_one(
                "SELECT vault_mode, key_epoch, directory_version FROM hivepost_platform.workspaces WHERE id = $1",
                &[&ws_id],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2))
    };
    assert_eq!(row, ("workspace_e2ee".to_string(), 0, 0));
}

// ───────────────────────── 备份 v4 / 25 表 / verify / 整实例 / 旧 v1/v7 续迁 / 旧 v7 单工作区拒绝 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_v4_25_tables_verify_restore_and_legacy_backups_migrate_to_v8() {
    let Some(db) = test_database("s3c_backup_v4_source").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    {
        let root = tmp.path().join("source-server");
        fs::create_dir_all(&root).unwrap();
        let server = spawn_server(&db, &root, SpawnOptions::default());
        let resp = setup_request(
            server.port,
            None,
            &json!({"username":"owner","password":OWNER_PASSWORD,"installProfile":"team","agentWorkbench":false}),
        );
        assert_eq!(resp.status, 200, "{}", resp.text());
        let setup_session = parse_session(&resp);
        enroll(server.port, &setup_session, "owner", OWNER_PASSWORD);
        convert_default_to_legacy_ws(db.app_url()).await;
        let (login_status, login_token, _login_body) =
            support::auth::login_with_totp(server.port, "owner", OWNER_PASSWORD);
        assert_eq!(login_status, 200, "login failed");
        let session = Session {
            cookie: format!("hivepost_session={login_token}"),
            csrf: setup_session.csrf.clone(),
            account_id: setup_session.account_id.clone(),
        };
        let me = http(
            server.port,
            "GET",
            "/api/auth/me",
            &[("Cookie".to_string(), session.cookie.clone())],
            None,
        );
        let session = Session {
            csrf: me.json()["csrfToken"].as_str().unwrap_or("").to_string(),
            ..session
        };
        let vault = session_request(
            server.port,
            &session,
            "POST",
            "/api/vault/create",
            Some(&json!({"password":"synthetic-vault-pass-1234"})),
        );
        assert_eq!(vault.status, 200, "{}", vault.text());
    }
    let source_data = tmp.path().join("source-server").join("data");
    assert!(source_data.is_dir());
    let client = connect(db.app_url()).await;
    let account_id: String = client
        .query_one(
            "SELECT id FROM hivepost_platform.accounts WHERE username = 'owner'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    client
        .execute(
            "UPDATE hivepost_platform.account_totp
             SET secret_ciphertext = 'synthetic-ciphertext', secret_nonce = $2,
                 last_used_step = 5, recovery_code_hashes = '[\"synthetic-hash\"]'::jsonb
             WHERE account_id = $1",
            &[&account_id, &"a".repeat(24)],
        )
        .await
        .unwrap();
    drop(client);

    let password_file = tmp.path().join("backup-password.txt");
    fs::write(&password_file, "synthetic-vault-pass-1234\n").unwrap();
    let plugins = seed_sources();
    let registry = publisher_registry_fixture();
    let backup_dir = tmp.path().join("backup-v4");
    let (ok, stdout, stderr) = run_ops(&[
        "backup",
        "--data-dir",
        source_data.to_str().unwrap(),
        "--out",
        backup_dir.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        db.app_url(),
        "--plugins-dir",
        plugins.to_str().unwrap(),
        "--publisher-registry",
        registry.to_str().unwrap(),
    ]);
    assert!(ok, "v4 备份失败：{stderr}\n{stdout}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["manifest"]["formatVersion"], 5);
    assert_eq!(report["manifest"]["platform"]["schemaVersion"], 17);
    assert_eq!(report["manifest"]["includes"]["appPackages"], true);
    assert!(report["manifest"]["appData"].is_object());
    assert!(backup_dir.join("app-data.enc").is_file());
    assert!(backup_dir.join("workspace-objects").is_dir());

    let (ok, stdout, stderr) = run_ops(&[
        "verify",
        backup_dir.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
    ]);
    assert!(ok, "v4 离线校验失败：{stderr}\n{stdout}");
    let verify: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verify["formatVersion"], 5);
    assert_eq!(verify["platform"]["schemaVersion"], 17);
    let tables = verify["platform"]["tables"].as_object().unwrap();
    assert_eq!(
        tables.len(),
        31,
        "v5 platform.enc 必须为 31 表（v13 新增媒体资产表，v14 只加账号列，v15 新增 agent_conversations 归属表；v16 新增临时认证表 auth_handoff_codes、v17 新增临时工作流表 tenant_domain_requests，均不进备份清单）"
    );
    assert!(tables.contains_key("instance_settings"));
    assert!(tables.contains_key("account_totp"));
    assert!(tables.contains_key("media_assets"));
    assert!(tables.contains_key("agent_conversations"));
    assert_eq!(tables["media_assets"], 0);
    assert_eq!(tables["agent_conversations"], 0);
    for content_table in [
        "content_types",
        "content_entries",
        "content_terms",
        "content_entry_terms",
        "media_assets",
    ] {
        assert!(
            tables.contains_key(content_table),
            "备份应包含 {content_table}"
        );
    }
    for excluded in [
        "login_throttle",
        "login_challenges",
        "auth_handoff_codes",
        "tenant_domain_requests",
        "server_app_operations",
    ] {
        assert!(!tables.contains_key(excluded), "v4 备份不得包含 {excluded}");
    }
    assert_eq!(tables["instance_settings"], 1);
    assert_eq!(tables["account_totp"], 1);
    assert_eq!(tables["content_types"], 2);
    assert_eq!(tables["content_entries"], 0);
    assert!(verify["workspaceObjects"].is_object());

    // 整实例恢复到干净库+目录：保持 schema v8 且实例设置/TOTP 行随备份恢复。
    let Some(target_db) = test_database("s3c_backup_v4_target").await else {
        return;
    };
    let restored_data = tmp.path().join("restored-data");
    let restored_registry = tmp.path().join("restored-registry.json");
    let (ok, stdout, stderr) = run_ops(&[
        "restore",
        backup_dir.to_str().unwrap(),
        "--data-dir",
        restored_data.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        target_db.app_url(),
        "--plugins-dir",
        plugins.to_str().unwrap(),
        "--publisher-registry-out",
        restored_registry.to_str().unwrap(),
    ]);
    assert!(ok, "v4 整实例恢复失败：{stderr}\n{stdout}");
    let restored: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(restored["formatVersion"], 5);
    assert_eq!(restored["platform"]["schemaVersion"], 17);
    let target_client = connect(target_db.app_url()).await;
    assert_eq!(
        target_client
            .query_one(
                "SELECT install_profile FROM hivepost_platform.instance_settings WHERE id = 1",
                &[],
            )
            .await
            .unwrap()
            .get::<_, String>(0),
        "team"
    );
    assert_eq!(table_count(&target_client, "account_totp").await, 1);
    assert_eq!(table_count(&target_client, "login_throttle").await, 0);
    assert_eq!(table_count(&target_client, "login_challenges").await, 0);
    drop(target_client);

    // 旧 v1（schema v2）备份：整实例恢复保持 v2，由新程序启动续迁 v8。
    let Some(v1_db) = test_database("s3c_backup_legacy_v1").await else {
        return;
    };
    let mut v1_client = connect(v1_db.app_url()).await;
    let v1_report = apply_migrations(&mut v1_client, &PLATFORM_MIGRATIONS[..2])
        .await
        .unwrap();
    assert_eq!(v1_report.to_version, 2);
    drop(v1_client);
    let v1_backup = tmp.path().join("backup-legacy-v1");
    let (ok, stdout, stderr) = run_ops(&[
        "backup",
        "--data-dir",
        source_data.to_str().unwrap(),
        "--out",
        v1_backup.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        v1_db.app_url(),
        "--plugins-dir",
        plugins.to_str().unwrap(),
    ]);
    assert!(ok, "旧 v1/schema2 备份失败：{stderr}\n{stdout}");
    let v1_manifest: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v1_manifest["manifest"]["formatVersion"], 1);
    assert_eq!(v1_manifest["manifest"]["platform"]["schemaVersion"], 2);
    let Some(v1_restore_db) = test_database("s3c_backup_legacy_v1_restore").await else {
        return;
    };
    let v1_restore_data = tmp.path().join("v1-restored-data");
    let (ok, stdout, stderr) = run_ops(&[
        "restore",
        v1_backup.to_str().unwrap(),
        "--data-dir",
        v1_restore_data.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        v1_restore_db.app_url(),
        "--plugins-dir",
        plugins.to_str().unwrap(),
    ]);
    assert!(ok, "旧 v1 整实例恢复失败：{stderr}\n{stdout}");
    let v1_restored: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v1_restored["platform"]["schemaVersion"], 2);
    let mut v1_restore_client = connect(v1_restore_db.app_url()).await;
    let migrated = apply_migrations(&mut v1_restore_client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    assert_eq!(migrated.from_version, 2);
    assert_eq!(migrated.to_version, 17);
    assert_eq!(
        migrated.applied,
        vec![3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
    );
    let v1_tables: i64 = v1_restore_client
        .query_one(
            "SELECT count(*)::bigint FROM information_schema.tables
             WHERE table_schema = 'hivepost_platform'
               AND table_name IN ('instance_settings', 'account_totp', 'login_throttle', 'login_challenges')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(v1_tables, 4);
    drop(v1_restore_client);

    // 旧 v7（schema v7 / formatVersion=3）备份：保持 v7；单工作区恢复拒绝并指引整实例恢复；
    // 新程序续迁 v8 时为既有账号插入 instance_settings(1,'team',NULL,FALSE)。
    let Some(v7_db) = test_database("s3c_backup_legacy_v7").await else {
        return;
    };
    let mut v7_client = connect(v7_db.app_url()).await;
    apply_migrations(&mut v7_client, &PLATFORM_MIGRATIONS[..7])
        .await
        .unwrap();
    v7_client
        .execute(
            "INSERT INTO hivepost_platform.accounts (id, username, display_name, status)
             VALUES ('acc_legacy_v7', 'legacy_v7_user', 'legacy', 'active')",
            &[],
        )
        .await
        .unwrap();
    drop(v7_client);
    let v7_backup = tmp.path().join("backup-legacy-v7");
    let (ok, stdout, stderr) = run_ops(&[
        "backup",
        "--data-dir",
        source_data.to_str().unwrap(),
        "--out",
        v7_backup.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        v7_db.app_url(),
        "--plugins-dir",
        plugins.to_str().unwrap(),
        "--publisher-registry",
        registry.to_str().unwrap(),
    ]);
    assert!(ok, "旧 v7/schema7 备份失败：{stderr}\n{stdout}");
    let v7_manifest: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v7_manifest["manifest"]["formatVersion"], 3);
    assert_eq!(v7_manifest["manifest"]["platform"]["schemaVersion"], 7);

    let Some(v7_single_db) = test_database("s3c_legacy_v7_single_ws").await else {
        return;
    };
    let single_data = tmp.path().join("v7-single-data");
    let (ok, stdout, stderr) = run_ops(&[
        "restore-workspace",
        v7_backup.to_str().unwrap(),
        "--workspace-id",
        "ws_any",
        "--data-dir",
        single_data.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        v7_single_db.app_url(),
    ]);
    assert!(!ok, "旧 v7 备份单工作区恢复必须拒绝：{stdout}");
    assert!(
        stderr.contains("server-backup.unsupported")
            || stdout.contains("server-backup.unsupported"),
        "旧 v7 备份单工作区恢复必须返回 server-backup.unsupported：{stderr}\n{stdout}"
    );
    assert!(
        format!("{stderr}{stdout}").contains("整实例恢复"),
        "错误消息应指引改走整实例恢复：{stderr}\n{stdout}"
    );

    let Some(v7_restore_db) = test_database("s3c_backup_legacy_v7_restore").await else {
        return;
    };
    let v7_restore_data = tmp.path().join("v7-restored-data");
    let (ok, stdout, stderr) = run_ops(&[
        "restore",
        v7_backup.to_str().unwrap(),
        "--data-dir",
        v7_restore_data.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--database-url",
        v7_restore_db.app_url(),
        "--plugins-dir",
        plugins.to_str().unwrap(),
    ]);
    assert!(ok, "旧 v7 整实例恢复失败：{stderr}\n{stdout}");
    let v7_restored: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v7_restored["formatVersion"], 3);
    assert_eq!(v7_restored["platform"]["schemaVersion"], 7);
    let mut v7_restore_client = connect(v7_restore_db.app_url()).await;
    let migrated = apply_migrations(&mut v7_restore_client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    assert_eq!(migrated.from_version, 7);
    assert_eq!(migrated.to_version, 17);
    assert_eq!(migrated.applied, vec![8, 9, 10, 11, 12, 13, 14, 15, 16, 17]);
    let inserted: (String, Option<String>, bool) = {
        let row = v7_restore_client
            .query_one(
                "SELECT install_profile, default_workspace_id, agent_workbench_selected
                 FROM hivepost_platform.instance_settings WHERE id = 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(inserted, ("team".to_string(), None, false));
    let account_count: i64 = v7_restore_client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.accounts WHERE id = 'acc_legacy_v7'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(account_count, 1);
    drop(v7_restore_client);

    // 未来 formatVersion fail-closed（旧 v7 程序读取 v4 同样在版本白名单阶段拒绝）。
    let future_backup = tmp.path().join("backup-future-v6");
    copy_dir(&backup_dir, &future_backup);
    let manifest_path = future_backup.join("manifest.json");
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["formatVersion"] = json!(6);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let (ok, stdout, stderr) = run_ops(&[
        "verify",
        future_backup.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
    ]);
    assert!(!ok, "未来 formatVersion 必须拒绝：{stdout}");
    assert!(
        stderr.contains("server-backup.version-ahead")
            || stdout.contains("server-backup.version-ahead"),
        "未来 formatVersion 应返回 server-backup.version-ahead：{stderr}\n{stdout}"
    );
    assert!(
        stderr.contains("升级程序") || stdout.contains("升级程序"),
        "未来 formatVersion 应提示升级程序：{stderr}\n{stdout}"
    );
}
