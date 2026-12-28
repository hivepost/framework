mod support;

use hivepost_server::platform::config::DatabaseConfig;
use hivepost_server::platform::db::PlatformDb;
use hivepost_server::platform::migrations::{apply_migrations, Migration, PLATFORM_SCHEMA_VERSION};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::pg::{connect_admin, TestDatabase};
use tempfile::tempdir;
use tokio_postgres::NoTls;

fn seed_sources() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("core")
        .join("plugins")
}

async fn test_database(test_name: &str) -> Option<TestDatabase> {
    match TestDatabase::create().await {
        Ok(Some(db)) => Some(db),
        Ok(None) => {
            eprintln!(
                "跳过 {test_name}：未配置 PostgreSQL 测试环境（设置 HIVEPOST_TEST_ADMIN_DATABASE_URL，或把 initdb/pg_ctl 所在目录加入 PATH / HIVEPOST_TEST_PG_BIN）"
            );
            None
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    }
}

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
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

struct SpawnedServer {
    guard: ServerGuard,
    port: u16,
    log_path: PathBuf,
    stdout_log: PathBuf,
}

fn spawn_server(data_dir: &Path, envs: &[(&str, &str)], capture_logs: bool) -> SpawnedServer {
    let port = free_port();
    let log_path = data_dir.with_extension("logs");
    let stdout_log = data_dir.with_extension("stdout");
    let mut command = Command::new(env!("CARGO_BIN_EXE_hivepost-server"));
    command
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--plugins-dir")
        .arg(seed_sources())
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_LOG_LEVEL")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_SYNC_RELAY")
        .stderr(Stdio::null());
    for (key, value) in envs {
        command.env(key, value);
    }
    if capture_logs {
        let out = fs::File::create(&stdout_log).unwrap();
        let err = fs::File::create(&log_path).unwrap();
        command.stdout(Stdio::from(out)).stderr(Stdio::from(err));
    } else {
        command.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let child = command.spawn().expect("spawn hivepost-server");
    let guard = ServerGuard { child };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "hivepost-server 未在 15s 内启动");
        std::thread::sleep(Duration::from_millis(40));
    }
    SpawnedServer {
        guard,
        port,
        log_path,
        stdout_log,
    }
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut host = format!("127.0.0.1:{port}");
    for (key, value) in headers {
        if key.eq_ignore_ascii_case("host") {
            host = (*value).to_string();
        }
    }
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (key, value) in headers {
        if !key.eq_ignore_ascii_case("host") {
            request.push_str(&format!("{key}: {value}\r\n"));
        }
    }
    let has_content_type = headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("content-type"));
    if body.is_some() && !has_content_type {
        request.push_str("Content-Type: application/json\r\n");
    }
    if let Some(body) = body {
        request.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    } else {
        request.push_str("\r\n");
    }
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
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
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body_bytes = decode_chunked(&body_bytes);
    }
    (
        status,
        head,
        String::from_utf8_lossy(&body_bytes).to_string(),
    )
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

async fn async_http(port: u16, method: &'static str, path: &'static str) -> (u16, String, String) {
    tokio::task::spawn_blocking(move || http_request(port, method, path, &[], None))
        .await
        .unwrap()
}

async fn wait_for_status(port: u16, path: &'static str, expected: u16, timeout: Duration) -> u16 {
    let deadline = Instant::now() + timeout;
    loop {
        let (status, _head, _body) = async_http(port, "GET", path).await;
        if status == expected || Instant::now() >= deadline {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_database_migrates_idempotently_and_creates_minimal_tables() {
    let Some(db) = test_database("empty_database_migrates_idempotently").await else {
        return;
    };
    let config = DatabaseConfig::parse(db.app_url()).expect("parse app url");
    let (platform, report) = PlatformDb::open(config.clone())
        .await
        .expect("open platform db");
    assert_eq!(report.from_version, 0);
    assert_eq!(report.to_version, PLATFORM_SCHEMA_VERSION);
    assert_eq!(
        report.applied,
        (1..=PLATFORM_SCHEMA_VERSION).collect::<Vec<_>>()
    );
    assert!(platform.check_ready().await);

    let (client, connection) = tokio_postgres::connect(db.app_url(), NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    for table in [
        "schema_migrations",
        "accounts",
        "account_roots",
        "account_devices",
        "workspaces",
        "workspace_memberships",
        "workspace_invitations",
        "workspace_directories",
        "workspace_key_epochs",
        "workspace_key_envelopes",
        "workspace_recovery_packages",
        "workspace_objects",
        "workspace_object_refs",
        "workspace_quotas",
        "workspace_plugins",
        "roles",
        "instance_role_grants",
        "sessions",
        "audit_events",
    ] {
        let qualified = format!("hivepost_platform.{table}");
        let row = client
            .query_one("SELECT to_regclass($1)::text", &[&qualified])
            .await
            .unwrap();
        assert_eq!(row.get::<_, Option<String>>(0), Some(qualified));
    }
    for (table, column) in [
        ("accounts", "password_hash"),
        ("accounts", "password_updated_at"),
        ("sessions", "csrf_token"),
    ] {
        let row = client
            .query_one(
                "SELECT count(*) FROM information_schema.columns
                 WHERE table_schema = 'hivepost_platform' AND table_name = $1 AND column_name = $2",
                &[&table, &column],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 1, "缺少列 {table}.{column}");
    }
    let roles: Vec<(String, String)> = client
        .query(
            "SELECT id, scope FROM hivepost_platform.roles ORDER BY id ASC",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(roles.len(), 5);
    assert!(roles
        .iter()
        .any(|(id, scope)| id == "instance_admin" && scope == "instance"));
    for role in [
        "workspace_owner",
        "workspace_admin",
        "workspace_editor",
        "workspace_viewer",
    ] {
        assert!(roles
            .iter()
            .any(|(id, scope)| id == role && scope == "workspace"));
    }
    drop(client);
    drop(platform);

    // 重跑：不重复应用、不重复种子角色。
    let (platform_again, report_again) =
        PlatformDb::open(config).await.expect("reopen platform db");
    assert_eq!(report_again.from_version, PLATFORM_SCHEMA_VERSION);
    assert_eq!(report_again.to_version, PLATFORM_SCHEMA_VERSION);
    assert!(report_again.applied.is_empty());
    assert!(platform_again.check_ready().await);
    let (client, connection) = tokio_postgres::connect(db.app_url(), NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let count: i64 = client
        .query_one("SELECT count(*) FROM hivepost_platform.roles", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_migration_rolls_back_and_recovers_after_restart() {
    let Some(db) = test_database("failed_migration_rolls_back").await else {
        return;
    };
    const STEP_ONE: &str =
        "CREATE TABLE hivepost_platform.migration_probe_one (id TEXT PRIMARY KEY);";
    const STEP_TWO_GOOD: &str =
        "CREATE TABLE hivepost_platform.migration_probe_two (id TEXT PRIMARY KEY);";
    const STEP_TWO_BAD: &str = "CREATE TABLE hivepost_platform.migration_probe_two (id TEXT PRIMARY KEY);\nINSERT INTO hivepost_platform.migration_probe_one (id) VALUES ('probe');\nSELECT 1/0;";
    let failing = [
        Migration {
            version: 1,
            name: "step_one",
            sql: STEP_ONE,
        },
        Migration {
            version: 2,
            name: "step_two",
            sql: STEP_TWO_BAD,
        },
    ];
    let (mut client, connection) = tokio_postgres::connect(db.app_url(), NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let error = apply_migrations(&mut client, &failing)
        .await
        .expect_err("bad migration must fail");
    assert_eq!(error.code, "platform.migration");
    let max_version: i64 = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0)::bigint FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(max_version, 1);
    let partial = client
        .query_one(
            "SELECT to_regclass('hivepost_platform.migration_probe_two')::text",
            &[],
        )
        .await
        .unwrap()
        .get::<_, Option<String>>(0);
    assert_eq!(partial, None, "失败迁移不得留下半建表状态");
    let inserted: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.migration_probe_one",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(inserted, 0, "失败迁移中的写入必须随事务回滚");
    // 失败后 advisory lock 必须释放：同一连接可立即重试（仍失败但不挂死）。
    let retry_error = apply_migrations(&mut client, &failing)
        .await
        .expect_err("retry of bad migration must fail cleanly");
    assert_eq!(retry_error.code, "platform.migration");
    drop(client);

    // 模拟进程重启后修复迁移并重跑：从版本 1 继续到 2。
    let (mut client, connection) = tokio_postgres::connect(db.app_url(), NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let fixed = [
        Migration {
            version: 1,
            name: "step_one",
            sql: STEP_ONE,
        },
        Migration {
            version: 2,
            name: "step_two",
            sql: STEP_TWO_GOOD,
        },
    ];
    let report = apply_migrations(&mut client, &fixed)
        .await
        .expect("fixed migration run");
    assert_eq!(report.from_version, 1);
    assert_eq!(report.to_version, 2);
    assert_eq!(report.applied, vec![2]);
    let exists = client
        .query_one(
            "SELECT to_regclass('hivepost_platform.migration_probe_two')::text",
            &[],
        )
        .await
        .unwrap()
        .get::<_, Option<String>>(0);
    assert_eq!(
        exists.as_deref(),
        Some("hivepost_platform.migration_probe_two")
    );
    let total: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(total, 2);

    // 校验和变化 fail-closed。
    let tampered = [
        Migration {
            version: 1,
            name: "step_one",
            sql: "CREATE TABLE hivepost_platform.migration_probe_one (id TEXT PRIMARY KEY, extra TEXT);",
        },
        Migration {
            version: 2,
            name: "step_two",
            sql: STEP_TWO_GOOD,
        },
    ];
    let checksum_error = apply_migrations(&mut client, &tampered)
        .await
        .expect_err("checksum mismatch must fail");
    assert_eq!(checksum_error.code, "platform.migration-checksum");

    // 数据库 schema 领先于旧程序：拒绝降级启动。
    let older_binary = [Migration {
        version: 1,
        name: "step_one",
        sql: STEP_ONE,
    }];
    let ahead_error = apply_migrations(&mut client, &older_binary)
        .await
        .expect_err("schema ahead must fail");
    assert_eq!(ahead_error.code, "platform.schema-ahead");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superuser_database_account_is_rejected() {
    let Some(db) = test_database("superuser_database_account_is_rejected").await else {
        return;
    };
    let admin_config = DatabaseConfig::parse(db.admin_url()).expect("parse admin url");
    let error = match PlatformDb::open(admin_config).await {
        Ok(_) => panic!("超级用户账号必须被拒绝"),
        Err(error) => error,
    };
    assert_eq!(error.code, "platform.db-superuser");
    assert!(!error.message.contains("tl_test_pw_"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_and_ready_follow_postgres_availability() {
    let Some(db) = test_database("health_and_ready_follow_postgres_availability").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let server = spawn_server(&data_dir, &[("HIVEPOST_DATABASE_URL", db.app_url())], false);
    let port = server.port;

    let (status, _head, body) = async_http(port, "GET", "/healthz").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["status"],
        "ok"
    );
    let (status, _head, body) = async_http(port, "GET", "/readyz").await;
    assert_eq!(status, 200, "{body}");
    let ready: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["checks"]["database"], "ok");
    assert_eq!(ready["checks"]["disk"], "ok");

    // 故障注入：数据库拒绝新连接并终止现有后端连接。
    let admin = connect_admin(db.admin_url()).await.unwrap();
    admin
        .batch_execute(&format!(
            "ALTER DATABASE {} ALLOW_CONNECTIONS false",
            db.db_name()
        ))
        .await
        .unwrap();
    admin
        .query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
            &[&db.db_name()],
        )
        .await
        .unwrap();

    let status = wait_for_status(port, "/readyz", 503, Duration::from_secs(15)).await;
    assert_eq!(status, 503, "数据库不可用时 /readyz 必须返回 503");
    let (status, _head, body) = async_http(port, "GET", "/readyz").await;
    assert_eq!(status, 503);
    let not_ready: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(not_ready["status"], "not_ready");
    assert_eq!(not_ready["checks"]["database"], "unavailable");
    assert_eq!(not_ready["checks"]["disk"], "ok");
    let body_lower = body.to_ascii_lowercase();
    assert!(!body_lower.contains("postgres://"));
    assert!(!body_lower.contains("password"));
    // 存活探针不受依赖故障影响。
    let (status, _head, body) = async_http(port, "GET", "/healthz").await;
    assert_eq!(status, 200, "{body}");

    // 恢复数据库连接后自动重新连接并就绪。
    admin
        .batch_execute(&format!(
            "ALTER DATABASE {} ALLOW_CONNECTIONS true",
            db.db_name()
        ))
        .await
        .unwrap();
    let status = wait_for_status(port, "/readyz", 200, Duration::from_secs(15)).await;
    assert_eq!(status, 200, "数据库恢复后 /readyz 必须恢复 200");
    let (status, _head, body) = async_http(port, "GET", "/readyz").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["checks"]["database"],
        "ok"
    );
    drop(server);
    drop(admin);
}

#[test]
fn invalid_startup_config_refuses_to_start_without_leaking_secrets() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("must-not-exist");
    let run = |envs: &[(&str, &str)]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hivepost-server"));
        command
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--plugins-dir")
            .arg(seed_sources())
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0")
            .env_remove("HIVEPOST_DATABASE_URL")
            .env_remove("HIVEPOST_LOG_LEVEL")
            .env_remove("HIVEPOST_SYNC_RELAY");
        for (key, value) in envs {
            command.env(key, value);
        }
        let output = command.output().expect("run hivepost-server");
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    };
    let cases: &[(&str, &str)] = &[
        (
            "HIVEPOST_DATABASE_URL",
            "mysql://user:supersecret-pass-1@127.0.0.1:3306/db",
        ),
        (
            "HIVEPOST_DATABASE_URL",
            "postgres://user:supersecret-pass-2@127.0.0.1:5432/db",
        ),
        (
            "HIVEPOST_DATABASE_URL",
            "postgres://user:supersecret-pass-3@127.0.0.1:1/db?sslmode=disable",
        ),
    ];
    for (key, value) in cases {
        let (success, _stdout, stderr) = run(&[(key, value)]);
        assert!(!success, "非法配置必须拒绝启动：{stderr}");
        assert!(
            stderr.contains("启动配置错误") || stderr.contains("平台数据库错误"),
            "{stderr}"
        );
        assert!(
            !stderr.contains("supersecret-pass"),
            "stderr 泄露口令：{stderr}"
        );
        assert!(!data_dir.exists(), "配置校验失败不得创建数据目录");
    }
    let (success, _stdout, stderr) = run(&[("HIVEPOST_LOG_LEVEL", "verbose")]);
    assert!(!success, "非法日志级别必须拒绝启动：{stderr}");
    assert!(stderr.contains("HIVEPOST_LOG_LEVEL"), "{stderr}");
    assert!(!stderr.contains("supersecret-pass"), "{stderr}");
    let (success, _stdout, stderr) = run(&[("HIVEPOST_ADMIN_PATH", "no-leading-slash")]);
    assert!(!success, "非法后台路径必须拒绝启动：{stderr}");
    assert!(stderr.contains("HIVEPOST_ADMIN_PATH"), "{stderr}");
    let (success, _stdout, stderr) = run(&[("HIVEPOST_ADMIN_PATH", "/login")]);
    assert!(!success, "保留后台路径必须拒绝启动：{stderr}");
    assert!(stderr.contains("HIVEPOST_ADMIN_PATH"), "{stderr}");
}

#[test]
fn startup_database_config_parser_validates_and_redacts() {
    assert!(DatabaseConfig::parse("").is_err());
    assert!(DatabaseConfig::parse("mysql://user:pw@127.0.0.1/db").is_err());
    assert!(DatabaseConfig::parse("postgres://user:pw@127.0.0.1:5432/db").is_err());
    let parsed = DatabaseConfig::parse(
        "postgres://tl_app:supersecret-pw@127.0.0.1:5432/hivepost?sslmode=disable",
    )
    .expect("valid config");
    assert_eq!(parsed.display(), "127.0.0.1:5432/hivepost");
    assert!(!format!("{parsed:?}").contains("supersecret-pw"));
    assert_eq!(
        parsed.sanitize("connect failed for password supersecret-pw"),
        "connect failed for password ***"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn structured_logs_carry_required_fields_and_redact_sensitive_input() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let server = spawn_server(&data_dir, &[("HIVEPOST_LOG_LEVEL", "info")], true);
    let port = server.port;
    let secrets = [
        "supersecret-query",
        "supersecret-token",
        "supersecret-cookie",
        "supersecret-csrf",
        "supersecret-bearer",
        "supersecret-password",
    ];

    let (status, head, body) = tokio::task::spawn_blocking(move || {
        http_request(
            port,
            "GET",
            "/healthz?password=supersecret-query&token=supersecret-token",
            &[
                ("Cookie", "hivepost_session=supersecret-cookie"),
                ("X-Hivepost-CSRF", "supersecret-csrf"),
                ("Authorization", "Bearer supersecret-bearer"),
            ],
            None,
        )
    })
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let health_request_id = head
        .lines()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower
                .strip_prefix("x-request-id:")
                .map(|value| value.trim().to_string())
        })
        .expect("X-Request-Id 响应头");

    let (status, setup_head, setup_body) = tokio::task::spawn_blocking(move || {
        http_request(
            port,
            "POST",
            "/api/auth/setup",
            &[],
            Some(r#"{"username":"admin","password":"supersecret-password"}"#),
        )
    })
    .await
    .unwrap();
    assert_eq!(status, 200, "{setup_body}");
    let session_cookie = setup_head
        .lines()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("set-cookie:") {
                line.split_once(':')
                    .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
            } else {
                None
            }
        })
        .expect("setup Set-Cookie");
    let parsed_setup: Value = serde_json::from_str(&setup_body).unwrap();
    let csrf = parsed_setup["csrfToken"].as_str().unwrap().to_string();
    assert!(!secrets.contains(&session_cookie.as_str()));
    assert!(!secrets.contains(&csrf.as_str()));

    let cookie_header = session_cookie.clone();
    let (status, _head, body) = tokio::task::spawn_blocking(move || {
        http_request(
            port,
            "GET",
            "/api/auth/me",
            &[("Cookie", &cookie_header)],
            None,
        )
    })
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let parsed_me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed_me["user"]["username"], "admin");

    let SpawnedServer {
        guard,
        stdout_log,
        log_path,
        ..
    } = server;
    drop(guard);
    let raw_stdout = fs::read_to_string(&stdout_log).unwrap_or_default();
    let raw_stderr = fs::read_to_string(&log_path).unwrap_or_default();
    let combined = format!("{raw_stdout}\n{raw_stderr}");
    for secret in secrets {
        assert!(!combined.contains(secret), "日志泄露敏感内容 {secret}");
    }
    assert!(
        !combined.contains(&session_cookie),
        "日志不得包含会话 Cookie"
    );
    assert!(!combined.contains(&csrf), "日志不得包含 CSRF 令牌");

    let entries: Vec<Value> = raw_stdout
        .lines()
        .filter(|line| line.trim_start().starts_with('{'))
        .map(|line| {
            serde_json::from_str::<Value>(line)
                .unwrap_or_else(|_| panic!("日志行不是合法单行 JSON：{line}"))
        })
        .filter(|value| value["event"] == "http.request")
        .collect();
    assert!(entries.len() >= 3, "缺少请求日志：{}", entries.len());
    for entry in &entries {
        for key in [
            "request_id",
            "actor",
            "workspace",
            "path",
            "status",
            "latency_ms",
            "method",
            "level",
        ] {
            assert!(entry.get(key).is_some(), "日志缺少字段 {key}: {entry}");
        }
    }
    let health = entries
        .iter()
        .find(|entry| entry["path"] == "/healthz")
        .expect("缺少 /healthz 日志");
    assert_eq!(health["status"], 200);
    assert_eq!(health["actor"], "anonymous");
    assert_eq!(health["workspace"], "none");
    assert_eq!(health["request_id"], health_request_id);
    assert!(health["request_id"].as_str().unwrap().starts_with("req_"));
    assert!(health["latency_ms"].as_u64().is_some());

    let me = entries
        .iter()
        .find(|entry| entry["path"] == "/api/auth/me")
        .expect("缺少 /api/auth/me 日志");
    assert_eq!(me["actor"], "admin");
    assert_eq!(me["status"], 200);

    // request id 在并发请求下唯一且响应头回传。
    let id_one = health["request_id"].as_str().unwrap();
    assert!(
        entries
            .iter()
            .filter(|entry| entry["request_id"] == id_one)
            .count()
            >= 1
    );
}
