//! 站点目录原地恢复（1D-2h）集成测试：备份 zip 导入/校验/恢复计划（控制台）+ 离线
//! `hivepost-server-ops restore-site` 执行整站恢复（需要真实 PostgreSQL；未配置测试环境时显式跳过）。
//!
//! 流程：安装站点 → 初始化保险柜 → 建账号 before-user → 创建备份 → 备份后改动（新账号
//! after-user、站点改名、写入 data/ 标记文件、安排恢复计划）→ 停服 → 错口令/无效备份目录
//! 校验失败不动数据 → `restore-site` 恢复：自动生成恢复前安全备份（pre-restore-*，可再恢复）、
//! 数据与数据库回到备份时状态、配置/主题/插件/备份保留、恢复计划清除 → 重启站点后 readyz 200、
//! 备份前账号可登录、备份后账号已不存在。

mod support;

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Auth-2026";
const ADMIN_EMAIL: &str = "owner@example.com";
const BACKUP_PASSWORD: &str = "Backup-Pass-Auth-2026!";
const SITE_NAME: &str = "恢复测试站";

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
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn spawn_site(site: &Path) -> (ServerGuard, u16) {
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
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().expect("spawn hivepost-server --site-dir");
    let guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20), "hivepost-server --site-dir");
    (guard, port)
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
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
    (status, head.to_string(), body.to_string())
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

async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .expect("connect pg");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
        .execute(
            "SELECT set_config('hivepost.scope_kind', 'maintenance', false)",
            &[],
        )
        .await
        .expect("设置维护查询作用域");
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

fn backup_names(site: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(site.join("backups"))
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_site_cli_reverts_data_and_database_with_safety_backup() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 restore_site_cli_reverts_data_and_database_with_safety_backup：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (guard, port) = spawn_site(&site);

    // 1) 安装站点。
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": SITE_NAME,
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    // 2) 管理员登录 + 绑定 TOTP。
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "{body}");
    let csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let cookie = cookie_from_head(&head);
    support::auth::enroll_totp(port, ADMIN_USERNAME, ADMIN_PASSWORD, &cookie, &csrf);
    let (status, token, login) =
        support::auth::login_with_totp(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert_eq!(status, 200, "TOTP 登录失败：{login}");
    let admin_cookie = format!("hivepost_session={token}");
    let admin_csrf = login["csrfToken"].as_str().unwrap().to_string();
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // 3) 初始化保险柜（备份口令须与保险柜口令一致）。
    let vault_body = json!({ "password": BACKUP_PASSWORD }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/vault/create",
        Some(&vault_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "初始化保险柜失败：{body}");

    // 4) 备份前状态：创建一个账号 before-user。
    let create_before = json!({
        "action": "create",
        "username": "before-user",
        "password": "Willow-Vault-Pass-Auth-2026",
        "role": "user"
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&create_before),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建备份前账号失败：{body}");

    // 5) 创建整站备份。
    let backup_req = json!({ "password": BACKUP_PASSWORD }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/backups",
        Some(&backup_req),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建备份失败：{body}");
    let backup_name = json_body(&body)["backup"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    let backup_dir = site.join("backups").join(&backup_name);
    assert!(backup_dir.join("manifest.json").is_file());
    assert!(backup_dir.join("platform.enc").is_file());
    assert!(backup_dir.join("kernel.hpbak").is_file());

    // 6) 备份之后的改动：新账号 after-user、站点改名、data/ 标记文件、控制台安排恢复计划。
    let create_after = json!({
        "action": "create",
        "username": "after-user",
        "password": "Cedar-Vault-Pass-Auth-2026",
        "role": "user"
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&create_after),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建备份后账号失败：{body}");
    let rename = json!({ "siteName": "备份后改名" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/settings",
        Some(&rename),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let marker = site.join("data/after-backup.txt");
    fs::write(&marker, "written after backup").unwrap();
    let plan = hivepost_server::platform::site_backup::RestorePlan {
        schema: hivepost_server::platform::site_backup::RESTORE_PLAN_SCHEMA,
        backup_name: backup_name.clone(),
        backup_created_at_ms: 0,
        requested_by: "owner".to_string(),
        requested_at_ms: 1,
        program_version: "0.3.2".to_string(),
    };
    hivepost_server::platform::site_backup::write_restore_plan(&site.join("data"), &plan).unwrap();
    let plan_file = site.join("backups/.restore-plan.json");
    assert!(plan_file.is_file());

    // 7) 停服并等待服务器数据库连接退出（恢复要求站点已停止）。
    drop(guard);
    {
        let client = connect(db.app_url()).await;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let others: i64 = client
                .query_one(
                    "SELECT count(*)::bigint FROM pg_stat_activity \
                     WHERE datname = current_database() AND pid <> pg_backend_pid() \
                     AND backend_type = 'client backend'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if others == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "服务器数据库连接未在 10s 内退出（剩余 {others}）"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    // 8) 校验失败（错口令 / 非法备份目录）不得改动数据、backups/ 与恢复计划。
    let password_file = tmp.path().join("backup-password.txt");
    fs::write(&password_file, format!("{BACKUP_PASSWORD}\n")).unwrap();
    let wrong_file = tmp.path().join("wrong-password.txt");
    fs::write(&wrong_file, "Wrong-Pass-Auth-2026\n").unwrap();
    let backups_before = backup_names(&site);
    let (ok, stdout, stderr) = run_ops(&[
        "restore-site",
        backup_dir.to_str().unwrap(),
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        wrong_file.to_str().unwrap(),
    ]);
    assert!(!ok, "错口令不应恢复成功：{stdout}");
    assert!(stderr.contains("server-backup.password"), "{stderr}");
    assert!(marker.is_file(), "校验失败不得改动数据目录");
    assert!(plan_file.is_file(), "校验失败不得清除恢复计划");
    assert_eq!(
        backups_before,
        backup_names(&site),
        "校验失败不得创建安全备份或改动 backups/"
    );
    let (ok, stdout, stderr) = run_ops(&[
        "restore-site",
        tmp.path().join("missing-backup").to_str().unwrap(),
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
    ]);
    assert!(!ok, "{stdout}");
    assert!(stderr.contains("manifest.json"), "{stderr}");
    assert!(marker.is_file());

    // 9) 正式执行离线恢复（数据库连接串取自站点配置，无需显式传 --database-url）。
    let config_before = fs::read(site.join("config/hivepost.json")).unwrap();
    let (ok, stdout, stderr) = run_ops(&[
        "restore-site",
        backup_dir.to_str().unwrap(),
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
    ]);
    assert!(ok, "restore-site 失败：{stderr}\n{stdout}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["format"], "hivepost-server-backup");
    assert_eq!(report["schemaVersion"], 11);
    assert_eq!(report["previousDataRemoved"], true);
    assert_eq!(report["restorePlanCleared"], true);
    let safety_name = report["safetyBackup"].as_str().unwrap().to_string();
    assert!(safety_name.starts_with("pre-restore-"), "{safety_name}");
    let safety_dir = site.join("backups").join(&safety_name);
    assert!(
        safety_dir.join("manifest.json").is_file(),
        "恢复前安全备份应落在 backups/{safety_name}"
    );
    assert!(safety_dir.join("platform.enc").is_file());

    // 10) 文件侧断言：数据回到备份时、配置保留、计划清除、没有残留的 pre-restore 数据目录。
    assert!(!marker.exists(), "备份后写入的数据文件应被移除");
    assert!(!plan_file.exists(), "恢复成功后应清除恢复计划");
    assert_eq!(
        fs::read(site.join("config/hivepost.json")).unwrap(),
        config_before,
        "站点配置应保持不变"
    );
    let settings_path = site.join("data/console/settings.json");
    if settings_path.exists() {
        let text = fs::read_to_string(&settings_path).unwrap();
        assert!(
            !text.contains("备份后改名"),
            "控制台设置应回到备份时：{text}"
        );
    }
    let site_entries: Vec<String> = fs::read_dir(&site)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        !site_entries
            .iter()
            .any(|name| name.starts_with("data.pre-restore-")),
        "不应残留旧数据目录：{site_entries:?}"
    );
    let listed = hivepost_server::platform::site_backup::list_backups(&site.join("data"), 50);
    assert!(listed.iter().any(|entry| entry.name == backup_name));
    assert!(listed.iter().any(|entry| entry.name == safety_name));

    // 11) 数据库侧断言：before-user 在、after-user 不在、平台 schema 仍为 v11。
    let client = connect(db.app_url()).await;
    let before_count: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.accounts WHERE username = $1",
            &[&"before-user"],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(before_count, 1, "备份前账号应恢复");
    let after_count: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.accounts WHERE username = $1",
            &[&"after-user"],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(after_count, 0, "备份后创建的账号应被移除");
    let schema_version: i32 = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0)::int FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(schema_version, 11);
    drop(client);

    // 12) 重启恢复后的站点：readyz 200；备份前账号可登录，备份后账号认证失败。
    let (_guard2, port2) = spawn_site(&site);
    let (status, _, body) = http(port2, "GET", "/readyz", None, &[]);
    assert_eq!(status, 200, "恢复后站点未就绪：{body}");
    let login_before = json!({
        "username": "before-user",
        "password": "Willow-Vault-Pass-Auth-2026"
    })
    .to_string();
    let (status, _, body) = http(port2, "POST", "/api/auth/login", Some(&login_before), &[]);
    assert_eq!(status, 200, "备份前账号应可登录：{body}");
    let login_after = json!({
        "username": "after-user",
        "password": "Cedar-Vault-Pass-Auth-2026"
    })
    .to_string();
    let (status, _, _) = http(port2, "POST", "/api/auth/login", Some(&login_after), &[]);
    assert_eq!(status, 401, "备份后创建的账号应已不存在");
}
