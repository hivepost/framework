//! 发行包站点目录与覆盖升级自动迁移测试（1D-3）。
//!
//! 不需要 PostgreSQL 的部分始终运行：发行包 exe 目录自动作为站点根、站点状态基线迁移、
//! 降级/损坏/超前状态 fail-closed、旧站点升级基线不碰用户数据；
//! 覆盖升级全流程（旧版本状态 + 覆盖内置资产 → 启动自动迁移 → 数据/配置/自装主题保留 →
//! 登录与控制台可用）与「旧 schema 数据库启动自动应用待执行迁移」在提供真实 PostgreSQL
//! 测试环境时运行，否则显式跳过。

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
const EXE_SUFFIX: &str = if cfg!(windows) { ".exe" } else { "" };

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn template_dir() -> PathBuf {
    repo_root().join("packages/server/site-template")
}

fn plugins_dir() -> PathBuf {
    repo_root().join("packages/core/plugins")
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

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir_all(&entry.path(), &to)?;
        } else {
            fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// 模拟「把发行包解压/覆盖到站点目录」：写入示例配置、示例主题/应用与内置插件（覆盖同名文件，
/// 不动用户新增文件，也不会删除任何用户文件；与 zip 覆盖行为一致）。
fn extract_template_over_site(site: &Path) {
    let template = template_dir();
    fs::create_dir_all(site.join("config")).unwrap();
    fs::copy(
        template.join("config/hivepost.example.json"),
        site.join("config/hivepost.example.json"),
    )
    .unwrap();
    for sub in ["themes", "apps"] {
        copy_dir_all(&template.join(sub), &site.join(sub)).unwrap();
    }
    copy_dir_all(&plugins_dir(), &site.join("plugins")).unwrap();
}

fn base_command(site: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hivepost-server"));
    command
        .arg("--site-dir")
        .arg(site)
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_LOG_LEVEL")
        .env_remove("HIVEPOST_ADMIN_PATH")
        .env_remove("HIVEPOST_THEMES_DIR")
        .env_remove("HIVEPOST_APPS_DIR");
    command
}

fn spawn_site(site: &Path, port: u16, log_path: Option<&Path>) -> (ServerGuard, u16) {
    let mut command = base_command(site);
    command
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string());
    match log_path {
        Some(path) => {
            let file = fs::File::create(path).expect("create server log");
            let stderr = file.try_clone().expect("clone log handle");
            command
                .stdout(Stdio::from(file))
                .stderr(Stdio::from(stderr));
        }
        None => {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    let child = command.spawn().expect("spawn hivepost-server --site-dir");
    let guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20), "hivepost-server --site-dir");
    (guard, port)
}

/// 运行一个预期会自行退出的服务器进程（最多等 20 秒），返回 (成功退出?, stdout+stderr)。
fn run_expect_exit(command: &mut Command) -> (bool, String) {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn hivepost-server");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => {
                let mut output = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let mut buf = String::new();
                    let _ = stdout.read_to_string(&mut buf);
                    output.push_str(&buf);
                }
                if let Some(mut stderr) = child.stderr.take() {
                    let mut buf = String::new();
                    let _ = stderr.read_to_string(&mut buf);
                    output.push_str(&buf);
                }
                return (status.success(), output);
            }
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("进程预期自行退出但 20 秒内仍在运行");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn wait_log_contains(path: &Path, needle: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let content = fs::read_to_string(path).unwrap_or_default();
        if content.contains(needle) {
            return content;
        }
        assert!(
            Instant::now() < deadline,
            "日志未在 {timeout:?} 内出现 {needle:?}：\n{content}"
        );
        std::thread::sleep(Duration::from_millis(80));
    }
}

fn install_run_body(database_url: &str, site_name: &str, email: &str) -> String {
    json!({
        "databaseUrl": database_url,
        "siteName": site_name,
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": email,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string()
}

fn write_user_theme(site: &Path) {
    let template_theme: Value = serde_json::from_str(
        &fs::read_to_string(template_dir().join("themes/hivepost-sample/theme.json")).unwrap(),
    )
    .unwrap();
    let mut theme = template_theme;
    theme["id"] = json!("user-theme");
    theme["name"] = json!("用户主题");
    theme["default"] = json!(false);
    let dir = site.join("themes/user-theme");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("theme.json"),
        serde_json::to_string_pretty(&theme).unwrap(),
    )
    .unwrap();
}

#[test]
fn packaged_exe_dir_is_site_root_and_baseline_state_is_written() {
    let target_tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&target_tmp).unwrap();
    let tmp = tempfile::Builder::new().tempdir_in(&target_tmp).unwrap();
    let site = tmp.path().join("hivepost-site");
    fs::create_dir_all(&site).unwrap();
    extract_template_over_site(&site);
    let exe_name = format!("hivepost-server{EXE_SUFFIX}");
    fs::copy(env!("CARGO_BIN_EXE_hivepost-server"), site.join(&exe_name))
        .expect("copy server binary into packaged site");

    let port = free_port();
    let mut command = Command::new(site.join(&exe_name));
    // 不传 --site-dir：发行包形态（exe 目录含 config/ 与 plugins/）自动把 exe 目录当站点根。
    command
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_LOG_LEVEL")
        .env_remove("HIVEPOST_ADMIN_PATH")
        .env_remove("HIVEPOST_THEMES_DIR")
        .env_remove("HIVEPOST_APPS_DIR")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Linux 下并行测试 fork 可能短暂继承 fs::copy 的写句柄导致 ETXTBSY（Text file busy），
    // 对可执行文件忙做有界重试，避免偶发竞态。
    let child = {
        let mut attempt = 0u32;
        loop {
            match command.spawn() {
                Ok(child) => break child,
                Err(error)
                    if attempt < 50
                        && (error.kind() == std::io::ErrorKind::ExecutableFileBusy
                            || error.raw_os_error() == Some(26)) =>
                {
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => panic!("spawn packaged hivepost-server: {error}"),
            }
        }
    };
    let _guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20), "packaged hivepost-server");

    // 未安装：安装向导 page 200、就绪探针 503。
    let (status, _, body) = http(port, "GET", "/", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("/install.js"), "{body}");
    assert!(body.contains("确认密码"), "{body}");
    let (status, _, _) = http(port, "GET", "/readyz", None, &[]);
    assert_eq!(status, 503);

    // 站点根 = exe 目录：目录在 exe 旁边被创建；配置尚未生成；站点状态基线已落盘。
    assert!(site.join("config/hivepost.example.json").is_file());
    assert!(!site.join("config/hivepost.json").exists());
    let state_raw = fs::read_to_string(site.join("data/site-state.json"))
        .expect("站点状态基线文件应写入 exe 所在站点目录");
    let state: Value = serde_json::from_str(&state_raw).unwrap();
    assert_eq!(state["schema"], 1);
    assert_eq!(state["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(state["appliedMigrations"], json!(["site_state_baseline"]));
    assert!(state.get("previousVersion").is_none());
    assert!(site.join("backups").is_dir() && site.join("logs").is_dir());
}

#[test]
fn site_state_fail_closed_and_legacy_baseline_without_postgres() {
    let tmp = tempdir().unwrap();

    // 1) 状态版本高于当前程序：拒绝降级启动。
    let ahead = tmp.path().join("ahead");
    fs::create_dir_all(ahead.join("data")).unwrap();
    fs::write(
        ahead.join("data/site-state.json"),
        r#"{"schema":1,"version":"9.9.9"}"#,
    )
    .unwrap();
    let (success, output) = run_expect_exit(
        base_command(&ahead)
            .arg("--port")
            .arg(free_port().to_string()),
    );
    assert!(!success, "降级启动必须失败：{output}");
    assert!(output.contains("site.version-ahead"), "{output}");
    assert!(output.contains("拒绝降级启动"), "{output}");

    // 2) 损坏的状态文件：fail-closed，不静默当首次启动覆盖。
    let corrupt = tmp.path().join("corrupt");
    fs::create_dir_all(corrupt.join("data")).unwrap();
    fs::write(corrupt.join("data/site-state.json"), "{oops").unwrap();
    let (success, output) = run_expect_exit(
        base_command(&corrupt)
            .arg("--port")
            .arg(free_port().to_string()),
    );
    assert!(!success, "{output}");
    assert!(output.contains("site.state"), "{output}");
    assert_eq!(
        fs::read_to_string(corrupt.join("data/site-state.json")).unwrap(),
        "{oops"
    );

    // 3) 数据 schema 超前：fail-closed。
    let schema_ahead = tmp.path().join("schema-ahead");
    fs::create_dir_all(schema_ahead.join("data")).unwrap();
    fs::write(
        schema_ahead.join("data/site-state.json"),
        format!(
            r#"{{"schema":99,"version":"{}"}}"#,
            env!("CARGO_PKG_VERSION")
        ),
    )
    .unwrap();
    let (success, output) = run_expect_exit(
        base_command(&schema_ahead)
            .arg("--port")
            .arg(free_port().to_string()),
    );
    assert!(!success, "{output}");
    assert!(output.contains("site.state-ahead"), "{output}");

    // 4) 旧站点（有配置与用户数据、无站点状态文件）升级基线：先跑站点侧升级再连库。
    let legacy = tmp.path().join("legacy");
    fs::create_dir_all(legacy.join("config")).unwrap();
    fs::create_dir_all(legacy.join("data")).unwrap();
    let closed_port = free_port();
    let config = json!({
        "schema": 1,
        "listen": format!("127.0.0.1:{closed_port}"),
        "databaseUrl": format!("postgres://hivepost_app:apppass@127.0.0.1:{closed_port}/hivepost_demo?sslmode=disable"),
        "siteName": "旧站点",
    });
    let config_raw = serde_json::to_string_pretty(&config).unwrap();
    fs::write(legacy.join("config/hivepost.json"), &config_raw).unwrap();
    fs::write(legacy.join("data/user-keep.txt"), "keep-me").unwrap();
    let (success, output) = run_expect_exit(
        base_command(&legacy)
            .arg("--port")
            .arg(closed_port.to_string()),
    );
    assert!(!success, "数据库不可达应拒绝启动：{output}");
    assert!(output.contains("平台数据库错误"), "{output}");
    let state_raw = fs::read_to_string(legacy.join("data/site-state.json"))
        .expect("旧站点升级基线应写入站点状态");
    let state: Value = serde_json::from_str(&state_raw).unwrap();
    assert_eq!(state["schema"], 1);
    assert_eq!(state["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(state["appliedMigrations"], json!(["site_state_baseline"]));
    assert_eq!(
        fs::read_to_string(legacy.join("data/user-keep.txt")).unwrap(),
        "keep-me"
    );
    assert_eq!(
        fs::read_to_string(legacy.join("config/hivepost.json")).unwrap(),
        config_raw,
        "站点升级不得改写站点配置"
    );
    assert!(legacy.join("backups").is_dir() && legacy.join("logs").is_dir());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overwrite_upgrade_runs_site_migrations_and_preserves_user_data() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 overwrite_upgrade_runs_site_migrations_and_preserves_user_data：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site = tmp.path().join("site");
    extract_template_over_site(&site);
    write_user_theme(&site);
    fs::create_dir_all(site.join("data")).unwrap();
    fs::write(site.join("data/user-note.txt"), "用户自己的数据").unwrap();
    // 站点还带一个用户自装插件目录（无效清单只在插件列表里报错，不影响启动/升级）。
    fs::create_dir_all(site.join("plugins/my-custom")).unwrap();
    fs::write(site.join("plugins/my-custom/readme.txt"), "mine").unwrap();

    // 1) 首次启动（发行包模板 + 安装向导）：安装成已安装站点。
    let log1 = tmp.path().join("server-1.log");
    let port1 = free_port();
    let (guard1, _) = spawn_site(&site, port1, Some(&log1));
    let (status, _, body) = http(
        port1,
        "POST",
        "/api/install/run",
        Some(&install_run_body(db.app_url(), "升级测试站", ADMIN_EMAIL)),
        &[],
    );
    assert_eq!(status, 200, "安装失败：{body}");
    let config_before = fs::read_to_string(site.join("config/hivepost.json")).unwrap();
    let state_before: Value =
        serde_json::from_str(&fs::read_to_string(site.join("data/site-state.json")).unwrap())
            .unwrap();
    assert_eq!(state_before["version"], env!("CARGO_PKG_VERSION"));

    // 实例管理员首登绑定 TOTP（安装后 API 要求）。
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port1, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "{body}");
    let login: Value = serde_json::from_str(&body).unwrap();
    let csrf = login["csrfToken"].as_str().unwrap().to_string();
    let cookie = head
        .split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
        .expect("登录响应应带会话 Cookie");
    let (totp_secret, recovery_codes) =
        support::auth::enroll_totp(port1, ADMIN_USERNAME, ADMIN_PASSWORD, &cookie, &csrf);
    drop(guard1);

    // 2) 模拟「发行包覆盖解压升级」：站点记录的是旧版本 0.2.0；写坏的旧内置插件文件与旧示例主题
    //    被新发行包覆盖还原；用户配置/数据/自装主题/自装插件原样保留。
    fs::write(
        site.join("data/site-state.json"),
        r#"{"schema":1,"version":"0.2.0"}"#,
    )
    .unwrap();
    fs::write(
        site.join("plugins/fact-log/plugin.json"),
        "{\"stale\":true}",
    )
    .unwrap();
    fs::write(
        site.join("themes/hivepost-sample/theme.json"),
        "{\"stale\":true}",
    )
    .unwrap();
    extract_template_over_site(&site);
    let restored_plugin: Value = serde_json::from_str(
        &fs::read_to_string(site.join("plugins/fact-log/plugin.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(restored_plugin["id"], "fact-log", "覆盖升级应还原内置插件");
    assert!(site.join("plugins/my-custom/readme.txt").is_file());
    assert!(site.join("themes/user-theme/theme.json").is_file());
    assert_eq!(
        fs::read_to_string(site.join("data/user-note.txt")).unwrap(),
        "用户自己的数据"
    );

    // 3) 启动新程序：自动完成站点迁移（0.2.0 → 当前版本），日志与状态文件都可见。
    let log2 = tmp.path().join("server-2.log");
    let port2 = free_port();
    support::auth::register_totp(port2, ADMIN_USERNAME, &totp_secret, &recovery_codes);
    let (guard2, _) = spawn_site(&site, port2, Some(&log2));
    let log_text = wait_log_contains(&log2, "站点已从 0.2.0 升级到", Duration::from_secs(10));
    assert!(
        log_text.contains(env!("CARGO_PKG_VERSION")),
        "升级日志应包含当前版本：{log_text}"
    );
    let state_after: Value =
        serde_json::from_str(&fs::read_to_string(site.join("data/site-state.json")).unwrap())
            .unwrap();
    assert_eq!(state_after["schema"], 1);
    assert_eq!(state_after["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(state_after["previousVersion"], "0.2.0");
    assert!(state_after.get("appliedMigrations").is_none());

    // 4) 升级后站点可用：就绪探针 200、重新登录成功、控制台看到示例主题 + 用户主题、示例应用出现。
    let (status, _, _) = http(port2, "GET", "/readyz", None, &[]);
    assert_eq!(status, 200);
    let (status, _, _) = http(port2, "GET", "/login", None, &[]);
    assert_eq!(status, 200);
    let (status, token, login_after) =
        support::auth::login_with_totp(port2, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert_eq!(status, 200, "升级后登录失败：{login_after}");
    let cookie2 = format!("hivepost_session={token}");
    let (status, _, body) = http(
        port2,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", cookie2.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let overview = json_body(&body);
    assert_eq!(
        overview["stats"]["themes"], 3,
        "内置 + 示例 + 用户主题：{overview}"
    );
    let (status, _, body) = http(
        port2,
        "GET",
        "/api/themes",
        None,
        &[("Cookie", cookie2.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let themes: Value = serde_json::from_str(&body).unwrap();
    let theme_ids: Vec<String> = themes["themes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap_or("").to_string())
        .collect();
    for id in ["hivepost-default", "hivepost-sample", "user-theme"] {
        assert!(
            theme_ids.iter().any(|t| t == id),
            "缺少主题 {id}：{theme_ids:?}"
        );
    }
    let (status, _, body) = http(
        port2,
        "GET",
        "/api/apps",
        None,
        &[("Cookie", cookie2.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let apps_txt = body;
    assert!(
        apps_txt.contains("\"hivepost-sample\""),
        "升级后应用目录应含示例应用：{apps_txt}"
    );

    // 5) 用户数据与配置原样保留；数据库 schema 仍为最新（v11）。
    assert_eq!(
        fs::read_to_string(site.join("config/hivepost.json")).unwrap(),
        config_before,
        "覆盖升级不得改写站点配置"
    );
    assert_eq!(
        fs::read_to_string(site.join("data/user-note.txt")).unwrap(),
        "用户自己的数据"
    );
    assert!(site.join("plugins/my-custom/readme.txt").is_file());
    drop(guard2);

    let (client, connection) = tokio_postgres::connect(db.app_url(), tokio_postgres::NoTls)
        .await
        .expect("connect app db");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let version: i32 = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0)::int FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .expect("query schema version")
        .get(0);
    assert_eq!(version, 13);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_applies_pending_database_migrations_automatically() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 upgrade_applies_pending_database_migrations_automatically：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };

    // 构造「旧版本数据库」：只应用前 9 个平台迁移（v9，没有 accounts.email）。
    let (mut client, connection) = tokio_postgres::connect(db.app_url(), tokio_postgres::NoTls)
        .await
        .expect("connect app db");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let migrations = &hivepost_server::platform::migrations::PLATFORM_MIGRATIONS[..9];
    let report = hivepost_server::platform::migrations::apply_migrations(&mut client, migrations)
        .await
        .expect("apply v9 migrations");
    assert_eq!(report.to_version, 9);

    // 站点目录：已安装配置（指向旧库）+ 旧版本站点状态（0.2.0）。
    let tmp = tempdir().unwrap();
    let site = tmp.path().join("site");
    fs::create_dir_all(site.join("config")).unwrap();
    fs::create_dir_all(site.join("data")).unwrap();
    fs::create_dir_all(site.join("plugins")).unwrap();
    let port = free_port();
    let config = json!({
        "schema": 1,
        "listen": format!("127.0.0.1:{port}"),
        "databaseUrl": db.app_url(),
        "siteName": "旧库升级站",
    });
    fs::write(
        site.join("config/hivepost.json"),
        serde_json::to_string_pretty(&config).unwrap(),
    )
    .unwrap();
    fs::write(
        site.join("data/site-state.json"),
        r#"{"schema":1,"version":"0.2.0"}"#,
    )
    .unwrap();

    // 启动：连接旧库时自动应用待执行迁移（v9 → v13），站点状态同步升级。
    let log = tmp.path().join("upgrade-db.log");
    let (guard, _) = spawn_site(&site, port, Some(&log));
    let log_text = wait_log_contains(&log, "完成迁移", Duration::from_secs(15));
    assert!(
        log_text.contains("schema v13") && log_text.contains("本次应用 4 项迁移"),
        "数据库迁移日志不符合预期：{log_text}"
    );
    assert!(
        log_text.contains("站点已从 0.2.0 升级到"),
        "站点迁移日志不符合预期：{log_text}"
    );
    let (status, _, _) = http(port, "GET", "/readyz", None, &[]);
    assert_eq!(status, 200);

    let row = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0)::int, count(*)::int FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .expect("query schema state");
    let max_version: i32 = row.get(0);
    let applied_count: i32 = row.get(1);
    assert_eq!(max_version, 13, "启动应自动迁移到最新平台 schema");
    assert_eq!(applied_count, 13);
    let email_column = client
        .query_one(
            "SELECT count(*)::int FROM information_schema.columns WHERE table_schema = 'hivepost_platform' AND table_name = 'accounts' AND column_name = 'email'",
            &[],
        )
        .await
        .expect("query email column")
        .get::<_, i32>(0);
    assert_eq!(email_column, 1, "迁移 10 应补上 accounts.email");
    let state: Value =
        serde_json::from_str(&fs::read_to_string(site.join("data/site-state.json")).unwrap())
            .unwrap();
    assert_eq!(state["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(state["previousVersion"], "0.2.0");
    drop(guard);
}
