//! 站点目录模式与安装向导测试（WordPress 式交付形态）。
//!
//! 不需要 PostgreSQL 的部分（向导页面/资产、请求校验、策略、坏配置 fail-closed、种子插件复制）始终运行；
//! 完整安装流程（测试 PG 连接 → 迁移建库 → 建管理员（含邮箱）→ 写 config → 进程内切到已安装站点 →
//! 用户名/邮箱登录）在提供真实 PostgreSQL 测试环境时运行，否则显式跳过。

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

fn spawn_site(site: &Path, envs: &[(&str, &str)]) -> (ServerGuard, u16) {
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
    for (key, value) in envs {
        command.env(key, value);
    }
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

fn json_body(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("响应不是 JSON（{e}）：{body}"))
}

fn site_has_dirs(site: &Path) {
    for dir in [
        "config", "data", "themes", "plugins", "apps", "backups", "logs",
    ] {
        assert!(site.join(dir).is_dir(), "缺少站点目录：{dir}");
    }
}

#[test]
fn uninstalled_site_serves_install_wizard_policy_and_input_validation() {
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site, &[]);

    site_has_dirs(&site);
    assert!(
        !site.join("config/hivepost.json").exists(),
        "未安装时不应生成站点配置"
    );
    // 站点 plugins/ 为空时自动复制内置默认插件（站点目录自包含）。
    assert!(
        site.join("plugins/fact-log/plugin.json").is_file(),
        "站点 plugins/ 未复制默认插件"
    );

    // 健康探针：存活 200；未安装时就绪 503。
    let (status, _, body) = http(port, "GET", "/healthz", None, &[]);
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(port, "GET", "/readyz", None, &[]);
    assert_eq!(status, 503, "未安装站点 readyz 应 503：{body}");

    // 安装向导页面与静态资产。
    let (status, head, body) = http(port, "GET", "/", None, &[]);
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("content-security-policy"),
        "{head}"
    );
    assert!(body.contains("站点安装向导"), "首屏应为安装向导：{body}");
    assert!(body.contains("data-brand=\"HivePost\""), "{body}");
    assert!(
        body.contains("电子邮箱"),
        "安装向导应收集管理员邮箱：{body}"
    );
    assert!(
        !body.contains("安装档位") && !body.contains("工作区名称"),
        "安装向导不应让用户在没看到产品前选档位/工作区：{body}"
    );
    assert!(
        !body.contains("管理员口令") && !body.contains("确认口令"),
        "安装向导应使用“密码”而不是“口令”：{body}"
    );
    let (status, head, body) = http(port, "GET", "/install.css", None, &[]);
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("text/css"), "{head}");
    assert!(body.contains(".box"));
    let (status, _, body) = http(port, "GET", "/install.js", None, &[]);
    assert_eq!(status, 200);
    assert!(body.contains("/api/install/run"));

    // 请求体与连接串校验（不触达数据库）。
    let (status, _, body) = http(port, "POST", "/api/install/test-db", Some("not json"), &[]);
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "install.shape");

    let (status, _, body) = http(
        port,
        "POST",
        "/api/install/test-db",
        Some(r#"{"databaseUrl":"postgres://u:p@127.0.0.1:5432/db?sslmode=disable","extra":1}"#),
        &[],
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "install.shape");

    let (status, _, body) = http(
        port,
        "POST",
        "/api/install/test-db",
        Some(r#"{"databaseUrl":"mysql://root@127.0.0.1/db"}"#),
        &[],
    );
    assert_eq!(status, 400, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["code"], "platform.config");

    // 安装运行前的输入校验：缺字段 / 连接串非法 / 站点名过长 / 邮箱非法，均不写配置、不建账号。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/install/run",
        Some(
            &json!({
                "databaseUrl": "postgres://u:p@127.0.0.1:5432/db?sslmode=disable",
                "siteName": "我的站点",
                "adminUsername": ADMIN_USERNAME,
                "adminPassword": ADMIN_PASSWORD,
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(status, 400, "缺少邮箱应 400：{body}");
    assert_eq!(json_body(&body)["code"], "install.shape");

    let (status, _, body) = http(
        port,
        "POST",
        "/api/install/run",
        Some(
            &json!({
                "databaseUrl": "postgres://u:p@127.0.0.1:5432/db?sslmode=disable",
                "adminUsername": ADMIN_USERNAME,
                "adminEmail": ADMIN_EMAIL,
                "adminPassword": ADMIN_PASSWORD,
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(status, 400, "缺少站点名称应 400：{body}");
    assert_eq!(json_body(&body)["code"], "install.shape");

    let (status, _, body) = http(
        port,
        "POST",
        "/api/install/run",
        Some(&install_run_body(
            "postgres://u:p@127.0.0.1:5432/db",
            "我的站点",
            ADMIN_EMAIL,
        )),
        &[],
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "platform.config");
    assert!(!site.join("config/hivepost.json").exists());

    let (status, _, body) = http(
        port,
        "POST",
        "/api/install/run",
        Some(&install_run_body(
            "postgres://u:p@127.0.0.1:5432/db?sslmode=disable",
            &"x".repeat(81),
            ADMIN_EMAIL,
        )),
        &[],
    );
    assert_eq!(status, 400, "站点名称过长应 400：{body}");
    assert_eq!(json_body(&body)["code"], "install.shape");

    let (status, _, body) = http(
        port,
        "POST",
        "/api/install/run",
        Some(&install_run_body(
            "postgres://u:p@127.0.0.1:5432/db?sslmode=disable",
            "我的站点",
            "not-an-email",
        )),
        &[],
    );
    assert_eq!(status, 400, "邮箱非法应 400：{body}");
    assert_eq!(json_body(&body)["code"], "auth.validation");

    // 连接不可达的数据库 → 数据库错误（400 install.database-error），仍未安装。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/install/run",
        Some(&install_run_body(
            "postgres://u:p@127.0.0.1:1/db?sslmode=disable",
            "我的站点",
            ADMIN_EMAIL,
        )),
        &[],
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "install.database-error");
    assert!(!site.join("config/hivepost.json").exists());
    let (status, _, body) = http(port, "GET", "/", None, &[]);
    assert_eq!(status, 200, "失败的安装不应切走向导：{body}");
    assert!(body.contains("站点安装向导"));
}

#[test]
fn install_requires_setup_token_header_when_configured() {
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let token = "install-token-0123456789abcdef";
    let (_guard, port) = spawn_site(&site, &[("HIVEPOST_SETUP_TOKEN", token)]);

    let body =
        json!({ "databaseUrl": "postgres://u:p@127.0.0.1:1/db?sslmode=disable" }).to_string();
    let (status, _, resp) = http(port, "POST", "/api/install/test-db", Some(&body), &[]);
    assert_eq!(status, 403, "{resp}");
    assert_eq!(json_body(&resp)["code"], "install.forbidden");

    let (status, _, resp) = http(
        port,
        "POST",
        "/api/install/test-db",
        Some(&body),
        &[("X-Hivepost-Setup-Token", "wrong-token")],
    );
    assert_eq!(status, 403, "{resp}");

    // 正确令牌通过策略检查，进入连接校验（地址不可达 → 400 platform.db-connect）。
    let (status, _, resp) = http(
        port,
        "POST",
        "/api/install/test-db",
        Some(&body),
        &[("X-Hivepost-Setup-Token", token)],
    );
    assert_eq!(status, 400, "{resp}");
    assert_eq!(json_body(&resp)["code"], "platform.db-connect");
}

#[test]
fn corrupt_or_unreachable_site_config_fails_closed_at_startup() {
    let tmp = tempdir().unwrap();

    // 损坏的 config/hivepost.json 不得被当作未安装，而是启动即失败。
    let corrupt_site = tmp.path().join("corrupt");
    fs::create_dir_all(corrupt_site.join("config")).unwrap();
    fs::write(corrupt_site.join("config/hivepost.json"), "{not json").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("--site-dir")
        .arg(&corrupt_site)
        .arg("--port")
        .arg(free_port().to_string())
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .output()
        .expect("run hivepost-server with corrupt site config");
    assert!(!output.status.success(), "损坏配置必须拒绝启动");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("站点配置错误"), "stderr: {stderr}");

    // 合法配置但数据库不可达：平台模式启动 fail-closed（退出码非 0）。
    let unreachable_site = tmp.path().join("unreachable");
    fs::create_dir_all(unreachable_site.join("config")).unwrap();
    fs::write(
        unreachable_site.join("config/hivepost.json"),
        json!({
            "schema": 1,
            "listen": format!("127.0.0.1:{}", free_port()),
            "databaseUrl": "postgres://app:pw@127.0.0.1:1/db?sslmode=disable",
            "siteName": "unreachable",
        })
        .to_string(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("--site-dir")
        .arg(&unreachable_site)
        .arg("--port")
        .arg(free_port().to_string())
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .output()
        .expect("run hivepost-server with unreachable database");
    assert!(!output.status.success(), "数据库不可达必须拒绝启动");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("平台数据库错误"), "stderr: {stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_wizard_runs_against_real_postgres_and_switches_to_installed_site() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 install_wizard_runs_against_real_postgres_and_switches_to_installed_site：未配置 PostgreSQL 测试环境（设置 HIVEPOST_TEST_ADMIN_DATABASE_URL，或把 initdb/pg_ctl 所在目录加入 PATH / HIVEPOST_TEST_PG_BIN）"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site, &[]);

    // 1) 测试数据库连接：可连接且未初始化。
    let test_body = json!({ "databaseUrl": db.app_url() }).to_string();
    let (status, _, body) = http(port, "POST", "/api/install/test-db", Some(&test_body), &[]);
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["initialized"], false);

    // 2) 运行安装：建库迁移 → 建管理员（含邮箱）与默认工作区 → 写 config → 同进程切到已安装站点。
    let run_body = install_run_body(db.app_url(), "我的站点", ADMIN_EMAIL);
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&run_body), &[]);
    assert_eq!(status, 200, "{body}");
    let parsed = json_body(&body);
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["next"], "/login");
    assert_eq!(parsed["siteName"], "我的站点");
    assert_eq!(parsed["adminUsername"], ADMIN_USERNAME);
    assert_eq!(parsed["adminEmail"], ADMIN_EMAIL);

    // 配置文件落盘（明文可读、camelCase，含连接串与监听地址）。
    let raw = fs::read_to_string(site.join("config/hivepost.json")).expect("站点配置应已写入");
    let config: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(config["schema"], 1);
    assert_eq!(config["siteName"], "我的站点");
    assert_eq!(config["databaseUrl"], db.app_url());
    assert!(config["listen"]
        .as_str()
        .unwrap_or("")
        .starts_with("127.0.0.1:"));

    // 3) 同一进程已切到已安装站点：`/` 重定向到登录页，`/login` 可访问，安装 API 不再存在。
    let (status, head, _) = http(port, "GET", "/", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert!(
        head.to_ascii_lowercase().contains("location: /login"),
        "{head}"
    );
    let (status, _, body) = http(port, "GET", "/login", None, &[]);
    assert_eq!(status, 200);
    assert!(body.contains("登录"), "{body}");
    assert!(
        body.contains("密码") && !body.contains("口令"),
        "登录页应使用“密码”措辞：{body}"
    );
    let (status, _, _) = http(port, "POST", "/api/install/run", Some(&run_body), &[]);
    assert_eq!(
        status, 401,
        "已安装站点不应再暴露安装接口（未登录被守卫拦截）"
    );

    // 4) 新管理员可登录（凭据在安装时创建）：用户名与电子邮箱都可以登录；邮箱已落库。
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        head.to_ascii_lowercase().contains("set-cookie:"),
        "登录应签发会话 Cookie：{head}"
    );
    let email_login = json!({ "username": ADMIN_EMAIL, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&email_login), &[]);
    assert_eq!(status, 200, "邮箱登录失败：{body}");
    assert!(
        head.to_ascii_lowercase().contains("set-cookie:"),
        "邮箱登录应签发会话 Cookie：{head}"
    );
    let (client, connection) = tokio_postgres::connect(db.app_url(), tokio_postgres::NoTls)
        .await
        .expect("connect app db");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let row = client
        .query_one(
            "SELECT email FROM hivepost_platform.accounts WHERE username = $1",
            &[&ADMIN_USERNAME],
        )
        .await
        .expect("query accounts email");
    let stored_email: String = row.get(0);
    assert_eq!(stored_email, ADMIN_EMAIL);
    let schema_version: i32 = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0)::int FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .expect("query schema version")
        .get(0);
    assert_eq!(
        schema_version, 11,
        "安装应迁移到最新平台 schema（v11 含 account_action_tokens）"
    );

    // 5) 用同一个（已初始化的）数据库重新安装会被拒绝，且不会覆盖站点配置。
    let second = tmp.path().join("site2");
    fs::create_dir_all(&second).unwrap();
    let port2 = free_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_hivepost-server"));
    command
        .arg("--site-dir")
        .arg(&second)
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port2.to_string())
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_SITE_ROOT")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().expect("spawn second site server");
    let _second_guard = ServerGuard { child };
    wait_tcp(port2, Duration::from_secs(20), "second hivepost-server");
    let (status, _, body) = http(port2, "POST", "/api/install/test-db", Some(&test_body), &[]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["initialized"], true);
    let (status, _, body) = http(port2, "POST", "/api/install/run", Some(&run_body), &[]);
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "install.database-initialized");
    assert!(
        !second.join("config/hivepost.json").exists(),
        "失败的重装不得写站点配置"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_apis_manage_theme_and_site_settings() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 console_apis_manage_theme_and_site_settings：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    // 站点 themes/ 放一个外部主题，验证多主题装配、激活与设置持久化。
    fs::create_dir_all(site.join("themes/sample-dark")).unwrap();
    let builtin_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../host/workbench/themes/hivepost-default/theme.json");
    let mut theme: Value =
        serde_json::from_str(&fs::read_to_string(builtin_path).unwrap()).unwrap();
    theme["id"] = json!("sample-dark");
    theme["name"] = json!("示例主题");
    theme["default"] = json!(false);
    fs::write(
        site.join("themes/sample-dark/theme.json"),
        theme.to_string(),
    )
    .unwrap();

    let (_guard, port) = spawn_site(&site, &[]);
    let run_body = install_run_body(db.app_url(), "我的站点", ADMIN_EMAIL);
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&run_body), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    // 未登录访问控制台：页面跳登录（带 next），API 401。
    let (status, head, _) = http(port, "GET", "/console", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("location: /login?next=%2fconsole"),
        "{head}"
    );
    let (status, _, _) = http(port, "GET", "/api/console/overview", None, &[]);
    assert_eq!(status, 401);

    // 登录拿 Cookie 与 CSRF 令牌。
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "{body}");
    let login: Value = serde_json::from_str(&body).unwrap();
    let csrf = login["csrfToken"].as_str().unwrap().to_string();
    let cookie = head
        .split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
        .expect("登录响应应带会话 Cookie");

    // 控制台页面：严格 CSP 外置资产，不含内联脚本/样式（页面 GET 允许在 TOTP 绑定前访问）。
    let (status, head, body) = http(
        port,
        "GET",
        "/console",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("id=\"console-root\""), "{body}");
    assert!(body.contains("/assets/console."), "{body}");
    assert!(!body.contains("<style"), "{body}");
    assert!(!body.contains("onclick="), "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-security-policy"),
        "{head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("unsafe-inline"),
        "{head}"
    );

    // TOTP 为可选设置：未绑定时实例管理员也能正常访问控制台 API（不再强制跳转绑定）。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    // 写请求缺少 CSRF 仍返回 auth.csrf（而不是强制绑定拦截）。
    let restrict_body = json!({ "themeId": "sample-dark" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/themes/active",
        Some(&restrict_body),
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    support::auth::enroll_totp(port, ADMIN_USERNAME, ADMIN_PASSWORD, &cookie, &csrf);
    let (status, token, login) =
        support::auth::login_with_totp(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert_eq!(status, 200, "{login}");
    let cookie = format!("hivepost_session={token}");
    let csrf = login["csrfToken"].as_str().unwrap().to_string();
    let auth_headers = [
        ("Cookie", cookie.as_str()),
        ("X-Hivepost-CSRF", csrf.as_str()),
    ];

    // 总览：品牌保持产品名；站点名默认取站点配置（安装向导写入的站点名）；主题数含站点目录里的外部主题。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let overview: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(overview["brand"], "HivePost");
    assert_eq!(overview["siteName"], "我的站点");
    assert_eq!(overview["stats"]["themes"], 2);
    assert_eq!(overview["stats"]["activeThemeId"], "hivepost-default");

    // 主题列表：内置 + 站点 themes/ 外部主题。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/themes",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let themes: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(themes["themes"].as_array().unwrap().len(), 2);
    assert_eq!(themes["activeThemeId"], "hivepost-default");

    // 激活主题：缺 CSRF 被拒；带 CSRF 成功并持久化。
    let activate = json!({ "themeId": "sample-dark" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/themes/active",
        Some(&activate),
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/themes/active",
        Some(&activate),
        &auth_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["activeThemeId"], "sample-dark");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/themes",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["activeThemeId"], "sample-dark");

    // 主题设置：按 schema 校验并保存；未知键被拒。
    let settings_body = json!({
        "themeId": "sample-dark",
        "values": { "title": "我的工作台", "density": "compact" }
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/themes/settings",
        Some(&settings_body),
        &auth_headers,
    );
    assert_eq!(status, 200, "{body}");
    let themes: Value = serde_json::from_str(&body).unwrap();
    let saved = themes["themes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "sample-dark")
        .expect("sample-dark theme");
    assert_eq!(saved["values"]["title"], "我的工作台");
    assert_eq!(saved["values"]["density"], "compact");
    let bad_settings = json!({ "themeId": "sample-dark", "values": { "unknown": 1 } }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/themes/settings",
        Some(&bad_settings),
        &auth_headers,
    );
    assert_eq!(status, 400, "{body}");

    // 插件控制台视图：默认插件 fact-log / user-admin 声明 console-section，经 /api/console/sections 暴露。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/sections",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let sections: Value = serde_json::from_str(&body).unwrap();
    let section_list = sections["sections"].as_array().unwrap();
    assert!(
        section_list
            .iter()
            .any(|item| item["pluginId"] == "fact-log" && item["slot"] == "facts"),
        "{body}"
    );
    assert!(
        section_list
            .iter()
            .any(|item| item["pluginId"] == "user-admin" && item["slot"] == "users"),
        "{body}"
    );

    // 插件面板页：已启用 console-section 插件 → 200，注入 SDK，同源可嵌入且允许内联脚本/样式。
    let (status, head, panel) = http(
        port,
        "GET",
        "/console/plugin/fact-log",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{panel}");
    assert!(
        panel.contains("data-tl-sdk=\"v1\""),
        "panel 缺少 SDK 注入：{panel}"
    );
    assert!(panel.contains("TimeloamPanelSdk"));
    assert!(panel.contains("tl-panel"));
    let lower_head = head.to_ascii_lowercase();
    assert!(lower_head.contains("x-frame-options: sameorigin"), "{head}");
    assert!(lower_head.contains("script-src 'unsafe-inline'"), "{head}");
    assert!(lower_head.contains("frame-ancestors 'self'"), "{head}");
    let (status, head, _) = http(port, "GET", "/console/plugin/fact-log", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("location: /login?next=%2fconsole%2fplugin%2ffact-log"),
        "{head}"
    );
    // 不提供控制台视图的插件不得经该路由打开。
    let (status, _, _) = http(
        port,
        "GET",
        "/console/plugin/layout-editor",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 404);

    // 站点名称：保存生效于总览；留空恢复默认；超长被拒。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/settings",
        Some(&json!({ "siteName": "测试站点" }).to_string()),
        &auth_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["siteName"], "测试站点");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["siteName"], "测试站点");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/settings",
        Some(&json!({ "siteName": "x".repeat(81) }).to_string()),
        &auth_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.settings");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/settings",
        Some(&json!({ "siteName": "" }).to_string()),
        &auth_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["siteName"], "我的站点");

    // 应用目录可用（站点 apps/ 为空时仍返回空数组）。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/apps",
        None,
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(json_body(&body)["apps"].is_array());
}
