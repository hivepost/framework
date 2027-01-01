//! 控制台设置区扩项集成测试（1D-2c）：维护模式、备份状态、账号安全（TOTP 状态）。
//!
//! 需要真实 PostgreSQL（未配置测试环境时显式跳过）。流程：安装站点 → 管理员登录并绑定 TOTP →
//! 开启维护模式 → 普通成员访问页面/接口被 503 拦截且提示文案做 HTML 转义、管理员不受影响 →
//! 关闭维护模式恢复访问 → 非管理员不能切换维护模式 → 备份调度状态（管理员可读、普通成员 403）。

mod support;

use base64::Engine as _;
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
const MEMBER_USERNAME: &str = "member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Auth-2026";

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

fn http_bytes(
    port: u16,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    )
    .into_bytes();
    for (key, value) in headers {
        request.extend_from_slice(format!("{key}: {value}\r\n").as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(body);
    stream.write_all(&request).unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_maintenance_backup_status_and_totp_state() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 console_maintenance_backup_status_and_totp_state：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);

    // 1) 安装站点。
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "设置测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    // 安装向导写入的站点名进入登录页标题与抬头（不再固定显示产品品牌名）。
    let (status, _, body) = http(port, "GET", "/login", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<title>登录 · 设置测试站</title>"),
        "登录页标题应使用站点名：{body}"
    );
    assert!(body.contains("登录 设置测试站"), "{body}");
    assert!(!body.contains("维护模式已开启"));

    // 2) 管理员登录并绑定 TOTP（安装后 API 要求）。
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "{body}");
    let csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let cookie = cookie_from_head(&head);
    // TOTP 认证器发行方使用站点名（站点身份进入 otpauth URI 与 issuer 字段，而非固定品牌名）。
    let setup_body = json!({ "password": ADMIN_PASSWORD }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/totp/setup",
        Some(&setup_body),
        &[
            ("Cookie", cookie.as_str()),
            ("X-Hivepost-CSRF", csrf.as_str()),
        ],
    );
    assert_eq!(status, 200, "TOTP setup 失败：{body}");
    let totp_setup = json_body(&body);
    assert_eq!(totp_setup["issuer"], "设置测试站");
    let otpauth = totp_setup["otpauthUri"].as_str().unwrap_or("");
    assert!(
        otpauth.starts_with(
            "otpauth://totp/%E8%AE%BE%E7%BD%AE%E6%B5%8B%E8%AF%95%E7%AB%99:owner?secret="
        ),
        "otpauth URI 应以站点名为发行方：{otpauth}"
    );
    assert!(
        otpauth.contains("issuer=%E8%AE%BE%E7%BD%AE%E6%B5%8B%E8%AF%95%E7%AB%99"),
        "{otpauth}"
    );
    // TOTP 绑定材料附带本地生成的 SVG 二维码（仅图形，不含 URI/明文密钥）。
    let qr_svg = totp_setup["qrSvg"].as_str().unwrap_or("");
    assert!(
        qr_svg.contains("<svg") && qr_svg.trim_end().ends_with("</svg>"),
        "应返回 SVG 二维码：{}",
        qr_svg.chars().take(120).collect::<String>()
    );
    assert!(qr_svg.contains("viewBox"), "二维码 SVG 应带 viewBox");
    assert!(!qr_svg.contains("<script"), "二维码 SVG 不应包含脚本");
    assert!(!qr_svg.contains("<image"), "二维码 SVG 不应引用外部图片");
    assert!(!qr_svg.contains("otpauth") && !qr_svg.contains("secret="));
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

    // 3) 设置初始状态：维护模式关闭、默认文案字段齐全；账号视图含 TOTP 状态。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/settings",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let settings = json_body(&body);
    assert_eq!(settings["maintenance"]["enabled"], false);
    assert_eq!(settings["maintenance"]["message"], "");
    assert_eq!(settings["maintenance"]["maxLength"], 200);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["account"]["totpEnabled"], true);

    // 4) 开启维护模式（提示文案含 HTML 特殊字符，用于验证转义）。
    let message = "系统升级中 <b>&\"注意\"</b>";
    let enable_body = json!({ "enabled": true, "message": message }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&enable_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["maintenance"]["enabled"], true);
    assert_eq!(json_body(&body)["maintenance"]["message"], message);
    // 维护模式提示出现在登录页公告（同样做 HTML 转义）。
    let (status, _, body) = http(port, "GET", "/login", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("维护模式已开启"), "{body}");
    assert!(
        body.contains("系统升级中 &lt;b&gt;&amp;&quot;注意&quot;&lt;/b&gt;"),
        "登录页维护公告必须转义：{body}"
    );
    assert!(!body.contains("<b>"), "不得出现未转义文案：{body}");
    // 缺 CSRF 被拒。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&enable_body),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");

    // 5) 实例管理员不受维护模式影响（页面与接口照常）。
    let (status, _, _) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200);
    let (status, _, _) = http(
        port,
        "GET",
        "/workspace",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200);

    // 6) 创建普通成员并登录。
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建成员失败：{body}");
    let member_login =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&member_login), &[]);
    assert_eq!(status, 200, "成员登录失败：{body}");
    let member_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let member_cookie = cookie_from_head(&head);

    // 7) 维护模式下普通成员：接口 503 JSON（site.maintenance）、页面 503 提示页（严格 CSP、转义）。
    let (status, head, body) = http(
        port,
        "GET",
        "/api/state",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 503, "{body}");
    assert_eq!(json_body(&body)["code"], "site.maintenance");
    assert!(
        head.to_ascii_lowercase().contains("retry-after: 120"),
        "{head}"
    );
    let (status, head, body) = http(
        port,
        "GET",
        "/workspace",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("站点维护中"), "{body}");
    assert!(
        body.contains("系统升级中 &lt;b&gt;&amp;&quot;注意&quot;&lt;/b&gt;"),
        "维护文案必须 HTML 转义：{body}"
    );
    assert!(
        !body.contains("<b>"),
        "页面不得出现未转义的用户输入：{body}"
    );
    assert!(!body.to_ascii_lowercase().contains("<script"), "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-security-policy"),
        "{head}"
    );
    let low_head = head.to_ascii_lowercase();
    assert!(
        low_head.contains("default-src 'none'")
            && !low_head.contains("script-src")
            && low_head.contains("frame-ancestors 'none'"),
        "{head}"
    );
    let (status, head, _) = http(
        port,
        "GET",
        "/console",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(
        status, 302,
        "控制台仅实例管理员可进，普通成员被送回个人空间：{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("location: /space/{MEMBER_USERNAME}")),
        "{head}"
    );
    // 认证自助接口不被维护模式拦截。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/auth/me",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["authenticated"], true);
    // 未登录访问公开首页在维护模式下返回 503 维护页；受保护工作区页面仍先跳登录页。
    let (status, _, body) = http(port, "GET", "/", None, &[]);
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("站点维护中"), "{body}");
    let (status, head, _) = http(port, "GET", "/workspace", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert!(
        head.to_ascii_lowercase().contains("location: /login"),
        "{head}"
    );

    // 8) 管理员关闭维护模式：普通成员恢复访问，且成员不能自行切换维护模式。
    let disable_body = json!({ "enabled": false, "message": "" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&disable_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["maintenance"]["enabled"], false);
    let (status, _, _) = http(
        port,
        "GET",
        "/api/state",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_ne!(status, 503, "关闭维护模式后成员不应再被拦截");
    let (status, _, _) = http(
        port,
        "GET",
        "/workspace",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 200);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&enable_body),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");

    // 9) 维护文案超长/含控制字符被拒，且不改变已保存状态。
    let too_long = json!({ "enabled": true, "message": "x".repeat(201) }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&too_long),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.settings");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/settings",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["maintenance"]["enabled"], false);
    // 关闭后登录页不再显示维护公告。
    let (status, _, body) = http(port, "GET", "/login", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("维护模式已开启"), "{body}");

    // 11) 站点名统一：默认取安装配置；控制台改名覆盖到页面标题/总览；留空回落到站点配置。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/settings",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["siteName"], "设置测试站");
    assert_eq!(json_body(&body)["defaultSiteName"], "设置测试站");
    let rename = json!({ "siteName": "发布站点" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/settings",
        Some(&rename),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["siteName"], "发布站点");
    assert_eq!(json_body(&body)["defaultSiteName"], "设置测试站");
    let (status, _, body) = http(port, "GET", "/login", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("<title>登录 · 发布站点</title>"), "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/console",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200);
    assert!(body.contains("<title>发布站点 控制台</title>"), "{body}");
    let console_css_path = body
        .split("href=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(
        console_css_path.starts_with("/assets/console.") && console_css_path.ends_with(".css"),
        "{console_css_path}"
    );
    let (status, _head, console_css) = http(port, "GET", console_css_path, None, &[]);
    assert_eq!(status, 200, "{console_css}");
    assert!(
        console_css.contains("--skeleton-base")
            && console_css.contains(".settings-search")
            && console_css.contains(".batch-bar"),
        "控制台样式缺少设计令牌、设置搜索或批量操作样式"
    );
    let console_js_path = body
        .split("src=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(
        console_js_path.starts_with("/assets/console.") && console_js_path.ends_with(".js"),
        "{console_js_path}"
    );
    let (status, _head, console_js) = http(port, "GET", console_js_path, None, &[]);
    assert_eq!(status, 200, "{console_js}");
    assert!(
        console_js.contains("SETTINGS_CATEGORIES")
            && console_js.contains("skeletonView")
            && console_js.contains("createBatchBar"),
        "控制台脚本缺少骨架屏、设置搜索或批量操作"
    );
    let (status, _, body) = http(
        port,
        "GET",
        "/workspace",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 200);
    assert!(body.contains("<title>发布站点 工作区</title>"), "{body}");
    let (status, _, body) = http(port, "GET", "/", None, &[]);
    assert_eq!(status, 200);
    assert!(body.contains("<title>发布站点</title>"), "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["siteName"], "发布站点");
    let reset = json!({ "siteName": "" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/settings",
        Some(&reset),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["siteName"], "设置测试站");
    assert_eq!(json_body(&body)["custom"], false);
    let (status, _, body) = http(port, "GET", "/login", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("<title>登录 · 设置测试站</title>"), "{body}");

    // 10) 备份状态卡片数据源：管理员可读（未配置 → 写入状态文件 → 已配置），普通成员 403。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/platform/admin/ops/backup-status",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["configured"], false);
    let ops_dir = site.join("data").join("ops");
    fs::create_dir_all(&ops_dir).unwrap();
    let status_file = json!({
        "format": "hivepost-backup-status",
        "schema": 1,
        "lastAttemptAtMs": 1_798_480_000_000i64,
        "lastAttemptOk": true,
        "lastSuccessAtMs": 1_798_480_000_000i64,
        "backupId": "bk-20261229-034000",
        "verified": true,
        "durationMs": 1840,
    });
    fs::write(ops_dir.join("backup-status.json"), status_file.to_string()).unwrap();
    let (status, _, body) = http(
        port,
        "GET",
        "/api/platform/admin/ops/backup-status",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let summary = json_body(&body);
    assert_eq!(summary["configured"], true);
    assert_eq!(summary["lastAttemptOk"], true);
    assert_eq!(summary["backupId"], "bk-20261229-034000");
    assert_eq!(summary["verified"], true);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/platform/admin/ops/backup-status",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.forbidden");

    // 11) 手动备份与下载：实例管理员列表/创建/下载；普通成员 403；短口令 400；缺 CSRF 403；
    //     非法名 400、不存在 404。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/backups",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["backups"].as_array().unwrap().len(), 0);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/backups",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let short_pw = json!({ "password": "short" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/backups",
        Some(&short_pw),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup");
    let create_body = json!({ "password": "Backup-Pass-Auth-2026!" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/backups",
        Some(&create_body),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    // 站点保险柜尚未初始化：创建备份 fail-closed（提示先初始化保险柜）。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/backups",
        Some(&create_body),
        &admin_headers,
    );
    assert_eq!(status, 500, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup");
    assert!(
        json_body(&body)["error"]
            .as_str()
            .unwrap_or("")
            .contains("保险柜"),
        "{body}"
    );
    // 初始化站点保险柜（与备份口令一致）后再创建备份。
    let vault_body = json!({ "password": "Backup-Pass-Auth-2026!" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/vault/create",
        Some(&vault_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "初始化保险柜失败：{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/backups",
        Some(&create_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建备份失败：{body}");
    let created = json_body(&body);
    let backup_name = created["backup"]["name"].as_str().unwrap().to_string();
    assert!(backup_name.starts_with("backup-"), "{backup_name}");
    assert!(created["backup"]["sizeBytes"].as_u64().unwrap() > 0);
    assert!(created["backup"]["files"].as_u64().unwrap() >= 2);
    let backup_dir = site.join("backups").join(&backup_name);
    assert!(backup_dir.join("manifest.json").is_file());
    assert!(backup_dir.join("platform.enc").is_file());
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/backups",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let listed = json_body(&body);
    assert_eq!(listed["backups"][0]["name"], backup_name.as_str());
    // 下载：实例管理员得到 zip（stored），普通成员 403，非法名 400，不存在 404。
    let download_path = format!("/api/console/backups/{backup_name}/download");
    let (status, head, body) = http(
        port,
        "GET",
        &download_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let low_head = head.to_ascii_lowercase();
    assert!(low_head.contains("content-type: application/zip"), "{head}");
    assert!(
        low_head.contains(&format!(
            "content-disposition: attachment; filename=\"{backup_name}.zip\""
        )),
        "{head}"
    );
    assert!(body.starts_with("PK\u{3}\u{4}"), "下载内容应为 zip");
    assert!(body.contains("manifest.json"), "zip 应包含备份清单");
    assert!(body.contains("platform.enc"), "zip 应包含平台密文备份");
    let (status, _, body) = http(
        port,
        "GET",
        &download_path,
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/backups/bad%20name/download",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 400, "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/backups/backup-404/download",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 404, "{body}");

    // 12) users.manage 写桥：仅实例管理员 + CSRF；创建/改角色/重置密码/禁用/启用/删除与护栏。
    let create_user = json!({
        "action": "create",
        "username": "ops2",
        "password": "Willow-Vault-Pass-Auth-2026",
        "role": "user"
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&create_user),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&create_user),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let unknown = json!({ "action": "promote" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&unknown),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.users");
    let missing = json!({ "action": "create", "username": "ops2" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&missing),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.users");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&create_user),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建账号失败：{body}");
    let view = json_body(&body);
    assert_eq!(view["canManage"], true);
    assert_eq!(view["me"], ADMIN_USERNAME);
    let ops = view["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "ops2")
        .expect("users 应包含新账号")
        .clone();
    assert_eq!(ops["role"], "user");
    assert_eq!(ops["disabled"], false);
    let ops_login =
        json!({ "username": "ops2", "password": "Willow-Vault-Pass-Auth-2026" }).to_string();
    let (status, _, body) = http(port, "POST", "/api/auth/login", Some(&ops_login), &[]);
    assert_eq!(status, 200, "新账号登录失败：{body}");
    let set_role =
        json!({ "action": "set-role", "username": "ops2", "role": "instance_admin" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&set_role),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    let ops = view["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "ops2")
        .unwrap()
        .clone();
    assert_eq!(ops["role"], "instance_admin");
    assert_eq!(ops["instanceAdmin"], true);
    let set_pw =
        json!({ "action": "set-password", "username": "ops2", "password": "Birch-Vault-Pass-Auth-2026" })
            .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&set_pw),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = http(port, "POST", "/api/auth/login", Some(&ops_login), &[]);
    assert_eq!(status, 401, "旧密码应失效");
    let new_login =
        json!({ "username": "ops2", "password": "Birch-Vault-Pass-Auth-2026" }).to_string();
    let (status, _, body) = http(port, "POST", "/api/auth/login", Some(&new_login), &[]);
    assert_eq!(status, 200, "新密码登录失败：{body}");
    let disable =
        json!({ "action": "set-disabled", "username": "ops2", "disabled": true }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&disable),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = http(port, "POST", "/api/auth/login", Some(&new_login), &[]);
    assert_ne!(status, 200, "被禁用账号不应登录成功");
    let enable =
        json!({ "action": "set-disabled", "username": "ops2", "disabled": false }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&enable),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(port, "POST", "/api/auth/login", Some(&new_login), &[]);
    assert_eq!(status, 200, "重新启用后应可登录：{body}");
    let self_disable =
        json!({ "action": "set-disabled", "username": ADMIN_USERNAME, "disabled": true })
            .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&self_disable),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.self-action");
    let self_delete = json!({ "action": "delete", "username": ADMIN_USERNAME }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&self_delete),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    let delete_ops = json!({ "action": "delete", "username": "ops2" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/users/manage",
        Some(&delete_ops),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert!(view["users"]
        .as_array()
        .unwrap()
        .iter()
        .all(|u| u["username"] != "ops2"));

    // 13) 恢复向导：导入备份 zip → 校验（错口令 400 / 正口令报告）→ 安排恢复（写计划 + 开启维护）
    //     → 查询与取消计划。
    let backup_dir = site.join("backups").join(&backup_name);
    let zip_bytes = hivepost_server::platform::site_backup::zip_backup_dir(&backup_dir).unwrap();
    let (status, _, body) = http_bytes(
        port,
        "POST",
        "/api/console/backups/upload",
        "application/zip",
        &zip_bytes,
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http_bytes(
        port,
        "POST",
        "/api/console/backups/upload",
        "application/zip",
        &zip_bytes,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http_bytes(
        port,
        "POST",
        "/api/console/backups/upload",
        "application/zip",
        b"not a zip at all",
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup");
    let (status, _, body) = http_bytes(
        port,
        "POST",
        "/api/console/backups/upload",
        "application/zip",
        &zip_bytes,
        &admin_headers,
    );
    assert_eq!(status, 200, "导入备份失败：{body}");
    let imported = json_body(&body);
    let uploaded_name = imported["backup"]["name"].as_str().unwrap().to_string();
    assert!(uploaded_name.starts_with("uploaded-"), "{uploaded_name}");
    assert_eq!(
        imported["backup"]["createdAtMs"],
        created["backup"]["createdAtMs"]
    );
    assert!(imported["backup"]["files"].as_u64().unwrap() >= 2);

    // 校验：成员 403；错口令 400 console.backup-verify；非法名 400；不存在 404；正确口令返回报告。
    let verify_path = format!("/api/console/backups/{uploaded_name}/verify");
    let wrong_pw = json!({ "password": "Wrong-Pass-Auth-2026" }).to_string();
    let good_pw = json!({ "password": "Backup-Pass-Auth-2026!" }).to_string();
    let (status, _, body) = http(port, "POST", &verify_path, Some(&good_pw), &member_headers);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(port, "POST", &verify_path, Some(&wrong_pw), &admin_headers);
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-verify");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/backups/bad%20name/verify",
        Some(&good_pw),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/backups/backup-404/verify",
        Some(&good_pw),
        &admin_headers,
    );
    assert_eq!(status, 404, "{body}");
    let (status, _, body) = http(port, "POST", &verify_path, Some(&good_pw), &admin_headers);
    assert_eq!(status, 200, "校验备份失败：{body}");
    let verified = json_body(&body);
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["report"]["format"], "hivepost-server-backup");
    assert_eq!(verified["report"]["platform"]["schemaVersion"], 17);
    assert!(
        verified["report"]["platform"]["tables"]["accounts"]
            .as_u64()
            .unwrap()
            >= 1,
        "校验报告应含平台表统计：{body}"
    );
    assert!(verified["report"]["kernel"]["factCount"].is_number());

    // 安排恢复：成员 403；缺 confirm 400；错口令 400 不写计划；成功后写计划并开启维护模式。
    let plan_path = "/api/console/restore/plan";
    let plan_body = json!({
        "backupName": uploaded_name,
        "password": "Backup-Pass-Auth-2026!",
        "confirm": true
    })
    .to_string();
    let (status, _, body) = http(port, "POST", plan_path, Some(&plan_body), &member_headers);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let no_confirm = json!({
        "backupName": uploaded_name,
        "password": "Backup-Pass-Auth-2026!"
    })
    .to_string();
    let (status, _, body) = http(port, "POST", plan_path, Some(&no_confirm), &admin_headers);
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.restore-plan");
    let wrong_plan = json!({
        "backupName": uploaded_name,
        "password": "Wrong-Pass-Auth-2026",
        "confirm": true
    })
    .to_string();
    let (status, _, body) = http(port, "POST", plan_path, Some(&wrong_plan), &admin_headers);
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-verify");
    assert!(
        !site.join("backups/.restore-plan.json").exists(),
        "校验失败不得写入恢复计划"
    );
    let (status, _, body) = http(
        port,
        "GET",
        plan_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["plan"], Value::Null);
    let (status, _, body) = http(port, "POST", plan_path, Some(&plan_body), &admin_headers);
    assert_eq!(status, 200, "安排恢复失败：{body}");
    let planned = json_body(&body);
    assert_eq!(planned["ok"], true);
    assert_eq!(planned["plan"]["backupName"], uploaded_name.as_str());
    assert_eq!(planned["plan"]["requestedBy"], ADMIN_USERNAME);
    assert_eq!(planned["plan"]["backupExists"], true);
    assert_eq!(planned["maintenance"]["enabled"], true);
    assert!(site.join("backups/.restore-plan.json").is_file());
    // 维护模式生效：普通成员被 503 拦截（包含刚开启维护后）。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 503, "{body}");
    assert_eq!(json_body(&body)["code"], "site.maintenance");
    // 已有计划时不能直接换另一份备份（409），同备份重复安排幂等成功。
    let other_plan = json!({
        "backupName": backup_name,
        "password": "Backup-Pass-Auth-2026!",
        "confirm": true
    })
    .to_string();
    let (status, _, body) = http(port, "POST", plan_path, Some(&other_plan), &admin_headers);
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "console.restore-plan-exists");
    let (status, _, body) = http(port, "POST", plan_path, Some(&plan_body), &admin_headers);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["plan"]["backupName"],
        uploaded_name.as_str()
    );
    let (status, _, body) = http(
        port,
        "GET",
        plan_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let plan_view = json_body(&body);
    let backup_dir_text = plan_view["plan"]["backupDir"].as_str().unwrap();
    assert!(
        backup_dir_text.ends_with(&format!("backups/{uploaded_name}"))
            || backup_dir_text.ends_with(&format!("backups\\{uploaded_name}")),
        "{backup_dir_text}"
    );
    assert!(
        plan_view["plan"]["siteDir"]
            .as_str()
            .unwrap()
            .ends_with("site"),
        "{plan_view}"
    );
    // 恢复计划有效期 24 小时：未超期 expired=false，expiresAtMs = requestedAtMs + 24h。
    let requested_at = plan_view["plan"]["requestedAtMs"].as_i64().unwrap();
    assert_eq!(plan_view["plan"]["expired"], false);
    assert_eq!(
        plan_view["plan"]["expiresAtMs"].as_i64().unwrap(),
        requested_at + 86_400_000
    );

    // 备份版本高于当前程序：校验返回精确 reason（平台 schema 超前 / 备份格式超前）并提示升级。
    let manifest_raw = fs::read_to_string(backup_dir.join("manifest.json")).unwrap();
    for (dir_name, key, value, reason) in [
        ("future-schema", "schema", 18u64, "platform.schema-ahead"),
        (
            "future-format",
            "format",
            99u64,
            "server-backup.version-ahead",
        ),
    ] {
        let dir = site.join("backups").join(dir_name);
        fs::create_dir_all(&dir).unwrap();
        let mut manifest: Value = serde_json::from_str(&manifest_raw).unwrap();
        if key == "schema" {
            manifest["platform"]["schemaVersion"] = json!(value);
        } else {
            manifest["formatVersion"] = json!(value);
        }
        fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
        let (status, _, body) = http(
            port,
            "POST",
            &format!("/api/console/backups/{dir_name}/verify"),
            Some(&good_pw),
            &admin_headers,
        );
        assert_eq!(status, 400, "{body}");
        let err = json_body(&body);
        assert_eq!(err["code"], "console.backup-verify", "{body}");
        assert_eq!(err["reason"], reason, "{body}");
        assert!(
            err["error"].as_str().unwrap().contains("升级程序"),
            "应提示升级程序：{body}"
        );
    }

    // 超期恢复计划：requestedAtMs 距今超过 24 小时 → expired=true（仅提示，不自动删除）。
    let old_plan = hivepost_server::platform::site_backup::RestorePlan {
        schema: hivepost_server::platform::site_backup::RESTORE_PLAN_SCHEMA,
        backup_name: uploaded_name.clone(),
        backup_created_at_ms: created["backup"]["createdAtMs"].as_u64().unwrap(),
        requested_by: "owner".to_string(),
        requested_at_ms: 1,
        program_version: "0.3.2".to_string(),
    };
    hivepost_server::platform::site_backup::write_restore_plan(&site.join("data"), &old_plan)
        .unwrap();
    let (status, _, body) = http(
        port,
        "GET",
        plan_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let old_view = json_body(&body);
    assert_eq!(old_view["plan"]["expired"], true);
    assert_eq!(old_view["plan"]["expiresAtMs"], 86_400_001);

    let (status, _, body) = http(port, "DELETE", plan_path, None, &admin_headers);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["removed"], true);
    assert!(!site.join("backups/.restore-plan.json").exists());
    // 幂等：没有计划时再次取消返回 removed=false。
    let (status, _, body) = http(port, "DELETE", plan_path, None, &admin_headers);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["removed"], false);
    // 取消计划不会自动关闭维护模式；手动关闭后普通成员恢复访问。
    let disable_maintenance = json!({ "enabled": false, "message": "" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&disable_maintenance),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["maintenance"]["enabled"], false);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/overview",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");

    // 14) 定时备份调度：默认视图 → 权限/CSRF/校验 → 保存 → 计划视图与部署片段 → 状态联动。
    //     先清掉第 10 步写入的状态文件，从「尚无执行记录」开始验证。
    fs::remove_file(site.join("data/ops/backup-status.json")).unwrap();
    let schedule_path = "/api/console/backup-schedule";
    let (status, _, body) = http(
        port,
        "GET",
        schedule_path,
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "GET",
        schedule_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    assert_eq!(initial["schedule"]["enabled"], false);
    assert_eq!(initial["schedule"]["intervalHours"], 24);
    assert_eq!(initial["schedule"]["retention"], 7);
    assert_eq!(initial["limits"]["maxIntervalHours"], 168);
    assert_eq!(initial["limits"]["minRetention"], 1);
    assert_eq!(initial["status"]["configured"], false);
    assert_eq!(initial["plan"]["warnings"], json!([]));
    assert_eq!(initial["deploy"]["available"], true);
    let service = initial["deploy"]["systemdService"].as_str().unwrap();
    assert!(service.contains("backup-scheduled"), "{service}");
    assert!(service.contains("--retention 7"), "{service}");
    assert!(service.contains("--site-dir"), "{service}");
    assert!(service.contains("--password-file"), "{service}");
    assert!(
        initial["deploy"]["passwordFile"]
            .as_str()
            .unwrap()
            .ends_with("backup-password"),
        "{initial}"
    );
    assert!(initial["deploy"]["cron"]
        .as_str()
        .unwrap()
        .starts_with("0 0 * * * "));
    assert!(initial["deploy"]["schtasks"]
        .as_str()
        .unwrap()
        .contains("/SC DAILY /MO 1"));
    assert!(
        initial["deploy"]["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap().contains("backup-password")),
        "部署说明应提示口令文件路径"
    );
    // 片段不得包含任何口令内容。
    assert!(!initial.to_string().contains("Backup-Pass-Auth-2026!"));

    // 权限 / CSRF / 参数校验。
    let valid_schedule =
        json!({ "enabled": true, "intervalHours": 12, "retention": 3 }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        schedule_path,
        Some(&valid_schedule),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        schedule_path,
        Some(&valid_schedule),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    for bad in [
        json!({ "enabled": true, "intervalHours": 0, "retention": 7 }),
        json!({ "enabled": true, "intervalHours": 169, "retention": 7 }),
        json!({ "enabled": true, "intervalHours": 24, "retention": 0 }),
        json!({ "enabled": true, "intervalHours": 24, "retention": 31 }),
    ] {
        let (status, _, body) = http(
            port,
            "POST",
            schedule_path,
            Some(&bad.to_string()),
            &admin_headers,
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], "console.backup-schedule");
    }
    let (status, _, body) = http(
        port,
        "GET",
        schedule_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["schedule"]["enabled"],
        false,
        "非法保存不得改动已存计划"
    );

    // 保存成功：持久化 + 计划视图（尚无执行记录）+ 按新间隔/保留份数生成片段。
    let (status, _, body) = http(
        port,
        "POST",
        schedule_path,
        Some(&valid_schedule),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let saved = json_body(&body);
    assert_eq!(saved["ok"], true);
    assert_eq!(saved["schedule"]["enabled"], true);
    assert_eq!(saved["schedule"]["intervalHours"], 12);
    assert_eq!(saved["schedule"]["retention"], 3);
    assert_eq!(saved["plan"]["nextDueAtMs"], Value::Null);
    assert_eq!(saved["plan"]["stale"], false);
    assert_eq!(saved["plan"]["warnings"].as_array().unwrap().len(), 1);
    assert!(saved["plan"]["warnings"][0]
        .as_str()
        .unwrap()
        .contains("还没有执行记录"));
    let service12 = saved["deploy"]["systemdService"].as_str().unwrap();
    assert!(service12.contains("--retention 3"), "{service12}");
    assert!(saved["deploy"]["systemdTimer"]
        .as_str()
        .unwrap()
        .contains("OnUnitActiveSec=12h"));
    assert!(saved["deploy"]["cron"]
        .as_str()
        .unwrap()
        .starts_with("0 */12 * * * "));
    assert!(saved["deploy"]["schtasks"]
        .as_str()
        .unwrap()
        .contains("/SC HOURLY /MO 12"));
    let settings_file = fs::read_to_string(site.join("data/console/settings.json")).unwrap();
    assert!(
        settings_file.contains("\"backupSchedule\""),
        "{settings_file}"
    );
    assert!(
        settings_file.contains("\"intervalHours\": 12"),
        "{settings_file}"
    );
    assert!(!settings_file.contains("Backup-Pass-Auth-2026!"));

    // 状态联动：写入一次成功记录 → 计划算出下次预计时间且无告警。
    let data_dir = site.join("data");
    hivepost_server::platform::backup_status::record_backup_attempt(
        &data_dir,
        &hivepost_server::platform::backup_status::BackupAttemptRecord {
            attempt_at_ms: 1_800_000_000_000,
            ok: true,
            backup_id: Some("scheduled-1800000000000".to_string()),
            verified: Some(true),
            duration_ms: Some(456),
            failure_code: None,
        },
    )
    .unwrap();
    let (status, _, body) = http(
        port,
        "GET",
        schedule_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let with_status = json_body(&body);
    assert_eq!(with_status["status"]["configured"], true);
    assert_eq!(with_status["status"]["lastAttemptOk"], true);
    assert_eq!(with_status["status"]["backupId"], "scheduled-1800000000000");
    assert_eq!(
        with_status["plan"]["nextDueAtMs"],
        1_800_000_000_000i64 + 12 * 3_600_000
    );
    assert_eq!(with_status["plan"]["warnings"], json!([]));

    // 过旧记录（超过 2 个周期）→ stale + 逾期告警；失败记录 → 失败告警。
    hivepost_server::platform::backup_status::record_backup_attempt(
        &data_dir,
        &hivepost_server::platform::backup_status::BackupAttemptRecord {
            attempt_at_ms: 1_000,
            ok: false,
            failure_code: Some("server-backup.password".to_string()),
            duration_ms: Some(5),
            ..Default::default()
        },
    )
    .unwrap();
    let (status, _, body) = http(
        port,
        "GET",
        schedule_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let stale = json_body(&body);
    assert_eq!(stale["plan"]["stale"], true);
    assert_eq!(stale["plan"]["overdue"], true);
    let warnings = stale["plan"]["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].as_str().unwrap().contains("2 个周期"));
    assert!(warnings[1]
        .as_str()
        .unwrap()
        .contains("server-backup.password"));
    // 停用后不再告警。
    let disabled = json!({ "enabled": false, "intervalHours": 12, "retention": 3 }).to_string();
    let (status, _, body) = http(port, "POST", schedule_path, Some(&disabled), &admin_headers);
    assert_eq!(status, 200, "{body}");
    let off = json_body(&body);
    assert_eq!(off["schedule"]["enabled"], false);
    assert_eq!(off["plan"]["warnings"], json!([]));
}

/* -------------------- SMTP 设置与测试发送（假 SMTP 服务见 support::smtp） -------------------- */

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_smtp_settings_and_test_send() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 console_smtp_settings_and_test_send：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);
    let fake = support::smtp::spawn_fake_smtp("smtp-user", "Smtp-Pass-2026");

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "邮件测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // 1) 初始视图：未配置、无密码回显，带默认端口与加密方式。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/smtp",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    assert_eq!(initial["configured"], false);
    assert_eq!(initial["config"]["passwordSet"], false);
    assert_eq!(initial["config"]["port"], 587);
    assert_eq!(initial["config"]["security"], "starttls");
    assert_eq!(initial["config"]["host"], "");
    assert!(initial["config"].get("password").is_none());

    let test_body = json!({ "to": "inbox@example.com" }).to_string();
    // 缺 CSRF 被拒。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp/test",
        Some(&test_body),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    // 未保存配置时测试发送被拒。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp/test",
        Some(&test_body),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "console.smtp-unconfigured");

    // 2) 非法配置被拒且不落盘。
    let valid = json!({
        "host": "127.0.0.1",
        "port": fake.port,
        "security": "none",
        "username": "smtp-user",
        "password": "Smtp-Pass-2026",
        "clearPassword": false,
        "fromAddress": "noreply@example.com",
        "fromName": "HivePost 测试",
        "notifyAddress": "alerts@example.com",
    });
    let bad_cases = [
        json!({ "host": "bad host", "port": fake.port, "security": "none", "fromAddress": "noreply@example.com" }),
        json!({ "host": "127.0.0.1", "port": 0, "security": "none", "fromAddress": "noreply@example.com" }),
        json!({ "host": "127.0.0.1", "port": fake.port, "security": "ssl3", "fromAddress": "noreply@example.com" }),
        json!({ "host": "127.0.0.1", "port": fake.port, "security": "none", "fromAddress": "not-an-email" }),
        json!({ "host": "127.0.0.1", "port": fake.port, "security": "none", "fromAddress": "noreply@example.com", "notifyAddress": "bad-notify" }),
        json!({ "host": "127.0.0.1", "port": fake.port, "security": "none", "username": "smtp-user", "fromAddress": "noreply@example.com" }),
    ];
    for bad in bad_cases {
        let body_text = bad.to_string();
        let (status, _, body) = http(
            port,
            "POST",
            "/api/console/smtp",
            Some(&body_text),
            &admin_headers,
        );
        assert_eq!(status, 400, "应拒绝非法配置 {body_text}：{body}");
        assert_eq!(json_body(&body)["code"], "console.smtp");
    }

    // 3) 保存有效配置：响应与 GET 均不含密码明文。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&valid.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "保存 SMTP 配置失败：{body}");
    let saved = json_body(&body);
    assert_eq!(saved["configured"], true);
    assert_eq!(saved["config"]["host"], "127.0.0.1");
    assert_eq!(saved["config"]["port"], fake.port);
    assert_eq!(saved["config"]["security"], "none");
    assert_eq!(saved["config"]["username"], "smtp-user");
    assert_eq!(saved["config"]["passwordSet"], true);
    assert_eq!(saved["config"]["fromAddress"], "noreply@example.com");
    assert_eq!(saved["config"]["fromName"], "HivePost 测试");
    assert_eq!(saved["config"]["notifyAddress"], "alerts@example.com");
    assert_eq!(saved["configured"], true);
    assert!(saved["notifications"].as_array().unwrap().is_empty());
    assert!(!body.contains("Smtp-Pass-2026"), "响应不得回显密码：{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/smtp",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("Smtp-Pass-2026"), "GET 不得回显密码：{body}");
    // 配置确实持久化到站点数据目录（含敏感口令，但仅落盘不回显）。
    let stored = fs::read_to_string(site.join("data/console/settings.json")).unwrap();
    assert!(stored.contains("\"smtp\""), "{stored}");
    assert!(stored.contains("Smtp-Pass-2026"), "{stored}");

    // 4) 测试发送：校验收件人 → 发送成功 → 假 SMTP 收到完整邮件。
    let bad_to = json!({ "to": "bad-address" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp/test",
        Some(&bad_to),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.smtp");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp/test",
        Some(&test_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "发送测试邮件失败：{body}");
    let sent = json_body(&body);
    assert_eq!(sent["ok"], true);
    assert_eq!(sent["to"], "inbox@example.com");
    assert_eq!(sent["subject"], "[邮件测试站] SMTP 测试邮件");
    let message_id = sent["messageId"].as_str().unwrap_or("");
    assert!(
        message_id.starts_with('<') && message_id.ends_with('>'),
        "{message_id}"
    );
    assert_eq!(fake.messages().len(), 1);
    let raw_message = fake.messages()[0].clone();
    assert!(raw_message.contains("To: <inbox@example.com>"));
    assert!(raw_message.contains("<noreply@example.com>"));
    assert!(raw_message.contains(&format!("Message-ID: {message_id}")));
    assert!(raw_message.contains("Content-Transfer-Encoding: base64"));
    let (_, encoded_body) = raw_message
        .split_once("\r\n\r\n")
        .expect("邮件应有头/体分隔");
    let joined: String = encoded_body
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .collect();
    let decoded = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(joined)
            .expect("正文应为 base64"),
    )
    .expect("正文应为 UTF-8");
    assert!(decoded.contains("邮件测试站"), "{decoded}");
    assert!(decoded.contains("SMTP 测试邮件"), "{decoded}");

    // 5) 留空密码保存保持原口令不变，测试发送仍可认证。
    let mut keep = valid.clone();
    keep["password"] = json!("");
    keep["fromName"] = json!("通知中心");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&keep.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let kept_view = json_body(&body);
    assert_eq!(kept_view["config"]["passwordSet"], true);
    assert_eq!(kept_view["config"]["fromName"], "通知中心");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp/test",
        Some(&test_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "留空密码后测试发送应继续可用：{body}");
    assert_eq!(fake.messages().len(), 2);

    // 6) 认证失败：返回 502 且错误不回显任何口令。
    let mut wrong = valid.clone();
    wrong["password"] = json!("Wrong-Pass-2026");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&wrong.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp/test",
        Some(&test_body),
        &admin_headers,
    );
    assert_eq!(status, 502, "{body}");
    let failed = json_body(&body);
    assert_eq!(failed["code"], "console.smtp-send");
    assert!(
        failed["error"].as_str().unwrap_or("").contains("smtp.auth"),
        "{body}"
    );
    assert!(
        !body.contains("Wrong-Pass-2026"),
        "错误不得回显密码：{body}"
    );
    assert!(
        !body.contains("Smtp-Pass-2026"),
        "错误不得回显旧密码：{body}"
    );
    assert_eq!(fake.messages().len(), 2);

    // 服务器未提供 STARTTLS 时返回明确的 smtp.tls 错误。
    let mut starttls = valid.clone();
    starttls["security"] = json!("starttls");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&starttls.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp/test",
        Some(&test_body),
        &admin_headers,
    );
    assert_eq!(status, 502, "{body}");
    let starttls_failed = json_body(&body);
    assert_eq!(starttls_failed["code"], "console.smtp-send");
    assert!(starttls_failed["error"]
        .as_str()
        .unwrap_or("")
        .contains("smtp.tls"));
    assert!(body.contains("STARTTLS"), "{body}");
    assert_eq!(fake.messages().len(), 2);

    // 7) 显式清除密码与用户名。
    let mut clear = valid.clone();
    clear["username"] = json!("");
    clear["password"] = json!("");
    clear["clearPassword"] = json!(true);
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&clear.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let cleared = json_body(&body);
    assert_eq!(cleared["config"]["passwordSet"], false);
    assert_eq!(cleared["config"]["username"], "");

    // 8) 普通成员不可查看或修改 SMTP 设置（403）。
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建成员失败：{body}");
    let member_login =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&member_login), &[]);
    assert_eq!(status, 200, "成员登录失败：{body}");
    let member_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let member_cookie = cookie_from_head(&head);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/smtp",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&valid.to_string()),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp/test",
        Some(&test_body),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_audit_log_lists_filters_paginates_and_guards_admin() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 console_audit_log_lists_filters_paginates_and_guards_admin：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "审计测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // 产生若干实例级审计事件。
    let rename = json!({ "siteName": "审计改名站" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/settings",
        Some(&rename),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let maintenance = json!({ "enabled": false, "message": "" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&maintenance),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let smtp_body = json!({
        "host": "127.0.0.1",
        "port": 2525,
        "security": "none",
        "username": "",
        "password": "",
        "clearPassword": false,
        "fromAddress": "noreply@example.com",
        "fromName": "",
        "notifyAddress": "",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&smtp_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 1) 列表：最新在前，字段完整，含动作与操作者。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let listing = json_body(&body);
    let events = listing["events"].as_array().unwrap();
    assert!(events.len() >= 4, "{events:?}");
    let first = &events[0];
    assert_eq!(first["action"], "console.smtp.update");
    assert_eq!(first["outcome"], "success");
    assert_eq!(first["actorType"], "account");
    assert_eq!(first["actor"], ADMIN_USERNAME);
    assert_eq!(first["targetType"], "smtp");
    assert!(first["detail"].is_object());
    assert!(first["atMs"].as_i64().unwrap() > 0);
    let ids: Vec<i64> = events
        .iter()
        .map(|event| event["id"].as_i64().unwrap())
        .collect();
    assert!(ids.windows(2).all(|pair| pair[0] > pair[1]), "{ids:?}");
    assert!(events
        .iter()
        .any(|event| event["action"] == "console.settings.update"));
    assert!(events
        .iter()
        .any(|event| event["action"] == "console.maintenance.update"));
    assert!(events
        .iter()
        .any(|event| event["action"] == "account.created"));

    // 2) 动作前缀筛选。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=console.smtp",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let filtered = json_body(&body);
    let filtered_events = filtered["events"].as_array().unwrap();
    assert!(!filtered_events.is_empty());
    assert!(filtered_events.iter().all(|event| event["action"]
        .as_str()
        .unwrap()
        .starts_with("console.smtp")));

    // 3) 分页：limit=2 返回两条并给 nextBeforeId，再取下一页不重复。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?limit=2",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let page1 = json_body(&body);
    let page1_events = page1["events"].as_array().unwrap();
    assert_eq!(page1_events.len(), 2);
    assert_eq!(page1["hasMore"], true);
    let next_before = page1["nextBeforeId"].as_i64().unwrap();
    assert_eq!(page1_events[1]["id"].as_i64().unwrap(), next_before);
    let page2_path = format!("/api/console/audit?limit=2&beforeId={next_before}");
    let (status, _, body) = http(
        port,
        "GET",
        &page2_path,
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let page2 = json_body(&body);
    let page2_events = page2["events"].as_array().unwrap();
    assert!(!page2_events.is_empty());
    assert!(page2_events
        .iter()
        .all(|event| event["id"].as_i64().unwrap() < next_before));

    // 4) 非法筛选 / 分页参数被拒。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=bad%20prefix",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "audit.filter");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?beforeId=0",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "audit.page");

    // 5) 普通成员不可查看（403 console.forbidden）。
    let member_login =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&member_login), &[]);
    assert_eq!(status, 200, "{body}");
    let member_cookie = cookie_from_head(&head);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_health_reports_checks_and_guards_admin() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 console_health_reports_checks_and_guards_admin：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "健康测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    let check_status = |health: &Value, id: &str| -> String {
        health["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == id)
            .unwrap_or_else(|| panic!("缺少健康检查项 {id}：{health}"))["status"]
            .as_str()
            .unwrap()
            .to_string()
    };

    // 1) 初始：数据库/磁盘正常，SMTP 未配置与未启用定时备份提示注意，整体 warning。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/health",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    assert_eq!(health["status"], "warning");
    assert!(health["checkedAtMs"].as_i64().unwrap() > 0);
    assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(check_status(&health, "database"), "ok");
    assert_eq!(check_status(&health, "disk"), "ok");
    assert_eq!(check_status(&health, "smtp"), "warning");
    assert_eq!(check_status(&health, "backup"), "ok");
    assert_eq!(check_status(&health, "maintenance"), "ok");
    assert!(
        !body.contains(db.admin_url()),
        "健康响应不得泄露数据库连接串"
    );
    assert!(!body.contains(ADMIN_PASSWORD));

    // 2) 配置完整 SMTP（含通知接收邮箱）→ 邮件项 ok，整体 ok。
    let smtp_body = json!({
        "host": "127.0.0.1",
        "port": 2525,
        "security": "none",
        "username": "mailer",
        "password": "Health-Smtp-Pass-2026",
        "clearPassword": false,
        "fromAddress": "noreply@example.com",
        "fromName": "",
        "notifyAddress": "alerts@example.com",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&smtp_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/health",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    assert_eq!(health["status"], "ok", "{body}");
    assert_eq!(check_status(&health, "smtp"), "ok");
    assert!(
        !body.contains("Health-Smtp-Pass-2026"),
        "健康响应不得泄露 SMTP 口令"
    );
    assert!(
        !body.contains("noreply@example.com"),
        "健康响应只报告状态，不回显配置细节"
    );

    // 3) 只填 SMTP 未填通知邮箱 → 邮件项 warning。
    let smtp_no_notify = json!({
        "host": "127.0.0.1",
        "port": 2525,
        "security": "none",
        "username": "",
        "password": "",
        "clearPassword": true,
        "fromAddress": "noreply@example.com",
        "fromName": "",
        "notifyAddress": "",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&smtp_no_notify),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/health",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    assert_eq!(check_status(&health, "smtp"), "warning");
    assert_eq!(health["status"], "warning");

    // 4) 开启维护模式 → 对外服务 warning；最近备份失败（无计划）→ 定时备份 warning。
    let maintenance = json!({ "enabled": true, "message": "" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&maintenance),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let data_dir = site.join("data");
    fs::create_dir_all(data_dir.join("ops")).unwrap();
    fs::write(
        hivepost_server::platform::backup_status::status_path(&data_dir),
        json!({
            "format": "hivepost-backup-status",
            "schema": 1,
            "lastAttemptAtMs": 1_798_480_000_000i64,
            "lastAttemptOk": false,
            "lastFailureCode": "server-backup.password",
            "durationMs": 120,
        })
        .to_string(),
    )
    .unwrap();
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/health",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let health = json_body(&body);
    assert_eq!(check_status(&health, "maintenance"), "warning");
    assert_eq!(check_status(&health, "backup"), "warning");
    let backup_check = health["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "backup")
        .unwrap();
    assert!(backup_check["summary"]
        .as_str()
        .unwrap()
        .contains("server-backup.password"));

    // 5) 关闭维护模式后，普通成员不可查看（403 console.forbidden）。
    let maintenance_off = json!({ "enabled": false, "message": "" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&maintenance_off),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let member_login =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&member_login), &[]);
    assert_eq!(status, 200, "{body}");
    let member_cookie = cookie_from_head(&head);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/health",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
}

fn decode_notification_mail(raw: &str) -> String {
    let (_, encoded_body) = raw.split_once("\r\n\r\n").expect("邮件应有头/体分隔");
    let joined: String = encoded_body
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .collect();
    String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(joined)
            .expect("通知正文应为 base64"),
    )
    .expect("通知正文应为 UTF-8")
}

fn extract_reset_token(body: &str) -> String {
    let marker = "/login?reset=";
    let index = body
        .find(marker)
        .unwrap_or_else(|| panic!("邮件正文缺少重置链接：{body}"))
        + marker.len();
    body[index..].chars().take(64).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_invite_password_reset_and_upgrade_notifications() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 account_invite_password_reset_and_upgrade_notifications：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);
    let fake = support::smtp::spawn_fake_smtp("unused", "unused");
    let data_dir = site.join("data");

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "通知测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // SMTP 配置：发件服务 + 通知接收邮箱。
    let smtp_body = json!({
        "host": "127.0.0.1",
        "port": fake.port,
        "security": "none",
        "username": "",
        "password": "",
        "clearPassword": false,
        "fromAddress": "noreply@example.com",
        "fromName": "通知测试",
        "notifyAddress": "alerts@example.com",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&smtp_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 1) 创建账号并附带邮箱 → 发送邀请/设置口令邮件。
    let member_username = "invitee";
    let member_email = "invitee@example.com";
    let initial_password = "Cedar-Vault-Pass-Auth-2026";
    let create_body = json!({
        "username": member_username,
        "password": initial_password,
        "email": member_email,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建带邮箱账号失败：{body}");
    let accounts = json_body(&body);
    let member = accounts["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|account| account["username"] == member_username)
        .unwrap();
    assert_eq!(member["email"], member_email);
    let messages = fake.messages();
    assert_eq!(messages.len(), 1, "创建账号应发送一封邀请邮件");
    let invite_body = decode_notification_mail(&messages[0]);
    assert!(invite_body.contains(member_username), "{invite_body}");
    assert!(invite_body.contains("通知测试站"), "{invite_body}");
    assert!(invite_body.contains("/login?reset="), "{invite_body}");
    let invite_token = extract_reset_token(&invite_body);
    assert_eq!(invite_token.len(), 64);
    // 邀请链接令牌不落明文（通知日志不存正文；令牌表仅存哈希，这里校验数据库不含明文）。
    let (app_client, app_connection) = tokio_postgres::connect(db.app_url(), tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = app_connection.await;
    });
    let plain_tokens_run: i64 = app_client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.account_action_tokens WHERE token_hash = $1",
            &[&invite_token],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(plain_tokens_run, 0, "令牌表不应保存明文令牌");
    let hashed_tokens: i64 = app_client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.account_action_tokens WHERE purpose = 'invite'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(hashed_tokens >= 1);
    drop(app_client);
    // 邀请审计记录已写入。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=account.invite",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(json_body(&body)["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["action"] == "account.invite.sent" && event["outcome"] == "success"));

    // 2) 邀请令牌确认：弱口令被拒；强口令成功并撤销旧会话；令牌一次性。
    let weak_confirm = json!({ "token": invite_token, "password": "short" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/confirm",
        Some(&weak_confirm),
        &[],
    );
    assert_eq!(status, 400, "{body}");
    let invite_password = "New-Vault-Pass-Auth-2026";
    let confirm_body = json!({ "token": invite_token, "password": invite_password }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/confirm",
        Some(&confirm_body),
        &[],
    );
    assert_eq!(status, 200, "邀请令牌确认失败：{body}");
    assert_eq!(json_body(&body)["ok"], true);
    // 旧初始口令失效，新口令可登录。
    let (status, _, _) = http(
        port,
        "POST",
        "/api/auth/login",
        Some(&json!({ "username": member_username, "password": initial_password }).to_string()),
        &[],
    );
    assert_ne!(status, 200);
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/login",
        Some(&json!({ "username": member_username, "password": invite_password }).to_string()),
        &[],
    );
    assert_eq!(status, 200, "新口令登录失败：{body}");
    // 同一令牌再次使用被拒。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/confirm",
        Some(&confirm_body),
        &[],
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.reset-token");
    // 无法解析的令牌格式被拒。
    let bad_token = json!({ "token": "not-a-token", "password": invite_password }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/confirm",
        Some(&bad_token),
        &[],
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.reset-token");

    // 3) 忘记口令申请：按邮箱或用户名均发送重置邮件；未知标识返回同一提示且不发信。
    let request_by_email = json!({ "identifier": member_email }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/request",
        Some(&request_by_email),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["ok"], true);
    assert!(json_body(&body)["message"]
        .as_str()
        .unwrap()
        .contains("如果该账号绑定了邮箱"));
    assert_eq!(fake.messages().len(), 2);
    let reset_body_1 = decode_notification_mail(&fake.messages()[1]);
    assert!(reset_body_1.contains("重置") && !reset_body_1.contains(member_email));
    assert!(reset_body_1.contains(member_username));
    let reset_token_old = extract_reset_token(&reset_body_1);

    let unknown_request = json!({ "identifier": "nobody@example.com" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/request",
        Some(&unknown_request),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["ok"], true);
    assert_eq!(fake.messages().len(), 2, "未知标识不应发信");

    // 再次申请会作废旧的重置令牌（新令牌替换旧令牌）。
    let request_by_name = json!({ "identifier": member_username }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/request",
        Some(&request_by_name),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(fake.messages().len(), 3);
    let reset_token_latest = extract_reset_token(&decode_notification_mail(&fake.messages()[2]));
    assert_ne!(reset_token_old, reset_token_latest);
    let reset_password = "Reset-Vault-Pass-Auth-2026";
    let old_token_confirm =
        json!({ "token": reset_token_old, "password": reset_password }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/confirm",
        Some(&old_token_confirm),
        &[],
    );
    assert_eq!(status, 400, "旧重置令牌应已失效：{body}");
    assert_eq!(json_body(&body)["code"], "auth.reset-token");
    let latest_confirm =
        json!({ "token": reset_token_latest, "password": reset_password }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/password-reset/confirm",
        Some(&latest_confirm),
        &[],
    );
    assert_eq!(status, 200, "重置口令失败：{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/auth/login",
        Some(&json!({ "username": member_username, "password": reset_password }).to_string()),
        &[],
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = http(
        port,
        "POST",
        "/api/auth/login",
        Some(&json!({ "username": member_username, "password": invite_password }).to_string()),
        &[],
    );
    assert_ne!(status, 200);
    // 口令重置审计记录存在。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=account.password",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit_text = body;
    assert!(
        audit_text.contains("account.password.reset"),
        "{audit_text}"
    );
    assert!(audit_text.contains("email-token"), "{audit_text}");

    // 4) 升级事件经事件总线触发邮件通知（发给通知接收邮箱）。
    let now_ms = hivepost_server::platform::site_backup::now_unix_ms();
    hivepost_server::platform::events::publish_event(
        &data_dir,
        "system.upgrade.succeeded",
        json!({ "fromVersion": "0.3.2", "toVersion": "0.3.3", "message": "已应用更新" }),
        now_ms,
    );
    assert_eq!(fake.messages().len(), 4, "升级事件应发送通知邮件");
    let upgrade_mail = fake.messages()[3].clone();
    assert!(
        upgrade_mail.contains("To: <alerts@example.com>"),
        "{upgrade_mail}"
    );
    let upgrade_body = decode_notification_mail(&upgrade_mail);
    assert!(upgrade_body.contains("升级成功"), "{upgrade_body}");
    assert!(upgrade_body.contains("0.3.3"), "{upgrade_body}");
    let notifications_raw = fs::read_to_string(data_dir.join("ops/notifications.jsonl")).unwrap();
    let last_record: Value =
        serde_json::from_str(notifications_raw.lines().last().unwrap()).unwrap();
    assert_eq!(last_record["kind"], "system.upgrade.succeeded");
    assert_eq!(last_record["status"], "sent");
    assert_eq!(last_record["recipient"], "alerts@example.com");
    assert!(!notifications_raw.contains(&invite_token));
    assert!(!notifications_raw.contains(&reset_token_latest));
}
