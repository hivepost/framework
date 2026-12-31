//! S3-D 认证加固：口令策略 v1/黑名单/用户名包含/既有管理员强制改密/自助改密、
//! TOTP（绑定/确认/登录挑战/错码/单调防重放/恢复码一次性/停用/管理员强制/ops 重置）、
//! PG 持久登录锁定（跨实例共享/重启保留/正确口令 429/成功清桶/指数倍增）。
//! 真实 PostgreSQL + 真实 `hivepost-server` / ops CLI；仅合成数据。

mod support;

use hivepost_server::platform::totp::{base32_decode, totp_code_at_step};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Auth-2026";
const ADMIN_PASSWORD_NEW: &str = "New-Maple-Vault-2026!";

fn free_port() -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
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

struct Server {
    child: Child,
    port: u16,
    data_dir: std::path::PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_server(db: &TestDatabase, root: &Path, port: u16) -> Server {
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let stdout = fs::File::create(root.join(format!("server-{port}.stdout.log"))).unwrap();
    let stderr = fs::File::create(root.join(format!("server-{port}.stderr.log"))).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--plugins-dir")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("core")
                .join("plugins"),
        )
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .env("HIVEPOST_DATABASE_URL", db.app_url())
        .env("HIVEPOST_LOG_LEVEL", "info")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_COOKIE_SECURE")
        .env_remove("HIVEPOST_METRICS_TOKEN")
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
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_string()
    }
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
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
    if headers_out
        .iter()
        .any(|(key, value)| key == "transfer-encoding" && value.contains("chunked"))
    {
        body_bytes = decode_chunked(&body_bytes);
    }
    Resp {
        status,
        headers: headers_out,
        body: body_bytes,
    }
}

fn post_json(port: u16, path: &str, headers: &[(String, String)], body: &Value) -> Resp {
    http(
        port,
        "POST",
        path,
        headers,
        Some(serde_json::to_vec(body).unwrap().as_slice()),
    )
}

#[derive(Clone)]
struct Session {
    cookie: String,
    csrf: String,
}

fn cookie_from(resp: &Resp) -> String {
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
        .expect("会话 cookie 取值失败");
    format!("hivepost_session={token}")
}

fn session_from(resp: &Resp) -> Session {
    Session {
        cookie: cookie_from(resp),
        csrf: resp.json()["csrfToken"]
            .as_str()
            .expect("csrfToken")
            .to_string(),
    }
}

fn session_get(port: u16, session: &Session, path: &str) -> Resp {
    http(
        port,
        "GET",
        path,
        &[("Cookie".to_string(), session.cookie.clone())],
        None,
    )
}

fn session_post(port: u16, session: &Session, path: &str, body: &Value) -> Resp {
    post_json(
        port,
        path,
        &[
            ("Cookie".to_string(), session.cookie.clone()),
            ("X-Hivepost-CSRF".to_string(), session.csrf.clone()),
        ],
        body,
    )
}

async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .unwrap();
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

fn setup_admin(port: u16, password: &str) -> Resp {
    http(
        port,
        "POST",
        "/api/auth/setup",
        &[],
        Some(
            json!({ "username": ADMIN_USERNAME, "password": password, "installProfile": "team", "agentWorkbench": false })
                .to_string()
                .as_bytes(),
        ),
    )
}

fn totp_now_ms() -> u64 {
    now_ms() / 1000 / 30
}

// ───────────────────────── 口令策略 v1 / 强制改密 / 自助改密 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_policy_v1_forced_change_and_self_change_revokes_other_sessions() {
    let Some(db) = test_database("s3d_auth_password").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path(), free_port());
    let port = server.port;

    // setup 口令策略：过短/黑名单/包含用户名/纯重复/连续序列 → 400 auth.password-policy。
    for weak in ["short", "Password123"] {
        let resp = setup_admin(port, weak);
        assert_eq!(resp.status, 400, "{weak}: {}", resp.text());
        assert_eq!(resp.code(), "auth.password-policy", "{weak}");
    }
    for weak in ["owner-Strong-9x", "aaaaaaaaaaaa", "abcdefghijkl"] {
        let resp = setup_admin(port, weak);
        assert_eq!(resp.status, 400, "{weak}: {}", resp.text());
        assert_eq!(resp.code(), "auth.password-policy", "{weak}");
    }
    let resp = setup_admin(port, ADMIN_PASSWORD);
    assert_eq!(resp.status, 200, "{}", resp.text());
    let body = resp.json();
    assert_eq!(body["redirectTo"], "/console");
    assert!(body.get("totpSetupRequired").is_none());
    assert_eq!(body["totpEnabled"], false);
    assert_eq!(body["passwordChangeRequired"], false);
    let admin = session_from(&resp);
    support::auth::enroll_totp(
        port,
        ADMIN_USERNAME,
        ADMIN_PASSWORD,
        &admin.cookie,
        &admin.csrf,
    );

    let me = session_get(port, &admin, "/api/auth/me").json();
    assert_eq!(me["totpEnabled"], true);
    assert!(me.get("totpSetupRequired").is_none());
    assert_eq!(me["passwordChangeRequired"], false);

    // 管理员创建账号同样过新策略（普通账号 ≥8、不含用户名/黑名单/弱模式）。
    for weak in [
        "short",
        "member-Strong-2026",
        "Password123",
        "11111111",
        "abcd1234",
    ] {
        let resp = session_post(
            port,
            &admin,
            "/api/platform/admin/accounts",
            &json!({ "username": "member", "password": weak, "instanceAdmin": false }),
        );
        assert_eq!(resp.status, 400, "{weak}: {}", resp.text());
        assert_eq!(resp.code(), "auth.password-policy", "{weak}");
    }
    let created = session_post(
        port,
        &admin,
        "/api/platform/admin/accounts",
        &json!({ "username": "member", "password": "Cedar-Grove-Pass-2026", "instanceAdmin": false }),
    );
    assert_eq!(created.status, 200, "{}", created.text());
    let client = connect(db.app_url()).await;
    let version: i32 = client
        .query_one(
            "SELECT password_policy_version FROM hivepost_platform.accounts WHERE username = 'member'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(version, 1);

    // 普通账号两次登录 → 两个有效会话。
    let (status, token1, body1) =
        support::auth::plain_login(port, "member", "Cedar-Grove-Pass-2026");
    assert_eq!(status, 200, "{body1}");
    let cookie1 = format!("hivepost_session={token1}");
    let csrf1 = body1["csrfToken"].as_str().unwrap().to_string();
    let (status, token2, _) = support::auth::plain_login(port, "member", "Cedar-Grove-Pass-2026");
    assert_eq!(status, 200);
    let cookie2 = format!("hivepost_session={token2}");
    let session1 = Session {
        cookie: cookie1.clone(),
        csrf: csrf1.clone(),
    };

    // 自助改密：当前口令错误 401；新口令违反策略 400；合法新口令 200。
    let wrong_current = session_post(
        port,
        &session1,
        "/api/auth/password",
        &json!({ "currentPassword": "Wrong-Pass-2026!", "newPassword": "New-Cedar-Grove-2026!" }),
    );
    assert_eq!(wrong_current.status, 401, "{}", wrong_current.text());
    assert_eq!(wrong_current.code(), "auth.invalid-credentials");
    let weak_new = session_post(
        port,
        &session1,
        "/api/auth/password",
        &json!({ "currentPassword": "Cedar-Grove-Pass-2026", "newPassword": "member-New-Pass-2026" }),
    );
    assert_eq!(weak_new.status, 400, "{}", weak_new.text());
    assert_eq!(weak_new.code(), "auth.password-policy");
    let changed = session_post(
        port,
        &session1,
        "/api/auth/password",
        &json!({ "currentPassword": "Cedar-Grove-Pass-2026", "newPassword": "New-Cedar-Grove-2026!" }),
    );
    assert_eq!(changed.status, 200, "{}", changed.text());
    assert_eq!(changed.json()["passwordChangeRequired"], false);
    // 其他会话失效、当前会话保留。
    let me2 = http(
        port,
        "GET",
        "/api/auth/me",
        &[("Cookie".to_string(), cookie2.clone())],
        None,
    )
    .json();
    assert_eq!(me2["authenticated"], false);
    let me1 = session_get(port, &session1, "/api/auth/me").json();
    assert_eq!(me1["authenticated"], true);
    let old_login = support::auth::plain_login(port, "member", "Cedar-Grove-Pass-2026");
    assert_eq!(old_login.0, 401);
    let new_login = support::auth::plain_login(port, "member", "New-Cedar-Grove-2026!");
    assert_eq!(new_login.0, 200);
    let audit_changed: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.audit_events WHERE action = 'account.password.changed'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(audit_changed, 1);

    // 管理员重置他人口令：同样过新策略；成功后撤销目标全部会话。
    let weak_reset = session_post(
        port,
        &admin,
        "/api/platform/admin/accounts/member/password",
        &json!({ "password": "member-Reset-2026" }),
    );
    assert_eq!(weak_reset.status, 400, "{}", weak_reset.text());
    assert_eq!(weak_reset.code(), "auth.password-policy");
    let reset = session_post(
        port,
        &admin,
        "/api/platform/admin/accounts/member/password",
        &json!({ "password": "Birch-Reset-Pass-2026" }),
    );
    assert_eq!(reset.status, 200, "{}", reset.text());
    assert_eq!(
        session_get(port, &session1, "/api/auth/me").json()["authenticated"],
        false,
        "管理员重置口令应撤销目标全部会话"
    );

    // 既有管理员（password_policy_version=0）登录后强制改密：有限会话仅允许 me/password/totp setup-confirm/logout。
    client
        .execute(
            "UPDATE hivepost_platform.accounts SET password_policy_version = 0 WHERE username = $1",
            &[&ADMIN_USERNAME],
        )
        .await
        .unwrap();
    let (status, token_legacy, legacy_body) =
        support::auth::login_with_totp(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert_eq!(status, 200, "{legacy_body}");
    assert_eq!(legacy_body["passwordChangeRequired"], true);
    assert_eq!(legacy_body["redirectTo"], "/account?onboarding=password");
    let legacy = Session {
        cookie: format!("hivepost_session={token_legacy}"),
        csrf: legacy_body["csrfToken"].as_str().unwrap().to_string(),
    };
    // 受限会话可打开 `/account` 页面本身，但其他接口（含隐私导出）仍 403 auth.password-change-required。
    let legacy_account_page = http(
        port,
        "GET",
        "/account",
        &[("Cookie".to_string(), legacy.cookie.clone())],
        None,
    );
    assert_eq!(
        legacy_account_page.status,
        200,
        "{}",
        legacy_account_page.text()
    );
    assert!(legacy_account_page
        .text()
        .contains("data-app-view=\"account\""));
    assert!(legacy_account_page.text().contains("账号与安全"));
    let blocked_privacy = session_get(port, &legacy, "/api/account/privacy/export");
    assert_eq!(blocked_privacy.status, 403, "{}", blocked_privacy.text());
    assert_eq!(blocked_privacy.code(), "auth.password-change-required");
    let blocked_account_profile = session_get(port, &legacy, "/api/account/profile");
    assert_eq!(
        blocked_account_profile.status,
        403,
        "{}",
        blocked_account_profile.text()
    );
    assert_eq!(
        blocked_account_profile.code(),
        "auth.password-change-required"
    );
    let legacy_studio_page = http(
        port,
        "GET",
        "/studio",
        &[("Cookie".to_string(), legacy.cookie.clone())],
        None,
    );
    assert_eq!(
        legacy_studio_page.status,
        200,
        "{}",
        legacy_studio_page.text()
    );
    assert!(legacy_studio_page
        .text()
        .contains("data-studio-shell=\"true\""));
    let blocked_studio = session_get(port, &legacy, "/api/studio/content");
    assert_eq!(blocked_studio.status, 403, "{}", blocked_studio.text());
    assert_eq!(blocked_studio.code(), "auth.password-change-required");
    let blocked = session_get(port, &legacy, "/api/workspaces");
    assert_eq!(blocked.status, 403, "{}", blocked.text());
    assert_eq!(blocked.code(), "auth.password-change-required");
    let blocked_profile = session_get(port, &legacy, "/api/platform/admin/instance/profile");
    assert_eq!(blocked_profile.status, 403);
    assert_eq!(blocked_profile.code(), "auth.password-change-required");
    let me_legacy = session_get(port, &legacy, "/api/auth/me").json();
    assert_eq!(me_legacy["passwordChangeRequired"], true);
    assert_eq!(me_legacy["authenticated"], true);
    let weak_change = session_post(
        port,
        &legacy,
        "/api/auth/password",
        &json!({ "currentPassword": ADMIN_PASSWORD, "newPassword": "owner-New-Pass-2026!" }),
    );
    assert_eq!(weak_change.status, 400, "{}", weak_change.text());
    assert_eq!(weak_change.code(), "auth.password-policy");
    let forced_change = session_post(
        port,
        &legacy,
        "/api/auth/password",
        &json!({ "currentPassword": ADMIN_PASSWORD, "newPassword": ADMIN_PASSWORD_NEW }),
    );
    assert_eq!(forced_change.status, 200, "{}", forced_change.text());
    let unblocked = session_get(port, &legacy, "/api/workspaces");
    assert_eq!(unblocked.status, 200, "{}", unblocked.text());
    // 其他会话已撤销（setup 时的旧管理员会话），旧口令失效，新口令 + TOTP 可登录。
    assert_eq!(
        session_get(port, &admin, "/api/auth/me").json()["authenticated"],
        false
    );
    let old_admin_login = http(
        port,
        "POST",
        "/api/auth/login",
        &[],
        Some(
            json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD })
                .to_string()
                .as_bytes(),
        ),
    );
    assert_eq!(old_admin_login.status, 401);
    let (status, _, new_body) =
        support::auth::login_with_totp(port, ADMIN_USERNAME, ADMIN_PASSWORD_NEW);
    assert_eq!(status, 200, "{new_body}");
    assert_eq!(new_body["passwordChangeRequired"], false);

    // 日志与审计不含口令；TOTP 密钥仅以密文落库。
    let logs = fs::read_to_string(
        server
            .data_dir
            .parent()
            .unwrap()
            .join(format!("server-{port}.stdout.log")),
    )
    .unwrap_or_default()
        + &fs::read_to_string(
            server
                .data_dir
                .parent()
                .unwrap()
                .join(format!("server-{port}.stderr.log")),
        )
        .unwrap_or_default();
    for secret in [
        ADMIN_PASSWORD,
        ADMIN_PASSWORD_NEW,
        "Cedar-Grove-Pass-2026",
        "New-Cedar-Grove-2026!",
        "Birch-Reset-Pass-2026",
    ] {
        assert!(!logs.contains(secret), "日志泄露口令");
    }
    let audit_text: String = client
        .query_one(
            "SELECT COALESCE(string_agg(detail::text, ' '), '') FROM hivepost_platform.audit_events",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    for secret in [
        ADMIN_PASSWORD,
        ADMIN_PASSWORD_NEW,
        "Cedar-Grove-Pass-2026",
        "New-Cedar-Grove-2026!",
        "Birch-Reset-Pass-2026",
    ] {
        assert!(!audit_text.contains(secret), "审计泄露口令");
    }
}

// ───────────────────────── TOTP 全流程 / 恢复码 / 重放 / 挑战 / ops 重置 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_enrollment_challenge_replay_recovery_disable_and_ops_reset() {
    let Some(db) = test_database("s3d_auth_totp").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let server = spawn_server(&db, tmp.path(), free_port());
    let port = server.port;
    let setup = setup_admin(port, ADMIN_PASSWORD);
    assert_eq!(setup.status, 200, "{}", setup.text());
    let admin = session_from(&setup);
    support::auth::enroll_totp(
        port,
        ADMIN_USERNAME,
        ADMIN_PASSWORD,
        &admin.cookie,
        &admin.csrf,
    );

    // 第二个实例管理员：TOTP 为可选设置，未绑定时也能直接登录并使用受保护接口。
    let created = session_post(
        port,
        &admin,
        "/api/platform/admin/accounts",
        &json!({ "username": "admin2", "password": "Spruce-Bay-Pass-2026", "instanceAdmin": true }),
    );
    assert_eq!(created.status, 200, "{}", created.text());
    let (status, token2, body2) =
        support::auth::plain_login(port, "admin2", "Spruce-Bay-Pass-2026");
    assert_eq!(status, 200, "{body2}");
    assert!(body2.get("totpSetupRequired").is_none());
    assert_eq!(body2["redirectTo"], "/console");
    assert_eq!(body2["totpEnabled"], false);
    let admin2 = Session {
        cookie: format!("hivepost_session={token2}"),
        csrf: body2["csrfToken"].as_str().unwrap().to_string(),
    };
    let workspaces = session_get(port, &admin2, "/api/workspaces");
    assert_eq!(workspaces.status, 200, "{}", workspaces.text());
    let plugins = session_get(port, &admin2, "/api/platform/admin/plugins");
    assert_eq!(plugins.status, 200, "{}", plugins.text());
    let disable_before_enroll = session_post(
        port,
        &admin2,
        "/api/auth/totp/disable",
        &json!({ "password": "Spruce-Bay-Pass-2026", "code": "000000" }),
    );
    // 未启用 TOTP 时停用请求返回状态冲突（不再有强制绑定拦截）。
    assert_eq!(
        disable_before_enroll.status,
        409,
        "{}",
        disable_before_enroll.text()
    );
    assert_eq!(disable_before_enroll.code(), "auth.totp-state");

    // 绑定：setup → 一次性 secret/otpauthUri/recoveryCodes；错误确认码 401；正确确认 200；重复确认 409。
    let setup_totp = session_post(
        port,
        &admin2,
        "/api/auth/totp/setup",
        &json!({ "password": "Spruce-Bay-Pass-2026" }),
    );
    assert_eq!(setup_totp.status, 200, "{}", setup_totp.text());
    let totp_body = setup_totp.json();
    let secret = totp_body["secret"].as_str().unwrap().to_string();
    assert!(!secret.is_empty());
    assert!(totp_body["otpauthUri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/HivePost:admin2?secret="));
    let recovery_codes: Vec<String> = totp_body["recoveryCodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect();
    assert_eq!(recovery_codes.len(), 10);
    assert!(!setup_totp.text().contains("Spruce-Bay-Pass-2026"));
    let bad_confirm = session_post(
        port,
        &admin2,
        "/api/auth/totp/confirm",
        &json!({ "code": "000000" }),
    );
    assert_eq!(bad_confirm.status, 401, "{}", bad_confirm.text());
    assert_eq!(bad_confirm.code(), "auth.totp-invalid");
    let secret_bytes = base32_decode(&secret).unwrap();
    let confirm = session_post(
        port,
        &admin2,
        "/api/auth/totp/confirm",
        &json!({ "code": totp_code_at_step(&secret_bytes, totp_now_ms()) }),
    );
    assert_eq!(confirm.status, 200, "{}", confirm.text());
    assert_eq!(confirm.json()["totpEnabled"], true);
    let repeat_confirm = session_post(
        port,
        &admin2,
        "/api/auth/totp/confirm",
        &json!({ "code": "123456" }),
    );
    assert_eq!(repeat_confirm.status, 409, "{}", repeat_confirm.text());
    assert_eq!(repeat_confirm.code(), "auth.totp-state");
    // 管理员也可自助停用 TOTP（需口令 + 恢复码/验证码），停用后可重新绑定。
    let disable_ok = session_post(
        port,
        &admin2,
        "/api/auth/totp/disable",
        &json!({ "password": "Spruce-Bay-Pass-2026", "code": recovery_codes[9] }),
    );
    assert_eq!(disable_ok.status, 200, "{}", disable_ok.text());
    assert_eq!(disable_ok.json()["totpEnabled"], false);
    let (secret, recovery_codes) = support::auth::enroll_totp(
        port,
        "admin2",
        "Spruce-Bay-Pass-2026",
        &admin2.cookie,
        &admin2.csrf,
    );
    let secret_bytes = base32_decode(&secret).unwrap();
    let me2 = session_get(port, &admin2, "/api/auth/me").json();
    assert!(me2.get("totpSetupRequired").is_none());
    assert_eq!(me2["totpEnabled"], true);
    assert_eq!(session_get(port, &admin2, "/api/workspaces").status, 200);

    // 登录两段挑战：口令正确只返回 mfaRequired 不签发会话。
    let login1 = http(
        port,
        "POST",
        "/api/auth/login",
        &[],
        Some(
            json!({ "username": "admin2", "password": "Spruce-Bay-Pass-2026" })
                .to_string()
                .as_bytes(),
        ),
    );
    assert_eq!(login1.status, 200, "{}", login1.text());
    let challenge1 = login1.json();
    assert_eq!(challenge1["mfaRequired"], true);
    assert_eq!(challenge1["expiresInSec"], 300);
    assert!(challenge1["challengeId"].as_str().is_some());
    assert!(
        login1.header("set-cookie").is_none(),
        "MFA 挑战阶段不得签发会话"
    );
    let challenge1_id = challenge1["challengeId"].as_str().unwrap().to_string();

    // 错码 401 auth.totp-invalid（不泄露是否存在/是否恢复码）。
    let bad_code = post_json(
        port,
        "/api/auth/login/totp",
        &[],
        &json!({ "challengeId": challenge1_id, "code": "000000" }),
    );
    assert_eq!(bad_code.status, 401, "{}", bad_code.text());
    assert_eq!(bad_code.code(), "auth.totp-invalid");

    // 单调防重放：把 last_used_step 设为当前步，先用 future step(+1) 成功一次，再用同码重放被拒。
    let client = connect(db.app_url()).await;
    let current_step = totp_now_ms() as i64;
    client
        .execute(
            "UPDATE hivepost_platform.account_totp SET last_used_step = $1
             WHERE account_id = (SELECT id FROM hivepost_platform.accounts WHERE username = 'admin2')",
            &[&current_step],
        )
        .await
        .unwrap();
    let future_code = totp_code_at_step(&secret_bytes, (current_step + 1) as u64);
    let ok1 = post_json(
        port,
        "/api/auth/login/totp",
        &[],
        &json!({ "challengeId": challenge1_id, "code": future_code }),
    );
    assert_eq!(ok1.status, 200, "{}", ok1.text());
    let session_ok = session_from(&ok1);
    assert!(!session_ok.cookie.is_empty());
    // 同一挑战已消费 → 401 auth.totp-challenge。
    let consumed = post_json(
        port,
        "/api/auth/login/totp",
        &[],
        &json!({ "challengeId": challenge1_id, "code": recovery_codes[0] }),
    );
    assert_eq!(consumed.status, 401, "{}", consumed.text());
    assert_eq!(consumed.code(), "auth.totp-challenge");
    // 同一 TOTP 时间步码重放 → 401 auth.totp-invalid。
    let login2 = http(
        port,
        "POST",
        "/api/auth/login",
        &[],
        Some(
            json!({ "username": "admin2", "password": "Spruce-Bay-Pass-2026" })
                .to_string()
                .as_bytes(),
        ),
    );
    let challenge2_id = login2.json()["challengeId"].as_str().unwrap().to_string();
    let replay = post_json(
        port,
        "/api/auth/login/totp",
        &[],
        &json!({ "challengeId": challenge2_id, "code": future_code }),
    );
    assert_eq!(replay.status, 401, "{}", replay.text());
    assert_eq!(replay.code(), "auth.totp-invalid");
    // 恢复码一次性：使用 recovery_codes[0] 成功，再次使用同一恢复码失败。
    let recovery_login = post_json(
        port,
        "/api/auth/login/totp",
        &[],
        &json!({ "challengeId": challenge2_id, "code": recovery_codes[0] }),
    );
    assert_eq!(recovery_login.status, 200, "{}", recovery_login.text());
    let reused = {
        let login3 = http(
            port,
            "POST",
            "/api/auth/login",
            &[],
            Some(
                json!({ "username": "admin2", "password": "Spruce-Bay-Pass-2026" })
                    .to_string()
                    .as_bytes(),
            ),
        );
        let challenge3_id = login3.json()["challengeId"].as_str().unwrap().to_string();
        post_json(
            port,
            "/api/auth/login/totp",
            &[],
            &json!({ "challengeId": challenge3_id, "code": recovery_codes[0] }),
        )
    };
    assert_eq!(reused.status, 401, "{}", reused.text());
    assert_eq!(reused.code(), "auth.totp-invalid");
    let recovery_audit: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.audit_events WHERE action = 'account.totp.recovery-used'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(recovery_audit, 1);
    // 剩余恢复码数组已移除已用项（9 个）。
    let remaining: Value = client
        .query_one(
            "SELECT recovery_code_hashes FROM hivepost_platform.account_totp
             WHERE account_id = (SELECT id FROM hivepost_platform.accounts WHERE username = 'admin2')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(remaining.as_array().unwrap().len(), 9);

    // 挑战最多 5 次尝试：连续错码后第 6 次返回 auth.totp-challenge；随后口令登录因锁定 429。
    let login4 = http(
        port,
        "POST",
        "/api/auth/login",
        &[],
        Some(
            json!({ "username": "admin2", "password": "Spruce-Bay-Pass-2026" })
                .to_string()
                .as_bytes(),
        ),
    );
    let challenge4_id = login4.json()["challengeId"].as_str().unwrap().to_string();
    for attempt in 1..=5 {
        let resp = post_json(
            port,
            "/api/auth/login/totp",
            &[],
            &json!({ "challengeId": challenge4_id, "code": "000000" }),
        );
        assert_eq!(resp.status, 401, "attempt {attempt}: {}", resp.text());
    }
    let too_many = post_json(
        port,
        "/api/auth/login/totp",
        &[],
        &json!({ "challengeId": challenge4_id, "code": recovery_codes[1] }),
    );
    assert_eq!(too_many.status, 401, "{}", too_many.text());
    assert_eq!(too_many.code(), "auth.totp-challenge");
    let locked_login = http(
        port,
        "POST",
        "/api/auth/login",
        &[],
        Some(
            json!({ "username": "admin2", "password": "Spruce-Bay-Pass-2026" })
                .to_string()
                .as_bytes(),
        ),
    );
    assert_eq!(locked_login.status, 429, "{}", locked_login.text());
    assert_eq!(locked_login.code(), "auth.rate-limited");
    client
        .execute("DELETE FROM hivepost_platform.login_throttle", &[])
        .await
        .unwrap();

    // ops 本地重置：删除 TOTP 行、撤销全部会话、写 account.totp.reset 审计（actor=service），不改口令。
    let output = Command::new(env!("CARGO_BIN_EXE_hivepost-server-ops"))
        .args([
            "admin-reset-totp",
            "--username",
            "admin2",
            "--database-url",
            db.app_url(),
        ])
        .output()
        .expect("run ops admin-reset-totp");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let reset_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(reset_json["totpWasEnabled"], true);
    assert!(reset_json["sessionsRevoked"].as_u64().unwrap() >= 1);
    assert!(!stdout.contains("Spruce-Bay-Pass-2026"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Spruce-Bay-Pass-2026"));
    let row: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.account_totp
             WHERE account_id = (SELECT id FROM hivepost_platform.accounts WHERE username = 'admin2')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(row, 0);
    let reset_audit: (String, Option<String>, String) = {
        let row = client
            .query_one(
                "SELECT actor_type, actor_id, detail::text FROM hivepost_platform.audit_events
                 WHERE action = 'account.totp.reset' ORDER BY id DESC LIMIT 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(reset_audit.0, "service");
    assert!(reset_audit.1.is_none());
    assert!(!reset_audit.2.contains("Spruce-Bay-Pass-2026"));
    assert_eq!(
        session_get(port, &session_ok, "/api/auth/me").json()["authenticated"],
        false,
        "重置应撤销该账号全部会话"
    );
    let after_reset = support::auth::plain_login(port, "admin2", "Spruce-Bay-Pass-2026");
    assert_eq!(after_reset.0, 200, "{}", after_reset.2);
    assert!(after_reset.2["mfaRequired"].is_null());
    assert!(after_reset.2.get("totpSetupRequired").is_none());
    assert_eq!(after_reset.2["redirectTo"], "/console");

    // 普通账号可选 TOTP：绑定→登录挑战→停用（需口令+验证码）→恢复为口令直登。
    let worker_created = session_post(
        port,
        &admin,
        "/api/platform/admin/accounts",
        &json!({ "username": "worker", "password": "Cedar-Grove-Pass-2026", "instanceAdmin": false }),
    );
    assert_eq!(worker_created.status, 200, "{}", worker_created.text());
    let (status, worker_token, worker_body) =
        support::auth::plain_login(port, "worker", "Cedar-Grove-Pass-2026");
    assert_eq!(status, 200, "{worker_body}");
    let worker = Session {
        cookie: format!("hivepost_session={worker_token}"),
        csrf: worker_body["csrfToken"].as_str().unwrap().to_string(),
    };
    let worker_setup = session_post(
        port,
        &worker,
        "/api/auth/totp/setup",
        &json!({ "password": "Cedar-Grove-Pass-2026" }),
    );
    assert_eq!(worker_setup.status, 200, "{}", worker_setup.text());
    let worker_secret = worker_setup.json()["secret"].as_str().unwrap().to_string();
    let worker_codes: Vec<String> = worker_setup.json()["recoveryCodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect();
    let worker_secret_bytes = base32_decode(&worker_secret).unwrap();
    let worker_confirm = session_post(
        port,
        &worker,
        "/api/auth/totp/confirm",
        &json!({ "code": totp_code_at_step(&worker_secret_bytes, totp_now_ms()) }),
    );
    assert_eq!(worker_confirm.status, 200, "{}", worker_confirm.text());
    let worker_login = http(
        port,
        "POST",
        "/api/auth/login",
        &[],
        Some(
            json!({ "username": "worker", "password": "Cedar-Grove-Pass-2026" })
                .to_string()
                .as_bytes(),
        ),
    );
    assert_eq!(worker_login.json()["mfaRequired"], true);
    let worker_challenge = worker_login.json()["challengeId"]
        .as_str()
        .unwrap()
        .to_string();
    let worker_ok = post_json(
        port,
        "/api/auth/login/totp",
        &[],
        &json!({ "challengeId": worker_challenge, "code": worker_codes[0] }),
    );
    assert_eq!(worker_ok.status, 200, "{}", worker_ok.text());
    let worker_session = session_from(&worker_ok);
    let disable_wrong_pw = session_post(
        port,
        &worker_session,
        "/api/auth/totp/disable",
        &json!({ "password": "Wrong-Pass-2026!", "code": worker_codes[1] }),
    );
    assert_eq!(disable_wrong_pw.status, 401, "{}", disable_wrong_pw.text());
    assert_eq!(disable_wrong_pw.code(), "auth.invalid-credentials");
    let disable_wrong_code = session_post(
        port,
        &worker_session,
        "/api/auth/totp/disable",
        &json!({ "password": "Cedar-Grove-Pass-2026", "code": "000000" }),
    );
    assert_eq!(
        disable_wrong_code.status,
        401,
        "{}",
        disable_wrong_code.text()
    );
    assert_eq!(disable_wrong_code.code(), "auth.totp-invalid");
    let disabled = session_post(
        port,
        &worker_session,
        "/api/auth/totp/disable",
        &json!({ "password": "Cedar-Grove-Pass-2026", "code": worker_codes[1] }),
    );
    assert_eq!(disabled.status, 200, "{}", disabled.text());
    assert_eq!(disabled.json()["totpEnabled"], false);
    let worker_after = support::auth::plain_login(port, "worker", "Cedar-Grove-Pass-2026");
    assert_eq!(worker_after.0, 200);
    assert!(worker_after.2["mfaRequired"].is_null());
    assert_eq!(worker_after.2["totpEnabled"], false);

    // 秘密扫描：服务端日志不含 TOTP 密钥/恢复码/口令；DB 中密钥为密封密文。
    let logs = fs::read_to_string(
        server
            .data_dir
            .parent()
            .unwrap()
            .join(format!("server-{port}.stdout.log")),
    )
    .unwrap_or_default()
        + &fs::read_to_string(
            server
                .data_dir
                .parent()
                .unwrap()
                .join(format!("server-{port}.stderr.log")),
        )
        .unwrap_or_default();
    for secret_value in [
        secret.as_str(),
        recovery_codes[0].as_str(),
        worker_secret.as_str(),
        worker_codes[0].as_str(),
        "Spruce-Bay-Pass-2026",
        ADMIN_PASSWORD,
    ] {
        assert!(
            !logs.contains(secret_value),
            "服务端日志泄露 TOTP 秘密/口令"
        );
    }
    let db_totp: String = client
        .query_one(
            "SELECT COALESCE(string_agg(secret_ciphertext || secret_nonce || recovery_code_hashes::text, ''), '')
             FROM hivepost_platform.account_totp",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!db_totp.contains(&secret));
    assert!(!db_totp.contains(&recovery_codes[0]));
}

// ───────────────────────── PG 持久登录锁定：跨实例/重启/正确口令 429 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_login_throttle_shared_across_instances_persists_restart_and_locks_correct_password() {
    let Some(db) = test_database("s3d_auth_throttle").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let root_a = tmp.path().join("a");
    let root_b = tmp.path().join("b");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    let port_a = free_port();
    let mut server_a = spawn_server(&db, &root_a, port_a);
    let setup = setup_admin(port_a, ADMIN_PASSWORD);
    assert_eq!(setup.status, 200, "{}", setup.text());
    let admin = session_from(&setup);
    support::auth::enroll_totp(
        port_a,
        ADMIN_USERNAME,
        ADMIN_PASSWORD,
        &admin.cookie,
        &admin.csrf,
    );
    let created = session_post(
        port_a,
        &admin,
        "/api/platform/admin/accounts",
        &json!({ "username": "victim", "password": "Cedar-Grove-Pass-2026", "instanceAdmin": false }),
    );
    assert_eq!(created.status, 200, "{}", created.text());
    let port_b = free_port();
    let _server_b = spawn_server(&db, &root_b, port_b);

    let wrong_login = |port: u16| {
        http(
            port,
            "POST",
            "/api/auth/login",
            &[],
            Some(
                json!({ "username": "victim", "password": "Wrong-Pass-2026!" })
                    .to_string()
                    .as_bytes(),
            ),
        )
    };
    let good_login = |port: u16| {
        http(
            port,
            "POST",
            "/api/auth/login",
            &[],
            Some(
                json!({ "username": "victim", "password": "Cedar-Grove-Pass-2026" })
                    .to_string()
                    .as_bytes(),
            ),
        )
    };
    for attempt in 1..=5 {
        let resp = wrong_login(port_a);
        assert_eq!(resp.status, 401, "attempt {attempt}: {}", resp.text());
        assert_eq!(resp.code(), "auth.invalid-credentials");
    }
    // 锁定期内正确口令也 429。
    let locked_a = good_login(port_a);
    assert_eq!(locked_a.status, 429, "{}", locked_a.text());
    assert_eq!(locked_a.code(), "auth.rate-limited");
    assert_eq!(locked_a.json()["retryable"], true);
    // 另一实例共享同一 PG 锁定桶（按规范化用户名 + 来源哈希；不存明文）。
    let locked_b = good_login(port_b);
    assert_eq!(locked_b.status, 429, "{}", locked_b.text());
    assert_eq!(locked_b.code(), "auth.rate-limited");
    let client = connect(db.app_url()).await;
    let rows = client
        .query(
            "SELECT bucket_key, failures, lock_round, (locked_until > now()) AS locked
             FROM hivepost_platform.login_throttle",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let bucket_key: String = rows[0].get(0);
    assert_eq!(bucket_key.len(), 64);
    assert!(bucket_key.chars().all(|ch| ch.is_ascii_hexdigit()));
    assert!(!bucket_key.contains("victim"));
    assert!(!bucket_key.contains("127.0.0.1"));
    assert_eq!(rows[0].get::<_, i32>(1), 0);
    assert_eq!(rows[0].get::<_, i32>(2), 1);
    assert!(rows[0].get::<_, bool>(3));
    // 重启实例 A 后锁定仍保留（PG 持久）。
    drop(server_a);
    server_a = spawn_server(&db, &root_a, free_port());
    let locked_restart = good_login(server_a.port);
    assert_eq!(locked_restart.status, 429, "{}", locked_restart.text());

    // 锁定到期（桶保留，lock_round=1）：再 5 次失败触发指数翻倍（约 60s，上限 15min）。
    client
        .execute(
            "UPDATE hivepost_platform.login_throttle SET locked_until = now() - interval '1 second'",
            &[],
        )
        .await
        .unwrap();
    for _ in 0..5 {
        let resp = wrong_login(server_a.port);
        assert_eq!(resp.status, 401);
    }
    let second_lock = good_login(server_a.port);
    assert_eq!(second_lock.status, 429, "{}", second_lock.text());
    let lock_secs: i64 = client
        .query_one(
            "SELECT GREATEST(0, CEIL(EXTRACT(EPOCH FROM (locked_until - now()))))::bigint
             FROM hivepost_platform.login_throttle",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        (50..=65).contains(&lock_secs),
        "第二次锁定应约为 60s（指数翻倍），实际 {lock_secs}s"
    );
    // 锁定到期后正确口令成功并清除桶。
    client
        .execute(
            "UPDATE hivepost_platform.login_throttle SET locked_until = now() - interval '1 second'",
            &[],
        )
        .await
        .unwrap();
    let ok_login = good_login(server_a.port);
    assert_eq!(ok_login.status, 200, "{}", ok_login.text());
    let remaining: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.login_throttle",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(remaining, 0, "成功登录应清除锁定桶");
}
