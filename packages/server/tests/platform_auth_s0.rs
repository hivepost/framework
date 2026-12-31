mod support;

use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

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
            eprintln!("跳过 {test_name}：未配置 PostgreSQL 测试环境（HIVEPOST_TEST_ADMIN_DATABASE_URL / HIVEPOST_TEST_PG_BIN）");
            None
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    }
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
    stdout_log: PathBuf,
}

impl SpawnedServer {
    fn finish(self) -> (PathBuf, String) {
        let stdout_log = self.stdout_log.clone();
        drop(self.guard);
        let logs = fs::read_to_string(&stdout_log).unwrap_or_default();
        (stdout_log, logs)
    }
}

fn spawn_server(
    data_dir: &Path,
    host: &str,
    envs: &[(&str, &str)],
    capture_logs: bool,
) -> SpawnedServer {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let stdout_log = data_dir.with_extension("stdout");
    let stderr_log = data_dir.with_extension("stderr");
    let mut command = Command::new(env!("CARGO_BIN_EXE_hivepost-server"));
    command
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--plugins-dir")
        .arg(seed_sources())
        .arg("--host")
        .arg(host)
        .arg("--port")
        .arg(port.to_string())
        .env_remove("HIVEPOST_DATABASE_URL")
        .env_remove("HIVEPOST_LOG_LEVEL")
        .env_remove("HIVEPOST_ADMIN_PATH")
        .env_remove("HIVEPOST_SETUP_TOKEN")
        .env_remove("HIVEPOST_COOKIE_SECURE")
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_SYNC_RELAY")
        .env_remove("HIVEPOST_WEB_ASSETS_DIR");
    for (key, value) in envs {
        command.env(key, value);
    }
    if capture_logs {
        command
            .stdout(Stdio::from(fs::File::create(&stdout_log).unwrap()))
            .stderr(Stdio::from(fs::File::create(&stderr_log).unwrap()));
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
        stdout_log,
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

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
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

fn header_value(head: &str, name: &str) -> Option<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    head.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        lower.strip_prefix(&prefix).and_then(|_| {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_string())
        })
    })
}

fn extract_session_cookie(head: &str) -> String {
    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("set-cookie:") {
            let value = line
                .split_once(':')
                .map(|(_, value)| value)
                .unwrap_or("")
                .trim();
            let pair = value.split(';').next().unwrap_or("").trim();
            if let Some(token) = pair.strip_prefix("hivepost_session=") {
                if !token.is_empty() {
                    return pair.to_string();
                }
            }
        }
    }
    panic!("响应头没有会话 Cookie：{head}");
}

fn setup_owner(port: u16, username: &str, password: &str) -> (String, String, Value) {
    let (status, head, body) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[],
        Some(&format!(
            r#"{{"username":"{username}","password":"{password}"}}"#
        )),
    );
    assert_eq!(status, 200, "setup: {body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    let csrf = value["csrfToken"].as_str().unwrap().to_string();
    let cookie = extract_session_cookie(&head);
    support::auth::enroll_totp(port, username, password, &cookie, &csrf);
    (cookie, csrf, value)
}

fn login_user(port: u16, username: &str, password: &str) -> (u16, String, Option<String>, Value) {
    let (status, token, parsed) = support::auth::login_with_totp(port, username, password);
    let cookie = if status == 200 && !token.is_empty() {
        Some(format!("hivepost_session={token}"))
    } else {
        None
    };
    (status, parsed.to_string(), cookie, parsed)
}

fn auth_post(port: u16, cookie: &str, csrf: &str, path: &str, body: &str) -> (u16, String) {
    let (status, _head, body) = http_request(
        port,
        "POST",
        path,
        &[("Cookie", cookie), ("X-Hivepost-CSRF", csrf)],
        Some(body),
    );
    (status, body)
}

async fn db_connect(url: &str) -> tokio_postgres::Client {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn platform_setup_login_rotation_logout_and_restart_persistence() {
    let Some(db) = test_database("platform_setup_login_rotation").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let server = spawn_server(
        &data_dir,
        "127.0.0.1",
        &[
            ("HIVEPOST_DATABASE_URL", db.app_url()),
            ("HIVEPOST_COOKIE_SECURE", "1"),
        ],
        false,
    );
    let port = server.port;

    // 公开登录页与未初始化状态：无默认账号、无 devAccount。
    let (status, _head, body) = http_request(port, "GET", "/login", &[], None);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("auth-form"));
    assert!(body.contains("用户名"));
    assert!(body.contains("密码"));
    let (status, _head, body) = http_request(port, "GET", "/api/auth/me", &[], None);
    assert_eq!(status, 200, "{body}");
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["authRequired"], true);
    assert_eq!(me["setupRequired"], true);
    assert_eq!(me["authenticated"], false);
    assert!(
        me.get("devAccount").is_none(),
        "平台模式不得出现 devAccount"
    );

    // 未登录访问控制台页跳转 /login?next=…；后台 API 401；旧 /admin 与 /app 已移除。
    let (status, head, _body) = http_request(port, "GET", "/console", &[], None);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_value(&head, "location").as_deref(),
        Some("/login?next=%2Fconsole")
    );
    for removed in ["/admin", "/app", "/app/"] {
        let (status, _head, _body) = http_request(port, "GET", removed, &[], None);
        assert_eq!(status, 404, "{removed} 应已清理");
    }
    let (status, _head, body) =
        http_request(port, "GET", "/api/platform/admin/accounts", &[], None);
    assert_eq!(status, 401, "{body}");
    assert!(body.contains("auth.required"));

    // 弱口令被拒；正常初始化成功并显式授予实例管理员 + 默认工作区 Owner。
    let (status, _head, body) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[],
        Some(r#"{"username":"owner","password":"short"}"#),
    );
    assert_eq!(status, 400, "{body}");
    let (status, head, body) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[],
        Some(r#"{"username":"owner","password":"Maple-Vault-Pass-2026"}"#),
    );
    assert_eq!(status, 200, "{body}");
    let set_cookie = header_value(&head, "set-cookie").unwrap();
    for attr in [
        "HttpOnly",
        "SameSite=Strict",
        "Secure",
        "Path=/",
        "Max-Age=43200",
    ] {
        assert!(
            set_cookie.contains(attr),
            "Cookie 缺少 {attr}: {set_cookie}"
        );
    }
    assert!(!set_cookie.to_ascii_lowercase().contains("domain="));
    let cookie = extract_session_cookie(&head);
    let created: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(created["authenticated"], true);
    assert_eq!(created["user"]["username"], "owner");
    assert_eq!(created["user"]["instanceAdmin"], true);
    assert_eq!(created["user"]["workspaceRole"], "workspace_owner");
    let default_ws = created["user"]["workspaceId"]
        .as_str()
        .expect("默认工作区 id")
        .to_string();
    assert!(default_ws.starts_with("ws_"), "{default_ws}");
    assert_ne!(
        default_ws, "ws_default",
        "新安装不再创建 legacy_seed ws_default"
    );
    assert_eq!(created["redirectTo"], "/console");
    assert_eq!(created["installProfile"], "personal");
    assert_eq!(created["defaultWorkspaceId"], default_ws);
    assert_eq!(created["agentWorkbench"]["selected"], true);
    let raw_token = cookie
        .strip_prefix("hivepost_session=")
        .unwrap()
        .to_string();
    let csrf = created["csrfToken"].as_str().unwrap().to_string();
    let (totp_secret, totp_codes) =
        support::auth::enroll_totp(port, "owner", "Maple-Vault-Pass-2026", &cookie, &csrf);

    // 重复初始化被拒。
    let (status, _head, body) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[],
        Some(r#"{"username":"other","password":"Tundra-River-Pass-2026"}"#),
    );
    assert_eq!(status, 409, "{body}");

    // 数据库持久化：口令哈希非明文、会话 token 哈希非明文、默认工作区/角色/审计存在。
    let client = db_connect(db.app_url()).await;
    let row = client
        .query_one(
            "SELECT password_hash FROM hivepost_platform.accounts WHERE username = 'owner'",
            &[],
        )
        .await
        .unwrap();
    let password_hash: String = row.get(0);
    assert!(password_hash.starts_with("argon2id$"));
    assert!(!password_hash.contains("Maple-Vault-Pass-2026"));
    let row = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.sessions WHERE token_hash = $1 AND csrf_token = $2",
            &[&raw_token, &csrf],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 0, "PG 不得保存明文会话令牌");
    let session_count: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.sessions s
             JOIN hivepost_platform.accounts a ON a.id = s.account_id
             WHERE a.username = 'owner' AND s.workspace_id = $1 AND s.revoked_at IS NULL",
            &[&default_ws],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(session_count, 1);
    let membership: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspace_memberships wm
             JOIN hivepost_platform.accounts a ON a.id = wm.account_id
             WHERE a.username = 'owner' AND wm.workspace_id = $1 AND wm.role_id = 'workspace_owner'",
            &[&default_ws],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(membership, 1);
    let shell: (String, i64, i64, String) = {
        let row = client
            .query_one(
                "SELECT vault_mode, key_epoch, directory_version, rotation_state
                 FROM hivepost_platform.workspaces WHERE id = $1",
                &[&default_ws],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2), row.get(3))
    };
    assert_eq!(shell, ("ordinary".to_string(), 0, 0, "steady".to_string()));
    let legacy_count: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspaces WHERE id = 'ws_default' OR vault_mode = 'legacy_seed'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(legacy_count, 0, "新安装不得创建 legacy_seed 工作区");
    let settings: (String, bool) = {
        let row = client
            .query_one(
                "SELECT install_profile, agent_workbench_selected FROM hivepost_platform.instance_settings WHERE id = 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(settings, ("personal".to_string(), true));
    let setup_audit: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.audit_events WHERE action = 'platform.setup' AND outcome = 'success'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(setup_audit >= 1);
    drop(client);

    // 重启后会话仍有效（PG 持久化），且已初始化状态保持。
    drop(server);
    let server = spawn_server(
        &data_dir,
        "127.0.0.1",
        &[
            ("HIVEPOST_DATABASE_URL", db.app_url()),
            ("HIVEPOST_COOKIE_SECURE", "1"),
        ],
        false,
    );
    let port = server.port;
    let (status, _head, body) =
        http_request(port, "GET", "/api/auth/me", &[("Cookie", &cookie)], None);
    assert_eq!(status, 200, "{body}");
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["authenticated"], true);
    assert_eq!(me["setupRequired"], false);
    assert_eq!(me["user"]["username"], "owner");
    assert_eq!(me["installProfile"], "personal");
    assert_eq!(me["defaultWorkspaceId"], default_ws);
    assert_eq!(me["passwordChangeRequired"], false);
    assert!(me.get("totpSetupRequired").is_none());
    assert_eq!(me["totpEnabled"], true);
    assert!(me.get("devAccount").is_none());

    // 错口令与不存在账号响应一致（不枚举用户）。
    let wrong_pw = http_request(
        port,
        "POST",
        "/api/auth/login",
        &[],
        Some(r#"{"username":"owner","password":"wrong-password-123"}"#),
    );
    let unknown = http_request(
        port,
        "POST",
        "/api/auth/login",
        &[],
        Some(r#"{"username":"no-such-user","password":"wrong-password-123"}"#),
    );
    assert_eq!(wrong_pw.0, 401, "{}", wrong_pw.2);
    assert_eq!(unknown.0, 401, "{}", unknown.2);
    let wrong_json: Value = serde_json::from_str(&wrong_pw.2).unwrap();
    let unknown_json: Value = serde_json::from_str(&unknown.2).unwrap();
    assert_eq!(wrong_json["code"], "auth.invalid-credentials");
    assert_eq!(unknown_json["code"], "auth.invalid-credentials");
    assert_eq!(wrong_json["error"], unknown_json["error"]);

    // 已登录状态下再次登录：先返回 MFA 挑战（不签发会话），完成 TOTP 后会话轮换、旧 Cookie 立即失效。
    let (status, head, body) = http_request(
        port,
        "POST",
        "/api/auth/login",
        &[("Cookie", &cookie)],
        Some(r#"{"username":"owner","password":"Maple-Vault-Pass-2026"}"#),
    );
    assert_eq!(status, 200, "{body}");
    let challenge: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(challenge["mfaRequired"], true);
    assert!(challenge["challengeId"].as_str().is_some());
    assert!(
        !head.to_ascii_lowercase().contains("set-cookie"),
        "MFA 挑战阶段不得签发会话"
    );
    support::auth::register_totp(port, "owner", &totp_secret, &totp_codes);
    let (status, token, _body) = support::auth::login_with_totp_presenting(
        port,
        "owner",
        "Maple-Vault-Pass-2026",
        Some(&cookie),
    );
    assert_eq!(status, 200);
    assert!(!token.is_empty());
    let new_cookie = format!("hivepost_session={token}");
    assert_ne!(new_cookie, cookie, "登录后必须轮换会话");
    let (status, _head, body) =
        http_request(port, "GET", "/api/auth/me", &[("Cookie", &cookie)], None);
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["authenticated"],
        false
    );
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/auth/me",
        &[("Cookie", &new_cookie)],
        None,
    );
    assert_eq!(status, 200);
    let me: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(me["authenticated"], true);
    let new_csrf = me["csrfToken"].as_str().unwrap().to_string();

    // 登出缺/错 CSRF 被拒且会话仍有效；带正确 CSRF 后会话失效。
    let (status, body) = auth_post(port, &new_cookie, "wrong-csrf", "/api/auth/logout", "{}");
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("auth.csrf"));
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/auth/me",
        &[("Cookie", &new_cookie)],
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["authenticated"],
        true
    );
    let (status, body) = auth_post(port, &new_cookie, &new_csrf, "/api/auth/logout", "{}");
    assert_eq!(status, 200, "{body}");
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/auth/me",
        &[("Cookie", &new_cookie)],
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["authenticated"],
        false
    );

    // 过期会话失效（直接推进数据库过期时间）。
    let (status, token, body) =
        support::auth::login_with_totp(port, "owner", "Maple-Vault-Pass-2026");
    assert_eq!(status, 200, "{body}");
    assert!(!token.is_empty(), "TOTP 挑战后应签发会话");
    let expiry_cookie = format!("hivepost_session={token}");
    let client = db_connect(db.app_url()).await;
    client
        .batch_execute(
            "UPDATE hivepost_platform.sessions
             SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 minute'
             WHERE revoked_at IS NULL",
        )
        .await
        .unwrap();
    drop(client);
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/auth/me",
        &[("Cookie", &expiry_cookie)],
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["authenticated"],
        false
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn platform_admin_path_roles_csrf_origin_host_and_content_type() {
    let Some(db) = test_database("platform_admin_path_roles").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let admin_path = "/console";
    let server = spawn_server(
        &data_dir,
        "127.0.0.1",
        &[("HIVEPOST_DATABASE_URL", db.app_url())],
        false,
    );
    let port = server.port;

    // 旧 /admin 与 /app 已移除（404）；未登录访问 /console 跳转 /login?next=…。
    for removed in ["/admin", "/app"] {
        let (status, _head, _body) = http_request(port, "GET", removed, &[], None);
        assert_eq!(status, 404, "{removed} 应已清理");
    }
    let (status, head, _body) = http_request(port, "GET", admin_path, &[], None);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_value(&head, "location").as_deref(),
        Some("/login?next=%2Fconsole")
    );
    let (cookie, csrf, created) = setup_owner(port, "owner", "Maple-Vault-Pass-2026");
    assert_eq!(created["redirectTo"], "/console");
    let (status, _head, body) = http_request(port, "GET", admin_path, &[("Cookie", &cookie)], None);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("控制台"));
    let (status, _head, _body) = http_request(port, "GET", "/admin", &[("Cookie", &cookie)], None);
    assert_eq!(status, 404, "旧 /admin 必须 404");

    // 管理员可列出与创建账号；普通账号无实例管理员权限。
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/platform/admin/accounts",
        &[("Cookie", &cookie)],
        None,
    );
    assert_eq!(status, 200, "{body}");
    let accounts: Value = serde_json::from_str(&body).unwrap();
    assert!(accounts["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["username"] == "owner" && a["instanceAdmin"] == true));

    let (status, body) = auth_post(
        port,
        &cookie,
        &csrf,
        "/api/platform/admin/accounts",
        r#"{"username":"member1","password":"Cedar-Grove-Pass-2026"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let created_member: Value = serde_json::from_str(&body).unwrap();
    assert!(created_member["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["username"] == "member1" && a["instanceAdmin"] == false));

    // CSRF：缺/错 403 且不创建账号。
    let (status, _head, body) = http_request(
        port,
        "POST",
        "/api/platform/admin/accounts",
        &[("Cookie", &cookie)],
        Some(r#"{"username":"csrf-missing","password":"Tundra-Csrf-Pass-2026"}"#),
    );
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("auth.csrf"));
    let (status, body) = auth_post(
        port,
        &cookie,
        "wrong-csrf",
        "/api/platform/admin/accounts",
        r#"{"username":"csrf-wrong","password":"Tundra-Wrong-Pass-2026"}"#,
    );
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("auth.csrf"));

    // 非法 Origin / Host 拒绝；非 JSON 写请求拒绝。
    let (status, _head, body) = http_request(
        port,
        "POST",
        "/api/platform/admin/accounts",
        &[
            ("Cookie", &cookie),
            ("X-Hivepost-CSRF", &csrf),
            ("Origin", "http://evil.example"),
        ],
        Some(r#"{"username":"bad-origin","password":"Tundra-Origin-Pass-2026"}"#),
    );
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("auth.origin"));
    let (status, _head, body) =
        http_request(port, "GET", "/login", &[("Host", "evil.example")], None);
    assert_eq!(status, 403, "{body}");
    let (status, _head, body) = http_request(
        port,
        "POST",
        "/api/platform/admin/accounts",
        &[
            ("Cookie", &cookie),
            ("X-Hivepost-CSRF", &csrf),
            ("Content-Type", "text/plain"),
        ],
        Some(r#"{"username":"bad-ct","password":"Tundra-Content-Pass-2026"}"#),
    );
    assert_eq!(status, 415, "{body}");
    assert!(body.contains("auth.content-type"));

    // 未成功创建任何负向请求的账号。
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/platform/admin/accounts",
        &[("Cookie", &cookie)],
        None,
    );
    assert_eq!(status, 200);
    let accounts: Value = serde_json::from_str(&body).unwrap();
    for forbidden in ["csrf-missing", "csrf-wrong", "bad-origin", "bad-ct"] {
        assert!(
            !accounts["accounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["username"] == forbidden),
            "负向请求创建了账号：{forbidden}"
        );
    }

    // 普通用户登录：可进首页，但不能进后台页/后台 API（403）；管理员路径旧地址仍 404。
    let (status, body, member_cookie, _parsed) =
        login_user(port, "member1", "Cedar-Grove-Pass-2026");
    assert_eq!(status, 200, "{body}");
    let member_cookie = member_cookie.unwrap();
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/workspace",
        &[("Cookie", &member_cookie)],
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("HivePost 工作区"));
    let (status, _head, body) = http_request(port, "GET", "/", &[], None);
    assert_eq!(status, 200, "公开首页无需登录：{body}");
    let (status, head, _body) =
        http_request(port, "GET", admin_path, &[("Cookie", &member_cookie)], None);
    assert_eq!(status, 302, "普通成员访问 /console 应回到个人空间");
    assert_eq!(
        header_value(&head, "location").as_deref(),
        Some("/space/member1")
    );
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/platform/admin/accounts",
        &[("Cookie", &member_cookie)],
        None,
    );
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("auth.forbidden"));
    let (status, _head, body) = http_request(
        port,
        "POST",
        "/api/platform/admin/accounts",
        &[("Cookie", &member_cookie)],
        Some(r#"{"username":"nope","password":"Tundra-Nope-Pass-2026"}"#),
    );
    assert_eq!(status, 403, "{body}");
    assert!(
        body.contains("auth.csrf"),
        "普通用户写请求仍应先过 CSRF 校验"
    );
    let (status, _head, _body) =
        http_request(port, "GET", "/admin", &[("Cookie", &member_cookie)], None);
    assert_eq!(status, 404);

    // 审计记录存在且不含口令。
    let client = db_connect(db.app_url()).await;
    let audit_rows = client
        .query(
            "SELECT action, detail::text FROM hivepost_platform.audit_events ORDER BY id ASC",
            &[],
        )
        .await
        .unwrap();
    let actions: Vec<String> = audit_rows.iter().map(|row| row.get(0)).collect();
    assert!(actions.iter().any(|a| a == "account.created"));
    assert!(actions.iter().any(|a| a == "auth.login.success"));
    for row in &audit_rows {
        let detail: String = row.get(1);
        assert!(
            !detail.contains("Maple-Vault-Pass-2026"),
            "审计泄露口令：{detail}"
        );
        assert!(
            !detail.contains("Cedar-Grove-Pass-2026"),
            "审计泄露口令：{detail}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn platform_last_admin_disable_and_password_reset_revoke_sessions() {
    let Some(db) = test_database("platform_last_admin").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let server = spawn_server(
        &data_dir,
        "127.0.0.1",
        &[("HIVEPOST_DATABASE_URL", db.app_url())],
        false,
    );
    let port = server.port;
    let (owner_cookie, owner_csrf, _) = setup_owner(port, "owner", "Maple-Vault-Pass-2026");

    // 自禁用 / 删除自己被拒。
    let (status, body) = auth_post(
        port,
        &owner_cookie,
        &owner_csrf,
        "/api/platform/admin/accounts/owner/disabled",
        r#"{"disabled":true}"#,
    );
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("auth.self-action"));
    let (status, body) = auth_post(
        port,
        &owner_cookie,
        &owner_csrf,
        "/api/platform/admin/accounts/owner/delete",
        "{}",
    );
    assert_eq!(status, 400, "{body}");

    // 最后一个实例管理员不能被降权。
    let (status, body) = auth_post(
        port,
        &owner_cookie,
        &owner_csrf,
        "/api/platform/admin/accounts/owner/instance-admin",
        r#"{"instanceAdmin":false}"#,
    );
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("auth.last-admin"));

    // 创建第二个实例管理员与普通用户。
    for body in [
        r#"{"username":"admin2","password":"Spruce-Bay-Pass-2026","instanceAdmin":true,"workspaceRole":"workspace_owner"}"#,
        r#"{"username":"member1","password":"Cedar-Grove-Pass-2026"}"#,
        r#"{"username":"member2","password":"Birch-Field-Pass-2026"}"#,
    ] {
        let (status, response) = auth_post(
            port,
            &owner_cookie,
            &owner_csrf,
            "/api/platform/admin/accounts",
            body,
        );
        assert_eq!(status, 200, "{response}");
    }
    let (status, body, admin2_cookie, _) = login_user(port, "admin2", "Spruce-Bay-Pass-2026");
    assert_eq!(status, 200, "{body}");
    let admin2_cookie = admin2_cookie.unwrap();
    support::auth::enroll_totp(
        port,
        "admin2",
        "Spruce-Bay-Pass-2026",
        &admin2_cookie,
        &csrf_from_me(port, &admin2_cookie),
    );

    // 有第二个管理员后，允许把 owner 降权；降权后其会话立即失去后台权限（能力不继承/不缓存）。
    let (status, body) = auth_post(
        port,
        &admin2_cookie,
        &csrf_from_me(port, &admin2_cookie),
        "/api/platform/admin/accounts/owner/instance-admin",
        r#"{"instanceAdmin":false}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (status, head, _body) =
        http_request(port, "GET", "/console", &[("Cookie", &owner_cookie)], None);
    assert_eq!(status, 302, "降权后的会话立即失去控制台入口");
    assert_eq!(
        header_value(&head, "location").as_deref(),
        Some("/space/owner")
    );

    // admin2 现在是最后一个实例管理员：不能被降权。
    let admin2_csrf = csrf_from_me(port, &admin2_cookie);
    let (status, body) = auth_post(
        port,
        &admin2_cookie,
        &admin2_csrf,
        "/api/platform/admin/accounts/admin2/instance-admin",
        r#"{"instanceAdmin":false}"#,
    );
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("auth.last-admin"));

    // 禁用账号立即撤销其会话。
    let (status, body, member_cookie, _) = login_user(port, "member1", "Cedar-Grove-Pass-2026");
    assert_eq!(status, 200, "{body}");
    let member_cookie = member_cookie.unwrap();
    let (status, body) = auth_post(
        port,
        &admin2_cookie,
        &admin2_csrf,
        "/api/platform/admin/accounts/member1/disabled",
        r#"{"disabled":true}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/auth/me",
        &[("Cookie", &member_cookie)],
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["authenticated"],
        false
    );
    let (status, _head, _body) = http_request(
        port,
        "GET",
        "/workspace",
        &[("Cookie", &member_cookie)],
        None,
    );
    assert_eq!(status, 302);

    // 口令重置立即撤销旧会话并使旧口令失效。
    let (status, body, member2_cookie, _) = login_user(port, "member2", "Birch-Field-Pass-2026");
    assert_eq!(status, 200, "{body}");
    let member2_cookie = member2_cookie.unwrap();
    let (status, body) = auth_post(
        port,
        &admin2_cookie,
        &admin2_csrf,
        "/api/platform/admin/accounts/member2/password",
        r#"{"password":"New-Temp-Pass-2026!"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/api/auth/me",
        &[("Cookie", &member2_cookie)],
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["authenticated"],
        false
    );
    let (status, _body, _cookie, _) = login_user(port, "member2", "Birch-Field-Pass-2026");
    assert_eq!(status, 401);
    let (status, _body, new_cookie, _) = login_user(port, "member2", "New-Temp-Pass-2026!");
    assert_eq!(status, 200);
    assert!(new_cookie.is_some());
}

fn csrf_from_me(port: u16, cookie: &str) -> String {
    let (status, _head, body) =
        http_request(port, "GET", "/api/auth/me", &[("Cookie", cookie)], None);
    assert_eq!(status, 200, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()["csrfToken"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn platform_login_rate_limit_blocks_even_correct_password() {
    let Some(db) = test_database("platform_login_rate_limit").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let server = spawn_server(
        &data_dir,
        "127.0.0.1",
        &[("HIVEPOST_DATABASE_URL", db.app_url())],
        false,
    );
    let port = server.port;
    let _ = setup_owner(port, "owner", "Maple-Vault-Pass-2026");

    for _ in 0..5 {
        let (status, body, _, parsed) = login_user(port, "owner", "definitely-wrong");
        assert_eq!(status, 401, "{body}");
        assert_eq!(parsed["code"], "auth.invalid-credentials");
    }
    let (status, body, cookie, parsed) = login_user(port, "owner", "Maple-Vault-Pass-2026");
    assert_eq!(status, 429, "锁定期内正确口令也必须 429：{body}");
    assert_eq!(parsed["code"], "auth.rate-limited");
    assert!(parsed["error"].as_str().unwrap().contains("秒后重试"));
    assert!(cookie.is_none());

    // 其他用户名（同一来源）未被锁定：普通 401，不暴露用户存在性。
    let (status, _body, _, parsed) = login_user(port, "another-user", "Tundra-Pass-2026!");
    assert_eq!(status, 401);
    assert_eq!(parsed["code"], "auth.invalid-credentials");

    // 失败写审计且不含口令。
    let client = db_connect(db.app_url()).await;
    let failed: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.audit_events WHERE action = 'auth.login.failure' AND outcome = 'failure'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(failed >= 5);
    let leaked: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.audit_events WHERE detail::text LIKE '%definitely-wrong%' OR detail::text LIKE '%Maple-Vault-Pass-2026%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(leaked, 0, "审计事件不得包含口令");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn platform_setup_token_required_for_non_loopback_bind() {
    let Some(db) = test_database("platform_setup_token").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");

    // 非回环绑定未配置令牌：即使本机回环连接也拒绝初始化。
    let server = spawn_server(
        &data_dir,
        "0.0.0.0",
        &[("HIVEPOST_DATABASE_URL", db.app_url())],
        false,
    );
    let port = server.port;
    let (status, _head, body) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[],
        Some(r#"{"username":"owner","password":"Maple-Vault-Pass-2026"}"#),
    );
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("auth.setup-forbidden"));
    drop(server);

    // 配置一次性令牌：缺/错令牌拒绝；正确令牌成功；重复初始化冲突。
    let token = "setup-token-0123456789abcdef";
    let server = spawn_server(
        &data_dir,
        "0.0.0.0",
        &[
            ("HIVEPOST_DATABASE_URL", db.app_url()),
            ("HIVEPOST_SETUP_TOKEN", token),
        ],
        false,
    );
    let port = server.port;
    let body = r#"{"username":"owner","password":"Maple-Vault-Pass-2026"}"#;
    let (status, _head, response) = http_request(port, "POST", "/api/auth/setup", &[], Some(body));
    assert_eq!(status, 403, "{response}");
    let (status, _head, response) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[("X-Hivepost-Setup-Token", "wrong-token")],
        Some(body),
    );
    assert_eq!(status, 403, "{response}");
    let (status, head, response) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[("X-Hivepost-Setup-Token", token)],
        Some(body),
    );
    assert_eq!(status, 200, "{response}");
    let cookie = extract_session_cookie(&head);
    let (status, _head, response) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[("X-Hivepost-Setup-Token", token)],
        Some(r#"{"username":"second","password":"Larch-Bay-Pass-2026"}"#),
    );
    assert_eq!(status, 409, "{response}");
    drop(server);

    // 清除令牌并重启：会话仍有效（PG），初始化不可复用。
    let server = spawn_server(
        &data_dir,
        "0.0.0.0",
        &[("HIVEPOST_DATABASE_URL", db.app_url())],
        false,
    );
    let port = server.port;
    let (status, _head, response) = http_request(
        port,
        "POST",
        "/api/auth/setup",
        &[],
        Some(r#"{"username":"third","password":"Alder-Bay-Pass-2026"}"#),
    );
    assert!(status == 403 || status == 409, "{response}");
    let (status, _head, body) =
        http_request(port, "GET", "/api/auth/me", &[("Cookie", &cookie)], None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["authenticated"],
        true
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn platform_logs_include_actor_workspace_and_redact_secrets() {
    let Some(db) = test_database("platform_logs").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let server = spawn_server(
        &data_dir,
        "127.0.0.1",
        &[
            ("HIVEPOST_DATABASE_URL", db.app_url()),
            ("HIVEPOST_LOG_LEVEL", "info"),
        ],
        true,
    );
    let port = server.port;
    let (cookie, csrf, created) = setup_owner(port, "owner", "Secret-Maple-Vault-2026");
    let raw_token = cookie
        .strip_prefix("hivepost_session=")
        .unwrap()
        .to_string();
    let (status, _head, body) =
        http_request(port, "GET", "/api/auth/me", &[("Cookie", &cookie)], None);
    assert_eq!(status, 200, "{body}");
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/workspace?password=secret-query-password",
        &[("Cookie", &cookie)],
        None,
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = auth_post(
        port,
        &cookie,
        &csrf,
        "/api/platform/admin/accounts",
        r#"{"username":"member9","password":"secret-Cedar-Grove-Pass-2026"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (_, logs) = server.finish();
    for secret in [
        "Secret-Maple-Vault-2026",
        "secret-Cedar-Grove-Pass-2026",
        "secret-query-password",
        raw_token.as_str(),
        csrf.as_str(),
    ] {
        assert!(!logs.contains(secret), "日志泄露敏感内容 {secret}");
    }
    let entries: Vec<Value> = logs
        .lines()
        .filter(|line| line.trim_start().starts_with('{'))
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|value| value["event"] == "http.request")
        .collect();
    assert!(!entries.is_empty());
    let me = entries
        .iter()
        .find(|entry| entry["path"] == "/api/auth/me")
        .expect("缺少 /api/auth/me 日志");
    assert_eq!(me["actor"], "owner");
    assert_eq!(
        me["workspace"],
        created["user"]["workspaceId"].as_str().unwrap()
    );
    let home = entries
        .iter()
        .find(|entry| entry["path"] == "/workspace")
        .expect("缺少 /workspace 日志");
    assert_eq!(home["actor"], "owner");
    assert_eq!(
        home["workspace"],
        created["user"]["workspaceId"].as_str().unwrap()
    );
    assert_eq!(home["status"], 200);
    for entry in &entries {
        for key in [
            "request_id",
            "actor",
            "workspace",
            "path",
            "status",
            "latency_ms",
        ] {
            assert!(entry.get(key).is_some(), "日志缺少字段 {key}: {entry}");
        }
    }
    // 确认 setup 响应 Cookie 未出现在日志。
    assert!(created["csrfToken"].as_str().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn web_app_static_hosting_strict_csp_and_login_next_whitelist() {
    let Some(db) = test_database("platform_web_app_static").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let assets_dir = tmp.path().join("web-assets");
    fs::create_dir_all(&assets_dir).unwrap();
    fs::write(
        assets_dir.join("hivepost_workspace_wasm.wasm"),
        b"\0asm\x01\0\0\0synthetic-wasm",
    )
    .unwrap();
    let server = spawn_server(
        &data_dir,
        "127.0.0.1",
        &[
            ("HIVEPOST_DATABASE_URL", db.app_url()),
            ("HIVEPOST_WEB_ASSETS_DIR", assets_dir.to_str().unwrap()),
        ],
        false,
    );
    let port = server.port;

    // 登录页：外置内容寻址脚本/样式 + 严格 CSP（无 unsafe-inline / 无 wasm-unsafe-eval）；
    // next 白名单 [/workspace , /console , /account , /studio] 写入 data-allowed-next 由登录脚本读取。
    let (status, head, login_html) = http_request(port, "GET", "/login", &[], None);
    assert_eq!(status, 200, "{login_html}");
    assert!(login_html.contains(
        "data-allowed-next=\"[&quot;/workspace&quot;,&quot;/console&quot;,&quot;/account&quot;,&quot;/studio&quot;]\""
    ));
    assert!(!login_html.contains("<style"));
    assert!(!login_html.contains("<script>"));
    assert!(!login_html.contains("style="));
    let login_csp = header_value(&head, "content-security-policy").unwrap();
    assert!(login_csp.contains("script-src 'self'"), "{login_csp}");
    assert!(login_csp.contains("style-src 'self'"), "{login_csp}");
    assert!(!login_csp.contains("unsafe-inline"), "{login_csp}");
    assert!(!login_csp.contains("wasm-unsafe-eval"), "{login_csp}");
    let login_js_path = login_html
        .split("src=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(login_js_path.starts_with("/assets/login.") && login_js_path.ends_with(".js"));
    let (status, head, login_js) = http_request(port, "GET", login_js_path, &[], None);
    assert_eq!(status, 200, "{login_js}");
    assert!(header_value(&head, "content-type")
        .unwrap()
        .starts_with("text/javascript"));
    assert_eq!(
        header_value(&head, "cache-control").as_deref(),
        Some("public, max-age=31536000, immutable")
    );
    assert!(login_js.contains("ALLOWED_NEXT.includes(next)"));
    assert!(login_js.contains("safeNextTarget"));
    assert!(!login_js.contains("next.startsWith('/')"));
    let login_css_path = login_html
        .split("href=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(login_css_path.starts_with("/assets/login.") && login_css_path.ends_with(".css"));
    let (status, head, login_css) = http_request(port, "GET", login_css_path, &[], None);
    assert_eq!(status, 200, "{login_css}");
    assert!(header_value(&head, "content-type")
        .unwrap()
        .starts_with("text/css"));
    assert!(login_css.contains(".box"));

    // 未登录访问工作区 /workspace 重定向到 /login?next=…；公开首页 / 可直接访问；旧 /app 已清理（404）。
    let (status, head, _body) = http_request(port, "GET", "/workspace", &[], None);
    assert_eq!(status, 302, "{head}");
    assert_eq!(
        header_value(&head, "location").as_deref(),
        Some("/login?next=%2Fworkspace")
    );
    let (status, _head, _body) = http_request(port, "GET", "/", &[], None);
    assert_eq!(status, 200, "公开首页应可直接访问");
    let (status, _head, _body) = http_request(port, "GET", "/app", &[], None);
    assert_eq!(status, 404);

    let (cookie, csrf, _created) = setup_owner(port, "owner", "Maple-Vault-Pass-2026");

    // 已登录访问工作区 /workspace：严格 CSP（无 unsafe-inline，含 wasm-unsafe-eval）、no-store、无 CORS。
    let (status, head, app_html) =
        http_request(port, "GET", "/workspace", &[("Cookie", &cookie)], None);
    assert_eq!(status, 200, "{app_html}");
    let csp = header_value(&head, "content-security-policy").unwrap();
    assert!(
        csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
        "{csp}"
    );
    assert!(csp.contains("style-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert_eq!(
        header_value(&head, "cache-control").as_deref(),
        Some("no-store")
    );
    assert!(header_value(&head, "permissions-policy")
        .unwrap()
        .contains("camera=()"));
    assert!(header_value(&head, "access-control-allow-origin").is_none());
    assert!(app_html.contains("/assets/app."));
    assert!(app_html.contains("hivepost_workspace_wasm."));
    assert!(!app_html.contains("<script>"));

    let js_path = app_html
        .split("src=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    let css_path = app_html
        .split("href=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    let wasm_path = app_html
        .split("data-wasm-asset=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(js_path.starts_with("/assets/app.") && js_path.ends_with(".js"));
    assert!(css_path.starts_with("/assets/app.") && css_path.ends_with(".css"));
    assert_eq!(
        wasm_path,
        format!(
            "/assets/hivepost_workspace_wasm.{}.wasm",
            &hivepost_core::workspace_vault::sha256_hex(b"\0asm\x01\0\0\0synthetic-wasm")[..16]
        )
    );

    let (status, head, js_body) = http_request(port, "GET", js_path, &[], None);
    assert_eq!(status, 200, "{js_body}");
    assert!(header_value(&head, "content-type")
        .unwrap()
        .starts_with("text/javascript"));
    assert_eq!(
        header_value(&head, "cache-control").as_deref(),
        Some("public, max-age=31536000, immutable")
    );
    assert!(js_body.contains("dataset.ready"));
    assert!(!js_body.contains("localStorage"));
    assert!(!js_body.contains("sessionStorage"));
    assert!(header_value(&head, "access-control-allow-origin").is_none());

    let (status, head, css_body) = http_request(port, "GET", css_path, &[], None);
    assert_eq!(status, 200, "{css_body}");
    assert!(header_value(&head, "content-type")
        .unwrap()
        .starts_with("text/css"));
    assert!(css_body.contains("color-scheme"));

    let (status, head, wasm_body) = http_request(port, "GET", wasm_path, &[], None);
    assert_eq!(status, 200, "{wasm_body}");
    assert_eq!(
        header_value(&head, "content-type").as_deref(),
        Some("application/wasm")
    );
    assert!(wasm_body.contains("synthetic-wasm"));
    assert_eq!(
        header_value(&head, "cache-control").as_deref(),
        Some("public, max-age=31536000, immutable")
    );

    // 资产路径白名单：未知/穿越/编码穿越/子路径一律不返回 200。
    for bad in [
        "/assets/unknown.js",
        "/assets/../app.js",
        "/assets/%2e%2e%2fapp.js",
        "/assets/sub/app.js",
    ] {
        let (status, _head, _body) = http_request(port, "GET", bad, &[], None);
        assert_ne!(status, 200, "bad asset path must be rejected: {bad}");
    }

    // 非管理员登录用户可访问工作区 /；控制台 /console 仅实例管理员（成员回到 /）。
    let (status, body) = auth_post(
        port,
        &cookie,
        &csrf,
        "/api/platform/admin/accounts",
        r#"{"username":"member1","password":"Cedar-Grove-Pass-2026"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _body, member_cookie, _parsed) =
        login_user(port, "member1", "Cedar-Grove-Pass-2026");
    assert_eq!(status, 200);
    let member_cookie = member_cookie.unwrap();
    let (status, _head, body) = http_request(
        port,
        "GET",
        "/workspace",
        &[("Cookie", &member_cookie)],
        None,
    );
    assert_eq!(status, 200, "{body}");
    let (status, head, _body) =
        http_request(port, "GET", "/console", &[("Cookie", &member_cookie)], None);
    assert_eq!(status, 302, "普通成员访问 /console 回到个人空间");
    assert_eq!(
        header_value(&head, "location").as_deref(),
        Some("/space/member1")
    );
    let (status, _head, _body) =
        http_request(port, "GET", "/admin", &[("Cookie", &member_cookie)], None);
    assert_eq!(status, 404);
    let (status, head, console_html) =
        http_request(port, "GET", "/console", &[("Cookie", &cookie)], None);
    assert_eq!(status, 200, "{console_html}");
    let console_csp = header_value(&head, "content-security-policy").unwrap();
    assert!(console_csp.contains("script-src 'self'"), "{console_csp}");
    assert!(!console_csp.contains("unsafe-inline"), "{console_csp}");
    assert!(!console_csp.contains("wasm-unsafe-eval"), "{console_csp}");
    assert!(!console_html.contains("<style"));
    assert!(!console_html.contains("<script>"));
    assert!(!console_html.contains("style="));
    let console_js_path = console_html
        .split("src=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(console_js_path.starts_with("/assets/console.") && console_js_path.ends_with(".js"));
    let (status, head, console_js) = http_request(port, "GET", console_js_path, &[], None);
    assert_eq!(status, 200, "{console_js}");
    assert!(header_value(&head, "content-type")
        .unwrap()
        .starts_with("text/javascript"));
    assert!(console_js.contains("/api/platform/admin/instance/profile"));
    let console_css_path = console_html
        .split("href=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(console_css_path.starts_with("/assets/console.") && console_css_path.ends_with(".css"));
    let (status, _head, console_css) = http_request(port, "GET", console_css_path, &[], None);
    assert_eq!(status, 200, "{console_css}");
    assert!(console_css.contains(".profile-grid"));
}
