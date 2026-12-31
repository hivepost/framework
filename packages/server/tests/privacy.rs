//! 自助隐私导出验收（真实 PostgreSQL + 站点进程）：
//! 本人导出 ZIP 结构/清单摘要/账号与内容/媒体元数据 → 脱敏校验（口令、口令哈希、会话/CSRF 令牌、
//! TOTP 密钥与恢复码、敏感列名均不出现）→ 成员自助导出隔离（不含管理员内容）→ 实例管理员代导出
//! （按用户名大小写不敏感、manifest.requestedBy=instance-admin、写审计）→ 权限与错误码。

mod support;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "privacy_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Privacy-2026";
const ADMIN_EMAIL: &str = "privacy_owner@example.com";
const MEMBER_USERNAME: &str = "privacy_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Privacy-2026";
const MEMBER_EMAIL: &str = "privacy_member@example.com";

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
        thread::sleep(Duration::from_millis(40));
    }
}

fn spawn_site(site: &Path) -> (ServerGuard, u16) {
    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_hivepost-server"))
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
        .env_remove("HIVEPOST_MCP_TOKEN")
        .env_remove("HIVEPOST_PUBLISHER_REGISTRY")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hivepost-server --site-dir");
    let guard = ServerGuard { child };
    wait_tcp(port, Duration::from_secs(20), "hivepost-server --site-dir");
    (guard, port)
}

fn http_raw(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    content_type: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
    let payload = body.unwrap_or(&[]);
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(value) = content_type {
        request.push_str(&format!("Content-Type: {value}\r\n"));
    }
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(response.len());
    let head = String::from_utf8_lossy(&response[..split]).to_string();
    let body_start = (split + 4).min(response.len());
    let body = response[body_start..].to_vec();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, body)
}

fn http_json(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    let (status, head, bytes) = http_raw(
        port,
        method,
        path,
        body.map(str::as_bytes),
        body.map(|_| "application/json"),
        headers,
    );
    (status, head, String::from_utf8_lossy(&bytes).to_string())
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

fn cookie_token(cookie: &str) -> String {
    cookie
        .split_once('=')
        .map(|(_, value)| value.to_string())
        .unwrap_or_else(|| cookie.to_string())
}

/// 解析本实现写出的 stored ZIP（仅本地文件头，足够校验内容）。
fn parse_stored_zip(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut entries = BTreeMap::new();
    let mut offset = 0usize;
    while offset + 30 <= bytes.len() && &bytes[offset..offset + 4] == b"PK\x03\x04" {
        let method = u16::from_le_bytes(bytes[offset + 8..offset + 10].try_into().unwrap());
        assert_eq!(method, 0, "隐私导出 ZIP 应为 stored 条目");
        let size = u32::from_le_bytes(bytes[offset + 18..offset + 22].try_into().unwrap()) as usize;
        let name_len =
            u16::from_le_bytes(bytes[offset + 26..offset + 28].try_into().unwrap()) as usize;
        let extra_len =
            u16::from_le_bytes(bytes[offset + 28..offset + 30].try_into().unwrap()) as usize;
        let name = String::from_utf8_lossy(&bytes[offset + 30..offset + 30 + name_len]).to_string();
        let start = offset + 30 + name_len + extra_len;
        entries.insert(name, bytes[start..start + size].to_vec());
        offset = start + size;
    }
    assert!(!entries.is_empty(), "ZIP 应包含条目");
    entries
}

fn zip_json(entries: &BTreeMap<String, Vec<u8>>, name: &str) -> Value {
    let bytes = entries
        .get(name)
        .unwrap_or_else(|| panic!("ZIP 缺少 {name}：{:?}", entries.keys().collect::<Vec<_>>()));
    serde_json::from_slice(bytes).unwrap_or_else(|e| panic!("{name} 非合法 JSON：{e}"))
}

fn contains_bytes(haystack: &[u8], needle: &str) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
}

fn assert_no_forbidden_json_keys(value: &Value, path: &str) {
    const FORBIDDEN_KEYS: [&str; 12] = [
        "password_hash",
        "secret_ciphertext",
        "secret_nonce",
        "recovery_code_hashes",
        "token_hash",
        "csrf_token",
        "credential_json",
        "credential_sha256",
        "sig_public_key",
        "kex_public_key",
        "root_public_key",
        "cipher_sha256",
    ];
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                assert!(
                    !FORBIDDEN_KEYS.contains(&key.as_str()),
                    "隐私导出 JSON 不得包含敏感键 {path}.{key}"
                );
                assert_no_forbidden_json_keys(item, &format!("{path}.{key}"));
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                assert_no_forbidden_json_keys(item, &format!("{path}[{index}]"));
            }
        }
        _ => {}
    }
}

fn assert_no_secret_leaks(
    raw_zip: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
    secrets: &[(&str, &str)],
) {
    for (label, value) in secrets {
        assert!(
            !contains_bytes(raw_zip, value),
            "隐私导出归档不得包含敏感值（{label}）"
        );
    }
    for (name, bytes) in entries {
        if name.ends_with(".json") {
            let value: Value = serde_json::from_slice(bytes).unwrap();
            assert_no_forbidden_json_keys(&value, name);
        }
    }
    assert!(!contains_bytes(raw_zip, "$argon2"), "不得包含口令哈希");
}

fn verify_manifest(entries: &BTreeMap<String, Vec<u8>>, manifest: &Value) {
    assert_eq!(manifest["format"], "hivepost-privacy-export");
    assert_eq!(manifest["formatVersion"], 1);
    assert_eq!(manifest["schema"], 1);
    assert_eq!(manifest["product"], "hivepost-server");
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    assert!(manifest["generatedAtMs"].as_u64().unwrap() > 0);
    let files = manifest["files"].as_array().unwrap();
    assert_eq!(files.len(), 5);
    for item in files {
        let path = item["path"].as_str().unwrap();
        let bytes = entries.get(path).unwrap_or_else(|| panic!("缺少 {path}"));
        assert_eq!(item["bytes"].as_u64().unwrap() as usize, bytes.len());
        let digest = hex::encode(Sha256::digest(bytes));
        assert_eq!(item["sha256"].as_str().unwrap(), digest, "{path} 摘要不符");
    }
    let excluded = manifest["excluded"].as_array().unwrap();
    for marker in [
        "password_hash",
        "totp_secret_and_recovery_codes",
        "session_tokens_and_csrf_tokens",
        "workspace_e2ee_ciphertext_and_keys",
    ] {
        assert!(
            excluded.iter().any(|item| item == marker),
            "manifest.excluded 应声明 {marker}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privacy_export_is_self_service_and_redacts_secrets() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 privacy_export_is_self_service_and_redacts_secrets：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "隐私导出测试站点",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http_json(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http_json(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_cookie_token = cookie_token(&admin_cookie);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    let (status, _, body) = http_json(port, "GET", "/api/console/overview", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    let workspace_id = json_body(&body)["workspace"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1) 管理员创建分类、内容条目与媒体（含个人内容标记），并生成待确认的 TOTP 密钥材料。
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/content/terms",
        Some(
            &json!({ "taxonomy": "category", "slug": "privacy-test", "name": "隐私测试" })
                .to_string(),
        ),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let term_id = json_body(&body)["term"]["id"].as_str().unwrap().to_string();
    let entry = json!({
        "typeKey": "post",
        "title": "隐私导出测试文章",
        "slug": "privacy-export-post",
        "excerpt": "隐私摘要标记",
        "body": "## 隐私标题\n\n正文个人内容标记",
        "fields": { "subtitle": "副标题标记" },
        "termIds": [term_id],
        "status": "published"
    });
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&entry.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=personal-note.txt&alt=%E4%B8%AA%E4%BA%BA%E9%99%84%E4%BB%B6",
        Some(b"personal media bytes not export"),
        Some("application/octet-stream"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["asset"]["mime"], "text/plain");

    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/auth/totp/setup",
        Some(&json!({ "password": ADMIN_PASSWORD }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let totp_setup = json_body(&body);
    let totp_secret = totp_setup["secret"].as_str().unwrap().to_string();
    let totp_recovery = totp_setup["recoveryCodes"][0].as_str().unwrap().to_string();

    // 2) 未登录 / 缺权限访问。
    let (status, _, body) = http_json(port, "GET", "/api/account/privacy/export", None, &[]);
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");

    // 3) 管理员本人导出：无需 CSRF（GET），返回 ZIP 下载并写入审计。
    let (status, head, zip) = http_raw(
        port,
        "GET",
        "/api/account/privacy/export",
        None,
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&zip));
    let lower_head = head.to_ascii_lowercase();
    assert!(
        lower_head.contains("content-type: application/zip"),
        "{head}"
    );
    assert!(lower_head.contains("cache-control: no-store"), "{head}");
    assert!(
        lower_head.contains("x-content-type-options: nosniff"),
        "{head}"
    );
    assert!(
        head.contains(&format!(
            "attachment; filename=\"hivepost-privacy-export-{ADMIN_USERNAME}-"
        )),
        "{head}"
    );
    let entries = parse_stored_zip(&zip);
    let names: Vec<&str> = entries.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        vec![
            "account.json",
            "activity.json",
            "content.json",
            "manifest.json",
            "media.json",
            "workspaces.json"
        ]
    );
    let manifest = zip_json(&entries, "manifest.json");
    verify_manifest(&entries, &manifest);
    assert_eq!(manifest["subject"]["username"], ADMIN_USERNAME);
    assert_eq!(manifest["requestedBy"]["username"], ADMIN_USERNAME);
    assert_eq!(manifest["requestedBy"]["mode"], "self");
    assert_eq!(manifest["counts"]["entries"], 1);
    assert_eq!(manifest["counts"]["mediaAssets"], 1);
    assert!(manifest["counts"]["memberships"].as_u64().unwrap() >= 1);

    let account = zip_json(&entries, "account.json");
    assert_eq!(account["username"], ADMIN_USERNAME);
    assert_eq!(account["publicHandle"], ADMIN_USERNAME);
    assert_eq!(account["previousHandles"], json!([]));
    assert_eq!(account["publicBio"], "");
    assert!(account["avatarMediaId"].is_null());
    assert_eq!(account["email"], ADMIN_EMAIL);
    assert_eq!(account["status"], "active");
    assert_eq!(account["instanceAdmin"], true);
    assert_eq!(account["instanceRoles"][0]["roleId"], "instance_admin");
    assert_eq!(account["accountRoot"]["registered"], false);
    assert_eq!(account["twoFactor"]["enabled"], false);
    assert!(account["twoFactor"]["updatedAtMs"].as_i64().unwrap() > 0);
    assert!(account["activeSessionCount"].as_u64().unwrap() >= 1);
    assert!(account["sessions"].as_array().unwrap().iter().all(|item| {
        item.get("id").is_none()
            && item.get("tokenHash").is_none()
            && item.get("csrfToken").is_none()
    }));
    assert_eq!(account["devices"], json!([]));

    let workspaces = zip_json(&entries, "workspaces.json");
    let memberships = workspaces["memberships"].as_array().unwrap();
    assert!(
        memberships.iter().any(|item| {
            item["workspaceId"] == workspace_id
                && item["membershipStatus"] == "active"
                && item["workspaceName"].as_str().is_some()
        }),
        "{workspaces}"
    );

    let content = zip_json(&entries, "content.json");
    let content_entries = content["entries"].as_array().unwrap();
    assert_eq!(content_entries.len(), 1);
    assert_eq!(content_entries[0]["title"], "隐私导出测试文章");
    assert_eq!(content_entries[0]["slug"], "privacy-export-post");
    assert_eq!(content_entries[0]["fields"]["subtitle"], "副标题标记");
    assert_eq!(content_entries[0]["terms"][0]["slug"], "privacy-test");
    assert_eq!(content_entries[0]["terms"][0]["name"], "隐私测试");

    let media = zip_json(&entries, "media.json");
    let assets = media["assets"].as_array().unwrap();
    assert_eq!(assets.len(), 1);
    assert_eq!(assets[0]["filename"], "personal-note.txt");
    assert_eq!(assets[0]["mime"], "text/plain");
    assert_eq!(assets[0]["alt"], "个人附件");

    let activity = zip_json(&entries, "activity.json");
    assert_eq!(activity["scope"], "instance");
    assert_eq!(activity["truncated"], false);
    let events = activity["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|item| item["action"] == "account.totp.setup"),
        "{activity}"
    );
    assert_no_secret_leaks(
        &zip,
        &entries,
        &[
            ("管理员口令", ADMIN_PASSWORD),
            ("会话令牌", &admin_cookie_token),
            ("CSRF 令牌", &admin_csrf),
            ("TOTP 密钥", &totp_secret),
            ("TOTP 恢复码", &totp_recovery),
            ("成员邮箱（其他账号数据）", MEMBER_EMAIL),
            ("媒体二进制正文", "personal media bytes not export"),
        ],
    );

    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/audit?action=account.privacy.export&limit=10",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let export_audit = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["detail"]["mode"] == "self")
        .unwrap_or_else(|| panic!("缺少本人导出审计：{body}"));
    assert_eq!(export_audit["action"], "account.privacy.export");
    assert_eq!(export_audit["outcome"], "success");
    assert_eq!(export_audit["detail"]["subjectUsername"], ADMIN_USERNAME);
    assert_eq!(
        export_audit["detail"]["bytes"].as_u64().unwrap() as usize,
        zip.len()
    );
    assert!(!body.contains(&admin_cookie_token));
    assert!(!body.contains(ADMIN_PASSWORD));

    // 4) 创建普通成员并验证其自助导出只含本人数据。
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "email": MEMBER_EMAIL,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_member),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let member_login =
        json!({ "username": MEMBER_USERNAME, "password": MEMBER_PASSWORD }).to_string();
    let (status, head, body) = http_json(port, "POST", "/api/auth/login", Some(&member_login), &[]);
    assert_eq!(status, 200, "{body}");
    let member_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let member_cookie = cookie_from_head(&head);
    let member_cookie_token = cookie_token(&member_cookie);
    let member_only = [("Cookie", member_cookie.as_str())];

    let (status, head, member_zip) = http_raw(
        port,
        "GET",
        "/api/account/privacy/export",
        None,
        None,
        &member_only,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&member_zip));
    assert!(
        head.contains(&format!(
            "attachment; filename=\"hivepost-privacy-export-{MEMBER_USERNAME}-"
        )),
        "{head}"
    );
    let member_entries = parse_stored_zip(&member_zip);
    let member_manifest = zip_json(&member_entries, "manifest.json");
    verify_manifest(&member_entries, &member_manifest);
    assert_eq!(member_manifest["subject"]["username"], MEMBER_USERNAME);
    assert_eq!(member_manifest["requestedBy"]["mode"], "self");
    assert_eq!(member_manifest["counts"]["entries"], 0);
    assert_eq!(member_manifest["counts"]["mediaAssets"], 0);
    let member_account = zip_json(&member_entries, "account.json");
    assert_eq!(member_account["username"], MEMBER_USERNAME);
    assert_eq!(member_account["email"], MEMBER_EMAIL);
    assert_eq!(member_account["instanceAdmin"], false);
    assert_eq!(
        zip_json(&member_entries, "content.json")["entries"],
        json!([])
    );
    assert_eq!(zip_json(&member_entries, "media.json")["assets"], json!([]));
    let member_workspaces = zip_json(&member_entries, "workspaces.json");
    let member_memberships = member_workspaces["memberships"].as_array().unwrap();
    assert!(
        member_memberships
            .iter()
            .any(|item| item["workspaceId"] == workspace_id && item["roleId"] == "workspace_viewer"),
        "{member_workspaces}"
    );
    assert_no_secret_leaks(
        &member_zip,
        &member_entries,
        &[
            ("成员口令", MEMBER_PASSWORD),
            ("成员会话令牌", &member_cookie_token),
            ("成员 CSRF 令牌", &member_csrf),
            ("管理员口令", ADMIN_PASSWORD),
            ("管理员会话令牌", &admin_cookie_token),
            ("管理员邮箱（其他账号数据）", ADMIN_EMAIL),
            ("管理员内容标题（其他账号内容）", "隐私导出测试文章"),
            ("管理员媒体文件名（其他账号内容）", "personal-note.txt"),
        ],
    );
    assert!(!contains_bytes(&member_zip, "正文个人内容标记"));

    // 普通成员无权调用管理员代导出接口。
    let (status, _, body) = http_json(
        port,
        "GET",
        &format!("/api/console/privacy/export?username={ADMIN_USERNAME}"),
        None,
        &member_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");

    // 5) 实例管理员代导出（用户名大小写不敏感）：manifest 标注 instance-admin，写审计。
    let (status, head, admin_other_zip) = http_raw(
        port,
        "GET",
        &format!(
            "/api/console/privacy/export?username={}",
            MEMBER_USERNAME.to_uppercase()
        ),
        None,
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&admin_other_zip));
    assert!(
        head.contains(&format!(
            "attachment; filename=\"hivepost-privacy-export-{MEMBER_USERNAME}-"
        )),
        "{head}"
    );
    let other_entries = parse_stored_zip(&admin_other_zip);
    let other_manifest = zip_json(&other_entries, "manifest.json");
    verify_manifest(&other_entries, &other_manifest);
    assert_eq!(other_manifest["subject"]["username"], MEMBER_USERNAME);
    assert_eq!(other_manifest["requestedBy"]["username"], ADMIN_USERNAME);
    assert_eq!(other_manifest["requestedBy"]["mode"], "instance-admin");
    assert_eq!(
        zip_json(&other_entries, "account.json")["username"],
        MEMBER_USERNAME
    );
    assert_no_secret_leaks(
        &admin_other_zip,
        &other_entries,
        &[
            ("成员口令", MEMBER_PASSWORD),
            ("成员会话令牌", &member_cookie_token),
            ("管理员会话令牌", &admin_cookie_token),
            ("管理员内容标题（非目标账号数据）", "隐私导出测试文章"),
        ],
    );
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/audit?action=account.privacy.export&limit=20",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let admin_export_audit = json_body(&body)["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["detail"]["mode"] == "instance-admin")
        .cloned()
        .unwrap_or_else(|| panic!("缺少管理员代导出审计：{body}"));
    assert_eq!(
        admin_export_audit["detail"]["subjectUsername"],
        MEMBER_USERNAME
    );
    assert_eq!(
        admin_export_audit["detail"]["subjectAccountId"],
        other_manifest["subject"]["accountId"]
    );

    // 6) 管理员代导出参数与不存在账号错误码。
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/privacy/export",
        None,
        &admin_only,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "privacy.subject");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/privacy/export?username=",
        None,
        &admin_only,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "privacy.subject");
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/privacy/export?username=no_such_account",
        None,
        &admin_only,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "privacy.account-not-found");
}
