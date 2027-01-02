//! 升级系统 4B · 回滚点集成测试（真实 PostgreSQL + 站点目录模式）：
//! 更新检查视图的回滚点摘要 → 创建回滚点（宿主临时密钥加密、0600、索引/清单/MAC）→ 校验 →
//! 篡改快照拒绝、宿主密钥缺失/替换拒绝 → 篡改数据库行与增删改站点文件/维护模式后恢复 →
//! 数据库与站点文件一致回滚、排除目录（backups/、rollback-points/）不动、维护模式还原 →
//! 删除与 404/400 错误码 → 审计 `system.upgrade.rollback` 不含正文与密钥 → 成员 403 与缺 CSRF 403。

mod support;

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "rb_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Rollback-2026";
const ADMIN_EMAIL: &str = "rb_owner@example.com";
const MEMBER_USERNAME: &str = "rb_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Rollback-2026";
const TEMP_USERNAME: &str = "rb_temp";
const TEMP_PASSWORD: &str = "Birch-Vault-Pass-Rollback-2026";
const NOTE_MARKER: &str = "原始文件内容-回滚点标记-A";
const KEEP_MARKER: &str = "自定义文件-应被还原-B";
const BACKUP_MARKER: &str = "备份目录-恢复时保持不动-C";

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
        .env_remove("HIVEPOST_UPDATE_PUBLIC_KEY")
        .env_remove("HIVEPOST_UPDATE_FEED_URL")
        .env("HIVEPOST_SWITCH_REQUEST_POLL_MS", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hivepost-server --site-dir");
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

fn admin_login(port: u16, username: &str, password: &str) -> (String, String, String) {
    let body = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&body), &[]);
    assert_eq!(status, 200, "登录失败：{body}");
    let csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let cookie = cookie_from_head(&head);
    (cookie, csrf, body)
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{} 应为 0600", path.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_points_create_verify_restore_and_audit_end_to_end() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 rollback_points_create_verify_restore_and_audit_end_to_end：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    // 回滚点快照应捕获的自定义站点文件与不应捕获的备份目录文件。
    fs::write(site.join("user-note.txt"), NOTE_MARKER).unwrap();
    fs::create_dir_all(site.join("custom")).unwrap();
    fs::write(site.join("custom/keep.txt"), KEEP_MARKER).unwrap();
    fs::create_dir_all(site.join("backups")).unwrap();
    fs::write(site.join("backups/keep-backup.txt"), BACKUP_MARKER).unwrap();
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "回滚测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let (admin_cookie, admin_csrf, _) = admin_login(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    // 1) 4A 更新检查视图接入回滚点摘要：支持回滚点、尚无宿主密钥、无回滚点。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["rollback"]["capable"], true);
    assert_eq!(view["rollback"]["keyReady"], false);
    assert_eq!(view["rollback"]["count"], 0);
    assert_eq!(view["rollback"]["maxPoints"], 5);
    assert!(view["rollback"]["latest"].is_null());
    assert_eq!(view["rollback"]["points"], json!([]));

    // 2) 创建回滚点：返回摘要；状态与文件落盘（0600）；索引/清单/密钥不含站点文件正文。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/rollback-points",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let created = json_body(&body);
    assert_eq!(created["ok"], true);
    let point = &created["point"];
    let point_id = point["pointId"].as_str().unwrap().to_string();
    assert!(point_id.starts_with("rb-"), "{point_id}");
    assert_eq!(point["trigger"], "manual");
    assert_eq!(point["fromVersion"], env!("CARGO_PKG_VERSION"));
    let snapshot_files = point["files"]["count"].as_u64().unwrap();
    assert!(snapshot_files >= 3, "快照应包含站点文件：{point}");
    assert!(point["files"]["bytes"].as_u64().unwrap() > 0);
    assert!(point["database"]["rows"].as_u64().unwrap() > 0);
    assert!(point["database"]["tableCount"].as_u64().unwrap() > 0);
    assert!(point["mac"].as_str().unwrap().len() == 64, "{point}");
    assert_eq!(created["rollback"]["count"], 1);
    assert_eq!(created["rollback"]["keyReady"], true);
    assert_eq!(created["rollback"]["latest"]["pointId"], point_id);

    let key_path = site.join("data/ops/rollback-key");
    let key_hex = fs::read_to_string(&key_path).unwrap().trim().to_string();
    assert_eq!(key_hex.len(), 64, "宿主回滚密钥应为 32 字节 hex");
    #[cfg(unix)]
    assert_mode_0600(&key_path);
    let index_path = site.join("data/ops/rollback-points/index.json");
    let index_raw = fs::read_to_string(&index_path).unwrap();
    assert_eq!(json_body(&index_raw)["schema"], 1);
    assert!(index_raw.contains(&point_id));
    #[cfg(unix)]
    assert_mode_0600(&index_path);
    let point_dir = site.join("data/ops/rollback-points").join(&point_id);
    for file in ["manifest.json", "database.bin", "files.bin"] {
        assert!(point_dir.join(file).is_file(), "缺少 {file}");
    }
    #[cfg(unix)]
    assert_mode_0600(&point_dir.join("manifest.json"));
    let manifest_raw = fs::read_to_string(point_dir.join("manifest.json")).unwrap();
    assert!(!manifest_raw.contains(NOTE_MARKER), "清单不得包含文件正文");
    assert!(!manifest_raw.contains(&key_hex), "清单不得包含宿主密钥");
    assert!(!index_raw.contains(NOTE_MARKER));

    // 3) 列表与详情。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/rollback-points",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let listed = json_body(&body);
    assert_eq!(listed["points"].as_array().unwrap().len(), 1);
    assert_eq!(listed["points"][0]["pointId"], point_id);
    assert_eq!(listed["maxPoints"], 5);
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/updates/rollback-points/{point_id}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    assert_eq!(detail["point"]["pointId"], point_id);
    assert!(detail["point"]["database"]["tables"].is_object());
    assert!(detail["point"]["blobs"]["database"]["sha256"].is_string());

    // 4) 校验通过。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/verify"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let verified = json_body(&body);
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["verified"]["files"], snapshot_files);

    // 5) 篡改快照文件：校验与恢复均拒绝（rollback.corrupt），随后还原文件。
    let files_blob_path = point_dir.join("files.bin");
    let original_blob = fs::read(&files_blob_path).unwrap();
    let mut corrupted = original_blob.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xff;
    fs::write(&files_blob_path, &corrupted).unwrap();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/verify"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "rollback.corrupt");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/restore"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "rollback.corrupt");
    assert_eq!(
        fs::read_to_string(site.join("user-note.txt")).unwrap(),
        NOTE_MARKER,
        "校验失败不得改动站点文件"
    );
    fs::write(&files_blob_path, &original_blob).unwrap();

    // 6) 宿主密钥缺失 → rollback.key；替换为其它 32 字节密钥 → 清单 MAC 拒绝（rollback.corrupt）。
    let original_key_file = fs::read(&key_path).unwrap();
    fs::remove_file(&key_path).unwrap();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/verify"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "rollback.key");
    fs::write(&key_path, "11".repeat(32)).unwrap();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/verify"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "rollback.corrupt");
    fs::write(&key_path, &original_key_file).unwrap();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/verify"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "还原密钥后应重新通过校验：{body}");

    // 7) 篡改数据库（新增账号）与站点文件（修改/删除/新增，备份目录与其余排除项保持不动），
    //    并开启维护模式（恢复后应保留恢复前的维护状态，而不是快照里的旧状态）。
    let create_temp = json!({
        "username": TEMP_USERNAME,
        "password": TEMP_PASSWORD,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create_temp),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    fs::write(site.join("user-note.txt"), "被修改的内容").unwrap();
    fs::remove_file(site.join("custom/keep.txt")).unwrap();
    fs::write(site.join("extra.txt"), "多余文件").unwrap();
    fs::write(site.join("backups/keep-backup.txt"), "备份目录已被改写").unwrap();
    fs::write(site.join("backups/new-backup.txt"), "备份目录新增文件").unwrap();
    let maint = json!({ "enabled": true, "message": "维护窗口-回滚测试" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&maint),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 8) 恢复回滚点：数据库与站点文件一致回滚，排除目录保持不动，维护状态还原为恢复前；
    //    同时清理升级事务与待切换请求，并返回恢复后健康检查摘要与下一步指引。
    let tx_path = site.join("data/ops/upgrade-transaction.json");
    let request_path = site.join("data/ops/upgrade-switch-request.json");
    fs::write(
        &tx_path,
        json!({
            "schema": 1,
            "token": "t".repeat(32),
            "stage": "applied",
            "fromVersion": "0.3.2",
            "toVersion": "0.6.0",
            "channel": "security",
            "trigger": "auto",
            "sha256": "a".repeat(64),
            "keyFingerprint": "b".repeat(16),
            "maintenancePrevEnabled": false,
            "startedAtMs": 1,
            "updatedAtMs": 1
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        &request_path,
        json!({
            "schema": 1,
            "token": "t".repeat(32),
            "toVersion": "0.6.0",
            "requestedAtMs": 1,
            "source": "auto"
        })
        .to_string(),
    )
    .unwrap();
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/restore"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let restored = json_body(&body);
    assert_eq!(restored["ok"], true);
    assert_eq!(restored["restored"]["pointId"], point_id);
    assert_eq!(restored["restored"]["filesRestored"], snapshot_files);
    assert!(restored["restored"]["filesRemoved"].as_u64().unwrap() >= 1);
    assert_eq!(restored["restored"]["maintenanceRestored"], true);
    assert!(restored["restored"]["database"]["rows"].as_u64().unwrap() > 0);
    assert_eq!(restored["restored"]["restartRecommended"], true);
    assert_eq!(
        restored["restored"]["upgradeCleared"]["transactionRemoved"],
        true
    );
    assert_eq!(
        restored["restored"]["upgradeCleared"]["switchRequestRemoved"],
        true
    );
    assert!(!tx_path.exists(), "恢复后应清理升级事务");
    assert!(!request_path.exists(), "恢复后应清理待切换请求");
    let health = &restored["restored"]["health"];
    assert!(
        health["status"] == "ok" || health["status"] == "warning",
        "恢复后健康摘要状态应可用：{health}"
    );
    assert_eq!(health["restartRecommended"], true, "{health}");
    let health_checks = health["checks"].as_array().unwrap();
    for id in [
        "site-config",
        "site-state",
        "plugins",
        "themes",
        "database",
        "disk",
    ] {
        assert!(
            health_checks.iter().any(|check| check["id"] == id),
            "健康摘要缺少检查项 {id}：{health}"
        );
    }
    assert!(
        health_checks
            .iter()
            .any(|check| check["id"] == "database" && check["status"] == "ok"),
        "{health}"
    );
    assert!(
        health_checks
            .iter()
            .any(|check| check["id"] == "disk" && check["status"] == "ok"),
        "{health}"
    );
    assert!(health["failedChecks"].is_array(), "{health}");
    assert!(!body.contains(&key_hex), "健康摘要不得包含宿主回滚密钥");

    assert_eq!(
        fs::read_to_string(site.join("user-note.txt")).unwrap(),
        NOTE_MARKER,
        "被修改的文件应还原"
    );
    assert_eq!(
        fs::read_to_string(site.join("custom/keep.txt")).unwrap(),
        KEEP_MARKER,
        "被删除的文件应还原"
    );
    assert!(
        !site.join("extra.txt").exists(),
        "快照之外的新增文件应被移除"
    );
    assert_eq!(
        fs::read_to_string(site.join("backups/keep-backup.txt")).unwrap(),
        "备份目录已被改写",
        "backups/ 为排除目录，恢复不得改动"
    );
    assert!(
        site.join("backups/new-backup.txt").is_file(),
        "backups/ 新增文件不得被移除"
    );
    assert!(
        point_dir.join("manifest.json").is_file(),
        "回滚点自身不得被清理"
    );
    assert!(index_path.is_file());
    assert_eq!(
        fs::read_to_string(&key_path).unwrap().trim(),
        key_hex,
        "宿主密钥文件不进入快照、保持不变"
    );

    // 数据库已回滚：临时账号不再存在（登录失败），管理员会话仍有效。
    let temp_login = json!({ "username": TEMP_USERNAME, "password": TEMP_PASSWORD }).to_string();
    let (status, _, body) = http(port, "POST", "/api/auth/login", Some(&temp_login), &[]);
    assert_ne!(status, 200, "临时账号应随数据库回滚消失：{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/settings",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let settings = json_body(&body);
    assert_eq!(settings["maintenance"]["enabled"], true);
    assert_eq!(settings["maintenance"]["message"], "维护窗口-回滚测试");
    // 关闭维护模式恢复服务。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&json!({ "enabled": false }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["maintenance"]["enabled"], false);

    // 9) 更新检查视图中的回滚点摘要仍反映现有回滚点。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["rollback"]["count"], 1);
    assert_eq!(view["rollback"]["latest"]["pointId"], point_id);
    // 恢复后重新校验一次：审计里留下恢复后的成功校验记录。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/verify"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 10) 请求体校验、404、删除。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/rollback-points",
        Some("{\"unknown\":1}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "rollback.request");
    for (method, path) in [
        ("GET", "/api/console/updates/rollback-points/rb-missing"),
        (
            "POST",
            "/api/console/updates/rollback-points/rb-missing/verify",
        ),
        (
            "POST",
            "/api/console/updates/rollback-points/rb-missing/restore",
        ),
        ("DELETE", "/api/console/updates/rollback-points/rb-missing"),
    ] {
        let (status, _, body) = http(port, method, path, Some("{}"), &admin_headers);
        assert_eq!(status, 404, "{method} {path}: {body}");
        assert_eq!(json_body(&body)["code"], "rollback.not-found");
    }

    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/rollback-points",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let second_id = json_body(&body)["point"]["pointId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(second_id, point_id);
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/updates/rollback-points/{second_id}"),
        None,
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["deleted"], second_id);
    assert!(!site
        .join("data/ops/rollback-points")
        .join(&second_id)
        .exists());

    // 11) 审计 system.upgrade.rollback：覆盖 create/verify/restore/delete 与失败记录，不含正文与密钥。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.rollback",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let events = audit["events"].as_array().unwrap();
    for op in ["create", "verify", "restore", "delete"] {
        assert!(
            events
                .iter()
                .any(|event| event["detail"]["op"] == op && event["outcome"] == "success"),
            "审计缺少成功的 {op} 记录：{body}"
        );
    }
    let restore_event = events
        .iter()
        .find(|event| event["detail"]["op"] == "restore" && event["outcome"] == "success")
        .expect("缺少 restore 审计");
    assert_eq!(
        restore_event["detail"]["healthStatus"],
        restored["restored"]["health"]["status"]
    );
    assert_eq!(restore_event["detail"]["healthStatus"], "warning");
    assert_eq!(restore_event["detail"]["restartRecommended"], true);
    assert!(
        restore_event["detail"]["healthCheckCount"]
            .as_u64()
            .unwrap()
            >= 5
    );
    assert_eq!(restore_event["detail"]["upgradeTransactionRemoved"], true);
    assert_eq!(restore_event["detail"]["switchRequestRemoved"], true);
    assert!(
        events
            .iter()
            .any(|event| event["detail"]["op"] == "verify" && event["outcome"] == "failure"),
        "{body}"
    );
    assert!(!body.contains(NOTE_MARKER), "审计不得包含站点文件正文");
    assert!(!body.contains(KEEP_MARKER), "审计不得包含站点文件正文");
    assert!(!body.contains(&key_hex), "审计不得包含宿主回滚密钥");

    // 12) 成员 403、缺 CSRF 403。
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
    let (member_cookie, member_csrf, _) = admin_login(port, MEMBER_USERNAME, MEMBER_PASSWORD);
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/rollback-points",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/rollback-points",
        Some("{}"),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/verify"),
        Some("{}"),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
}
