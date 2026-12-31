//! 备份生命周期补全验收（真实 PostgreSQL + 站点进程）：
//! - 手动备份删除：创建/列出多个备份后删除成功、目录消失、列表更新、审计只含元信息；
//!   删除不存在 404、非法名称/路径穿越 400、普通成员 403、缺 CSRF 403；
//!   恢复计划引用的备份 409 且文件保留；`pre-restore-*` 需显式二次确认；
//! - 保留策略：保存持久化、仅实例管理员可改、非法配置拒绝、只读预览不删除；
//!   执行清理只删命中普通备份，保留 `.restore-plan.json` 引用、`pre-restore-*`、`scheduled-*`
//!   与升级回滚点；定时备份锁被占用时拒绝清理；关闭/0 不自动清理；审计不泄露口令/正文。

mod support;

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "backup_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Backup-2026";
const ADMIN_EMAIL: &str = "backup_owner@example.com";
const MEMBER_USERNAME: &str = "backup_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Backup-2026";
const MEMBER_EMAIL: &str = "backup_member@example.com";
const BACKUP_PASSWORD: &str = "Backup-Pass-Auth-2026!";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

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

struct Session {
    cookie: String,
    csrf: String,
}

impl Session {
    fn headers(&self) -> [(&str, &str); 2] {
        [
            ("Cookie", self.cookie.as_str()),
            ("X-Hivepost-CSRF", self.csrf.as_str()),
        ]
    }
}

fn login(port: u16, username: &str, password: &str) -> Session {
    let body = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&body), &[]);
    assert_eq!(status, 200, "登录失败（{username}）：{body}");
    Session {
        cookie: cookie_from_head(&head),
        csrf: json_body(&body)["csrfToken"].as_str().unwrap().to_string(),
    }
}

async fn setup_site(
    label: &str,
) -> Option<(TestDatabase, tempfile::TempDir, PathBuf, ServerGuard, u16)> {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 {label}：未配置 PostgreSQL 测试环境");
            return None;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (guard, port) = spawn_site(&site);
    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "备份管理测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    Some((db, tmp, site, guard, port))
}

fn create_member(port: u16, admin: &Session) -> Session {
    let create = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
        "email": MEMBER_EMAIL,
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&create),
        &admin.headers(),
    );
    assert_eq!(status, 200, "创建成员失败：{body}");
    login(port, MEMBER_USERNAME, MEMBER_PASSWORD)
}

fn write_fake_backup(site: &Path, name: &str, created_ms: u64, marker: &str) {
    let dir = site.join("backups").join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("manifest.json"),
        json!({
            "format": "hivepost-server-backup",
            "formatVersion": 2,
            "createdAtMs": created_ms,
        })
        .to_string(),
    )
    .unwrap();
    fs::write(dir.join("kernel.hpbak"), marker).unwrap();
}

fn backup_names(port: u16, admin: &Session) -> Vec<String> {
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/backups",
        None,
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    json_body(&body)["backups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap().to_string())
        .collect()
}

fn audits(port: u16, admin: &Session, action: &str) -> (String, Vec<Value>) {
    let path = format!("/api/console/audit?action={action}&limit=50");
    let (status, _, body) = http(
        port,
        "GET",
        &path,
        None,
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let events = json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    (body, events)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_backup_delete_guards_restore_plan_and_audits() {
    let Some((_db, tmp, site, _guard, port)) =
        setup_site("manual_backup_delete_guards_restore_plan_and_audits").await
    else {
        return;
    };
    let admin = login(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    let member = create_member(port, &admin);

    // 初始化保险柜（与备份口令一致）后创建两个真实手动备份。
    let vault = json!({ "password": BACKUP_PASSWORD }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/vault/create",
        Some(&vault),
        &admin.headers(),
    );
    assert_eq!(status, 200, "初始化保险柜失败：{body}");
    let create_body = json!({ "password": BACKUP_PASSWORD }).to_string();
    let mut created = Vec::new();
    for _ in 0..2 {
        let (status, _, body) = http(
            port,
            "POST",
            "/api/console/backups",
            Some(&create_body),
            &admin.headers(),
        );
        assert_eq!(status, 200, "创建备份失败：{body}");
        let name = json_body(&body)["backup"]["name"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(site.join("backups").join(&name).is_dir());
        created.push(name);
    }
    let names = backup_names(port, &admin);
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&created[0]) && names.contains(&created[1]));
    let (first, keep) = (created[0].clone(), created[1].clone());

    // 普通成员 403；缺 CSRF 403。
    let delete_body = json!({ "confirm": true }).to_string();
    let first_path = format!("/api/console/backups/{first}");
    let (status, _, body) = http(
        port,
        "DELETE",
        &first_path,
        Some(&delete_body),
        &member.headers(),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "DELETE",
        &first_path,
        Some(&delete_body),
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");

    // 非法名称 / 路径穿越 400，根外目录不受影响；缺少显式确认 400。
    fs::create_dir_all(site.join("victim")).unwrap();
    fs::write(site.join("victim/keep.txt"), b"keep").unwrap();
    for bad in [
        "/api/console/backups/bad%20name",
        "/api/console/backups/..%2F..%2Fvictim",
        "/api/console/backups/..%2Fvictim",
    ] {
        let (status, _, body) = http(port, "DELETE", bad, Some(&delete_body), &admin.headers());
        assert_eq!(status, 400, "{bad}: {body}");
        assert_eq!(json_body(&body)["code"], "console.backup", "{bad}");
    }
    assert!(site.join("victim/keep.txt").is_file());
    let (status, _, body) = http(port, "DELETE", &first_path, Some("{}"), &admin.headers());
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-confirm");
    assert!(site.join("backups").join(&first).is_dir());

    // 不存在的备份 404。
    let (status, _, body) = http(
        port,
        "DELETE",
        "/api/console/backups/backup-404",
        Some(&delete_body),
        &admin.headers(),
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-not-found");

    // 恢复计划引用的备份禁止删除（409），文件保留。
    let plan_body = json!({
        "backupName": first,
        "password": BACKUP_PASSWORD,
        "confirm": true,
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/restore/plan",
        Some(&plan_body),
        &admin.headers(),
    );
    assert_eq!(status, 200, "安排恢复失败：{body}");
    let (status, _, body) = http(
        port,
        "DELETE",
        &first_path,
        Some(&delete_body),
        &admin.headers(),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-in-use");
    assert!(site.join("backups").join(&first).is_dir());
    let (status, _, body) = http(
        port,
        "DELETE",
        "/api/console/restore/plan",
        None,
        &admin.headers(),
    );
    assert_eq!(status, 200, "取消恢复计划失败：{body}");

    // 删除成功：目录消失、列表更新、审计记录元信息（不含口令/正文）。
    let (status, _, body) = http(
        port,
        "DELETE",
        &first_path,
        Some(&delete_body),
        &admin.headers(),
    );
    assert_eq!(status, 200, "删除备份失败：{body}");
    let deleted = json_body(&body);
    assert_eq!(deleted["ok"], true);
    assert_eq!(deleted["deleted"], first.as_str());
    assert!(deleted["sizeBytes"].as_u64().unwrap() > 0);
    assert!(!site.join("backups").join(&first).exists());
    assert!(site.join("backups").join(&keep).is_dir());
    let names = backup_names(port, &admin);
    assert_eq!(names, vec![keep.clone()]);
    let (delete_audit_text, delete_events) = audits(port, &admin, "console.backup.delete");
    let success = delete_events
        .iter()
        .find(|event| event["outcome"] == "success" && event["targetId"] == first.as_str())
        .unwrap_or_else(|| panic!("缺少删除成功审计：{delete_audit_text}"));
    assert_eq!(success["action"], "console.backup.delete");
    assert_eq!(success["detail"]["preRestore"], false);
    assert!(success["detail"]["sizeBytes"].as_u64().unwrap() > 0);
    assert!(!delete_audit_text.contains(BACKUP_PASSWORD));
    let (_, failed_events) = audits(port, &admin, "console.backup.delete");
    assert!(failed_events
        .iter()
        .any(|event| event["outcome"] == "failure" && event["detail"]["reason"] == "restore-plan"));
    assert!(failed_events
        .iter()
        .any(|event| event["outcome"] == "failure"
            && event["detail"]["reason"] == "confirm-required"));

    // pre-restore-*：普通确认被拒（受保护），显式 confirmProtected=true 才能删。
    let pre_name = "pre-restore-123";
    write_fake_backup(&site, pre_name, 123, "PRE-RESTORE-MARKER");
    let pre_path = format!("/api/console/backups/{pre_name}");
    let (status, _, body) = http(
        port,
        "DELETE",
        &pre_path,
        Some(&delete_body),
        &admin.headers(),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-protected");
    assert!(site.join("backups").join(pre_name).is_dir());
    let confirm_protected = json!({ "confirm": true, "confirmProtected": true }).to_string();
    let (status, _, body) = http(
        port,
        "DELETE",
        &pre_path,
        Some(&confirm_protected),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    assert!(!site.join("backups").join(pre_name).exists());
    let (delete_audit_text, delete_events) = audits(port, &admin, "console.backup.delete");
    let protected_delete = delete_events
        .iter()
        .find(|event| {
            event["outcome"] == "success"
                && event["targetId"] == pre_name
                && event["detail"]["preRestore"] == true
        })
        .unwrap_or_else(|| panic!("缺少 pre-restore 删除审计：{delete_audit_text}"));
    assert_eq!(protected_delete["detail"]["confirmedProtected"], true);
    assert!(!delete_audit_text.contains("PRE-RESTORE-MARKER"));
    assert!(!delete_audit_text.contains(BACKUP_PASSWORD));

    // 升级回滚点/其他目录未受影响。
    let rollback_sentinel = site.join("data/ops/rollback-points/sentinel");
    fs::create_dir_all(&rollback_sentinel).unwrap();
    fs::write(rollback_sentinel.join("keep.json"), b"{}").unwrap();
    let (_, all_backup_audits) = audits(port, &admin, "console.backup");
    assert!(!all_backup_audits.iter().any(|event| {
        event.to_string().contains(BACKUP_PASSWORD)
            || event.to_string().contains("PRE-RESTORE-MARKER")
    }));
    assert!(rollback_sentinel.join("keep.json").is_file());
    assert!(site.join("victim/keep.txt").is_file());
    assert!(site.join("backups").join(&keep).is_dir());
    let _ = tmp;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retention_policy_persists_previews_cleans_and_protects() {
    let Some((_db, _tmp, site, _guard, port)) =
        setup_site("retention_policy_persists_previews_cleans_and_protects").await
    else {
        return;
    };
    let admin = login(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    let member = create_member(port, &admin);
    let data_dir = site.join("data");
    let now = now_ms();

    // 种子备份：普通（新/旧）、恢复计划引用、恢复前安全备份、定时备份、非备份目录。
    write_fake_backup(&site, "backup-old-a", now - 40 * DAY_MS, "BODY-OLD-A");
    write_fake_backup(&site, "backup-old-b", now - 30 * DAY_MS, "BODY-OLD-B");
    write_fake_backup(&site, "uploaded-old", now - 35 * DAY_MS, "BODY-UPLOADED");
    write_fake_backup(&site, "backup-new", now - DAY_MS, "BODY-NEW");
    write_fake_backup(&site, "backup-plan", now - 50 * DAY_MS, "BODY-PLAN");
    write_fake_backup(&site, "pre-restore-100", now - 60 * DAY_MS, "BODY-PRE");
    write_fake_backup(&site, "scheduled-old", now - 70 * DAY_MS, "BODY-SCHEDULED");
    fs::create_dir_all(site.join("backups/not-a-backup")).unwrap();
    fs::create_dir_all(site.join("victim")).unwrap();
    fs::write(site.join("victim/keep.txt"), b"keep").unwrap();
    let plan = hivepost_server::platform::site_backup::RestorePlan {
        schema: hivepost_server::platform::site_backup::RESTORE_PLAN_SCHEMA,
        backup_name: "backup-plan".to_string(),
        backup_created_at_ms: now - 50 * DAY_MS,
        requested_by: ADMIN_USERNAME.to_string(),
        requested_at_ms: now,
        program_version: "0.4.0".to_string(),
    };
    hivepost_server::platform::site_backup::write_restore_plan(&data_dir, &plan).unwrap();
    let rollback_sentinel = data_dir.join("ops/rollback-points/sentinel");
    fs::create_dir_all(&rollback_sentinel).unwrap();
    fs::write(rollback_sentinel.join("point.json"), b"{}").unwrap();

    let retention_path = "/api/console/backup-retention";
    let preview_path = "/api/console/backup-retention/preview";
    let cleanup_path = "/api/console/backup-retention/cleanup";

    // 初始视图：默认关闭、无候选、受保护清单完整；成员 403。
    let (status, _, body) = http(
        port,
        "GET",
        retention_path,
        None,
        &[("Cookie", member.cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "GET",
        retention_path,
        None,
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let initial = json_body(&body);
    assert_eq!(initial["policy"]["enabled"], false);
    assert_eq!(initial["policy"]["mode"], "count");
    assert_eq!(initial["policy"]["keepCount"], 7);
    assert_eq!(initial["policy"]["keepDays"], 30);
    assert_eq!(initial["limits"]["maxKeepCount"], 100);
    assert_eq!(initial["limits"]["maxKeepDays"], 3650);
    assert_eq!(initial["plan"]["active"], false);
    assert_eq!(initial["plan"]["candidates"], json!([]));
    let protected = initial["plan"]["protected"].as_array().unwrap();
    assert!(protected
        .iter()
        .any(|item| item["name"] == "backup-plan" && item["reason"] == "restore-plan"));
    assert!(protected
        .iter()
        .any(|item| item["name"] == "pre-restore-100" && item["reason"] == "pre-restore"));
    assert!(protected
        .iter()
        .any(|item| item["name"] == "scheduled-old" && item["reason"] == "scheduled"));

    // 只读预览：按份数保留 2 份 → 只命中较旧两个普通备份，不删除、不落盘。
    let count2 = json!({ "enabled": true, "mode": "count", "keepCount": 2, "keepDays": 30 });
    let (status, _, body) = http(
        port,
        "POST",
        preview_path,
        Some(&count2.to_string()),
        &member.headers(),
    );
    assert_eq!(status, 403, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        preview_path,
        Some(&count2.to_string()),
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http(
        port,
        "POST",
        preview_path,
        Some(&count2.to_string()),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    let preview = json_body(&body);
    assert_eq!(preview["plan"]["active"], true);
    let candidate_names: Vec<&str> = preview["plan"]["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(candidate_names, vec!["backup-old-a", "uploaded-old"]);
    assert!(preview["plan"]["candidateBytes"].as_u64().unwrap() > 0);
    for name in [
        "backup-old-a",
        "uploaded-old",
        "backup-old-b",
        "backup-new",
        "backup-plan",
        "pre-restore-100",
        "scheduled-old",
    ] {
        assert!(
            site.join("backups").join(name).is_dir(),
            "预览不得删除 {name}"
        );
    }
    let settings_path = data_dir.join("console/settings.json");
    if let Ok(raw) = fs::read_to_string(&settings_path) {
        assert!(!raw.contains("backupRetention"), "预览不得保存策略：{raw}");
    }
    let (_, retention_audits) = audits(port, &admin, "console.backup.retention");
    assert!(retention_audits.is_empty(), "预览不得写审计");

    // 配置保存：权限/CSRF/非法值拒绝且不改动已存配置。
    let bad_cases = [
        json!({ "enabled": true, "mode": "weeks", "keepCount": 2, "keepDays": 7 }),
        json!({ "enabled": true, "mode": "count", "keepCount": 101, "keepDays": 7 }),
        json!({ "enabled": true, "mode": "days", "keepCount": 2, "keepDays": 3651 }),
    ];
    for bad in bad_cases {
        let (status, _, body) = http(
            port,
            "POST",
            retention_path,
            Some(&bad.to_string()),
            &admin.headers(),
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], "console.backup-retention");
    }
    let (status, _, body) = http(
        port,
        "POST",
        retention_path,
        Some(&count2.to_string()),
        &member.headers(),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        retention_path,
        Some(&count2.to_string()),
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http(
        port,
        "GET",
        retention_path,
        None,
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["policy"]["enabled"], false);

    // 保存成功：响应与持久化一致，写审计。
    let (status, _, body) = http(
        port,
        "POST",
        retention_path,
        Some(&count2.to_string()),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    let saved = json_body(&body);
    assert_eq!(saved["ok"], true);
    assert_eq!(saved["policy"]["enabled"], true);
    assert_eq!(saved["policy"]["mode"], "count");
    assert_eq!(saved["policy"]["keepCount"], 2);
    let settings_text = fs::read_to_string(&settings_path).unwrap();
    assert!(
        settings_text.contains("\"backupRetention\""),
        "{settings_text}"
    );
    assert!(
        settings_text.contains("\"keepCount\": 2"),
        "{settings_text}"
    );
    assert!(!settings_text.contains("BODY-OLD-A"));
    let (_, retention_audits) = audits(port, &admin, "console.backup.retention");
    let saved_audit = retention_audits
        .iter()
        .find(|event| event["outcome"] == "success")
        .unwrap_or_else(|| panic!("缺少保留策略保存审计"));
    assert_eq!(saved_audit["detail"]["mode"], "count");
    assert_eq!(saved_audit["detail"]["keepCount"], 2);
    assert_eq!(saved_audit["detail"]["active"], true);
    let (status, _, body) = http(
        port,
        "GET",
        retention_path,
        None,
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["policy"]["keepCount"], 2);

    // 执行清理：缺确认 400、成员 403、缺 CSRF 403，均不删除。
    let (status, _, body) = http(port, "POST", cleanup_path, Some("{}"), &admin.headers());
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-cleanup");
    let confirm_cleanup = json!({ "confirm": true }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        cleanup_path,
        Some(&confirm_cleanup),
        &member.headers(),
    );
    assert_eq!(status, 403, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        cleanup_path,
        Some(&confirm_cleanup),
        &[("Cookie", admin.cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert!(site.join("backups/backup-old-a").is_dir());

    // 确认清理：只删命中项，受保护备份/非备份目录/回滚点/根外目录保留；写审计且不含正文。
    let (status, _, body) = http(
        port,
        "POST",
        cleanup_path,
        Some(&confirm_cleanup),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    let cleaned = json_body(&body);
    assert_eq!(cleaned["ok"], true);
    let removed: Vec<&str> = cleaned["cleanup"]["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap())
        .collect();
    assert_eq!(removed, vec!["backup-old-a", "uploaded-old"]);
    assert!(cleaned["cleanup"]["removedBytes"].as_u64().unwrap() > 0);
    assert_eq!(cleaned["cleanup"]["protectedCount"], 3);
    for gone in ["backup-old-a", "uploaded-old"] {
        assert!(!site.join("backups").join(gone).exists(), "{gone} 应已删除");
    }
    for kept in [
        "backup-old-b",
        "backup-new",
        "backup-plan",
        "pre-restore-100",
        "scheduled-old",
        "not-a-backup",
    ] {
        assert!(site.join("backups").join(kept).is_dir(), "{kept} 应保留");
    }
    assert!(site.join("victim/keep.txt").is_file());
    assert!(rollback_sentinel.join("point.json").is_file());
    assert!(fs::read_to_string(site.join("backups/.restore-plan.json"))
        .unwrap()
        .contains("backup-plan"));
    let (cleanup_audit_text, cleanup_audits) = audits(port, &admin, "console.backup.cleanup");
    let cleanup_audit = cleanup_audits
        .iter()
        .find(|event| event["outcome"] == "success")
        .unwrap_or_else(|| panic!("缺少清理审计：{cleanup_audit_text}"));
    assert_eq!(
        cleanup_audit["detail"]["removed"],
        json!(["backup-old-a", "uploaded-old"])
    );
    assert_eq!(cleanup_audit["detail"]["removedCount"], 2);
    assert_eq!(cleanup_audit["detail"]["protectedCount"], 3);
    for marker in [
        "BODY-OLD-A",
        "BODY-UPLOADED",
        "BODY-NEW",
        "BODY-PLAN",
        BACKUP_PASSWORD,
    ] {
        assert!(
            !cleanup_audit_text.contains(marker),
            "审计不得泄露 {marker}"
        );
        assert!(!settings_text.contains(marker), "设置不得泄露 {marker}");
    }

    // 按天数：保留 7 天 → 30 天前的 backup-old-b 被清理，1 天前的 backup-new 保留。
    let days7 = json!({ "enabled": true, "mode": "days", "keepCount": 2, "keepDays": 7 });
    let (status, _, body) = http(
        port,
        "POST",
        retention_path,
        Some(&days7.to_string()),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    let days_view = json_body(&body);
    let days_candidates: Vec<&str> = days_view["plan"]["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(days_candidates, vec!["backup-old-b"]);
    let (status, _, body) = http(
        port,
        "POST",
        cleanup_path,
        Some(&confirm_cleanup),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    let body_value = json_body(&body);
    let removed: Vec<&str> = body_value["cleanup"]["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap())
        .collect();
    assert_eq!(removed, vec!["backup-old-b"]);
    assert!(!site.join("backups/backup-old-b").exists());
    for kept in [
        "backup-new",
        "backup-plan",
        "pre-restore-100",
        "scheduled-old",
    ] {
        assert!(site.join("backups").join(kept).is_dir(), "{kept} 应保留");
    }

    // 关闭 / 0 上限：预览无候选，执行清理被拒绝（409）且不删文件。
    let disabled = json!({ "enabled": false, "mode": "count", "keepCount": 0, "keepDays": 7 });
    let (status, _, body) = http(
        port,
        "POST",
        retention_path,
        Some(&disabled.to_string()),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["plan"]["active"], false);
    assert_eq!(json_body(&body)["plan"]["candidates"], json!([]));
    let (status, _, body) = http(
        port,
        "POST",
        cleanup_path,
        Some(&confirm_cleanup),
        &admin.headers(),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-retention");
    let zero = json!({ "enabled": true, "mode": "count", "keepCount": 0, "keepDays": 7 });
    let (status, _, body) = http(
        port,
        "POST",
        preview_path,
        Some(&zero.to_string()),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["plan"]["active"], false);
    assert_eq!(json_body(&body)["plan"]["candidates"], json!([]));
    assert!(site.join("backups/backup-new").is_dir());

    // 定时任务持锁：拒绝清理并保留文件；释放后清理成功。
    write_fake_backup(&site, "backup-locked-old", now - 2 * DAY_MS, "BODY-LOCKED");
    let count1 = json!({ "enabled": true, "mode": "count", "keepCount": 1, "keepDays": 7 });
    let (status, _, body) = http(
        port,
        "POST",
        retention_path,
        Some(&count1.to_string()),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    let guard = hivepost_server::platform::backup_schedule::acquire_schedule_lock(&data_dir)
        .expect("获取定时备份锁");
    let (status, _, body) = http(
        port,
        "POST",
        cleanup_path,
        Some(&confirm_cleanup),
        &admin.headers(),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "console.backup-busy");
    assert!(site.join("backups/backup-locked-old").is_dir());
    drop(guard);
    let (status, _, body) = http(
        port,
        "POST",
        cleanup_path,
        Some(&confirm_cleanup),
        &admin.headers(),
    );
    assert_eq!(status, 200, "{body}");
    let body_value = json_body(&body);
    let removed: Vec<&str> = body_value["cleanup"]["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap())
        .collect();
    assert_eq!(removed, vec!["backup-locked-old"]);
    assert!(site.join("backups/backup-new").is_dir());
}
