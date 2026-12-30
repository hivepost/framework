//! 定时备份调度集成测试：真实 PostgreSQL 站点上运行
//! `hivepost-server-ops backup-scheduled`（一次性执行器），验证失败写状态、成功备份 +
//! 校验 + 状态 + 保留清理（只删 scheduled-*、保护恢复计划引用的备份）、并发锁与参数校验，
//! 以及控制台调度接口读取真实状态。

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
const BACKUP_PASSWORD: &str = "Backup-Pass-Auth-2026!";
const SITE_NAME: &str = "定时备份测试站";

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
                .filter(|entry| entry.path().is_dir())
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn scheduled_names(site: &Path) -> Vec<String> {
    backup_names(site)
        .into_iter()
        .filter(|name| name.starts_with("scheduled-"))
        .collect()
}

fn write_fake_backup(site: &Path, name: &str, created_ms: u64) {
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
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_backup_cli_creates_verifies_records_prunes_and_locks() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 scheduled_backup_cli_creates_verifies_records_prunes_and_locks：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);
    let fake = support::smtp::spawn_fake_smtp("unused", "unused");

    // 1) 安装站点 + 管理员登录（TOTP）+ 初始化保险柜（备份口令与保险柜口令一致）。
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
    let vault_body = json!({ "password": BACKUP_PASSWORD }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/vault/create",
        Some(&vault_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "初始化保险柜失败：{body}");

    let password_file = tmp.path().join("backup-password.txt");
    fs::write(&password_file, format!("{BACKUP_PASSWORD}\n")).unwrap();
    let wrong_file = tmp.path().join("wrong-password.txt");
    fs::write(&wrong_file, "Wrong-Pass-Auth-2026\n").unwrap();
    let data_dir = site.join("data");

    // 配置 SMTP 与通知接收邮箱：定时备份失败时应发出失败通知邮件。
    let smtp_body = json!({
        "host": "127.0.0.1",
        "port": fake.port,
        "security": "none",
        "username": "",
        "password": "",
        "clearPassword": false,
        "fromAddress": "noreply@example.com",
        "fromName": "备份通知",
        "notifyAddress": "ops-alerts@example.com",
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/smtp",
        Some(&smtp_body),
        &admin_headers,
    );
    assert_eq!(status, 200, "保存 SMTP 配置失败：{body}");
    assert_eq!(
        json_body(&body)["config"]["notifyAddress"],
        "ops-alerts@example.com"
    );

    // 2) 错口令：非零退出，失败状态落盘（只含白名单错误码），不产生 scheduled-* 备份。
    let (ok, stdout, stderr) = run_ops(&[
        "backup-scheduled",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        wrong_file.to_str().unwrap(),
        "--retention",
        "2",
    ]);
    assert!(!ok, "错口令不应成功：{stdout}");
    assert!(stderr.contains("server-backup."), "{stderr}");
    assert!(scheduled_names(&site).is_empty());
    let failed = hivepost_server::platform::backup_status::load_backup_status(&data_dir);
    assert!(failed.configured);
    assert_eq!(failed.last_attempt_ok, Some(false));
    let failure_code = failed.last_failure_code.clone().unwrap();
    assert!(failure_code.starts_with("server-backup."), "{failure_code}");
    assert_eq!(failed.last_success_at_ms, None);
    assert_eq!(failed.backup_id, None);
    assert!(failed.duration_ms.is_some());
    // 失败通知：邮件已发出，通知日志记录成功投递且不含口令。
    let sent = fake.messages();
    assert_eq!(sent.len(), 1, "定时备份失败应发送一封通知邮件");
    let (_, encoded_body) = sent[0].split_once("\r\n\r\n").expect("通知邮件应有头/体");
    let joined: String = encoded_body
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .collect();
    let decoded = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(joined)
            .expect("通知正文应为 base64"),
    )
    .expect("通知正文应为 UTF-8");
    assert!(decoded.contains(SITE_NAME), "{decoded}");
    assert!(decoded.contains("错误码："), "{decoded}");
    assert!(decoded.contains(&failure_code), "{decoded}");
    assert!(!decoded.contains("Wrong-Pass-Auth-2026"), "{decoded}");
    assert!(!sent[0].contains("Wrong-Pass-Auth-2026"));
    let notify_raw =
        fs::read_to_string(hivepost_server::platform::notify::log_path(&data_dir)).unwrap();
    let last_notify: Value =
        serde_json::from_str(notify_raw.lines().last().expect("通知日志应有一条记录")).unwrap();
    assert_eq!(last_notify["kind"], "backup.scheduled.failed");
    assert_eq!(last_notify["status"], "sent");
    assert_eq!(last_notify["recipient"], "ops-alerts@example.com");
    assert!(last_notify["messageId"].as_str().unwrap().starts_with('<'));

    // 3) 正口令：创建 scheduled-* → 只读校验 → 写成功状态；保留上次失败历史。
    let (ok, stdout, stderr) = run_ops(&[
        "backup-scheduled",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--retention",
        "2",
    ]);
    assert!(ok, "backup-scheduled 失败：{stderr}\n{stdout}");
    let report = json_body(&stdout);
    assert_eq!(report["ok"], true);
    // 成功不发送失败通知。
    assert_eq!(fake.messages().len(), 1);
    assert_eq!(report["verified"], true);
    assert_eq!(report["statusWritten"], true);
    assert_eq!(report["retention"], 2);
    assert_eq!(report["pruned"], json!([]));
    let first_name = report["backupName"].as_str().unwrap().to_string();
    assert!(first_name.starts_with("scheduled-"), "{first_name}");
    let first_dir = site.join("backups").join(&first_name);
    assert!(first_dir.join("manifest.json").is_file());
    assert!(first_dir.join("platform.enc").is_file());
    assert!(first_dir.join("kernel.hpbak").is_file());
    let success = hivepost_server::platform::backup_status::load_backup_status(&data_dir);
    assert!(success.configured);
    assert_eq!(success.last_attempt_ok, Some(true));
    assert_eq!(success.backup_id.as_deref(), Some(first_name.as_str()));
    assert_eq!(success.verified, Some(true));
    assert!(success.last_success_at_ms.is_some());
    assert!(success.last_failure_at_ms.is_some());
    assert_eq!(
        success.last_failure_code.as_deref(),
        Some(failure_code.as_str())
    );

    // 4) 保留清理：保留 1 份 → 最旧的 scheduled-* 被删；手动/恢复前备份不受影响。
    write_fake_backup(&site, "backup-manual", 10);
    write_fake_backup(&site, "pre-restore-old", 11);
    write_fake_backup(&site, "uploaded-old", 12);
    let (ok, stdout, stderr) = run_ops(&[
        "backup-scheduled",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--retention",
        "1",
    ]);
    assert!(ok, "第二次 backup-scheduled 失败：{stderr}\n{stdout}");
    let second = json_body(&stdout);
    let second_name = second["backupName"].as_str().unwrap().to_string();
    assert_ne!(second_name, first_name);
    assert_eq!(second["pruned"], json!([first_name]));
    assert!(!first_dir.exists(), "旧 scheduled-* 应被清理");
    assert_eq!(scheduled_names(&site), vec![second_name.clone()]);
    for kept in ["backup-manual", "pre-restore-old", "uploaded-old"] {
        assert!(
            site.join("backups").join(kept).is_dir(),
            "{kept} 不应被保留清理触碰"
        );
    }

    // 5) 恢复计划引用的备份受保护：即使超出保留份数也不删，且不占保留名额。
    let plan = hivepost_server::platform::site_backup::RestorePlan {
        schema: hivepost_server::platform::site_backup::RESTORE_PLAN_SCHEMA,
        backup_name: second_name.clone(),
        backup_created_at_ms: 1,
        requested_by: "owner".to_string(),
        requested_at_ms: 1,
        program_version: "0.3.2".to_string(),
    };
    hivepost_server::platform::site_backup::write_restore_plan(&data_dir, &plan).unwrap();
    let (ok, stdout, stderr) = run_ops(&[
        "backup-scheduled",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--retention",
        "1",
    ]);
    assert!(ok, "第三次 backup-scheduled 失败：{stderr}\n{stdout}");
    let third = json_body(&stdout);
    let third_name = third["backupName"].as_str().unwrap().to_string();
    assert_eq!(third["pruned"], json!([]));
    assert!(
        site.join("backups").join(&second_name).is_dir(),
        "计划引用的备份不得删除"
    );
    assert!(site.join("backups").join(&third_name).is_dir());
    // 清掉计划后再跑：旧备份（不再受保护）被清理，只留最新一份。
    assert!(hivepost_server::platform::site_backup::clear_restore_plan(
        &data_dir
    ));
    let (ok, stdout, stderr) = run_ops(&[
        "backup-scheduled",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--retention",
        "1",
    ]);
    assert!(ok, "第四次 backup-scheduled 失败：{stderr}\n{stdout}");
    let fourth = json_body(&stdout);
    let fourth_name = fourth["backupName"].as_str().unwrap().to_string();
    // 计划清除后两份旧备份都超出保留份数（按从新到旧删除），只留最新一份。
    assert_eq!(fourth["pruned"], json!([third_name, second_name]));
    assert_eq!(scheduled_names(&site), vec![fourth_name.clone()]);

    // 6) 并发锁：另一个任务持锁时跳过（不写状态、不建备份）；参数校验失败也不写状态。
    let status_before = hivepost_server::platform::backup_status::load_backup_status(&data_dir);
    let lock =
        hivepost_server::platform::backup_schedule::acquire_schedule_lock(&data_dir).unwrap();
    let (ok, stdout, stderr) = run_ops(&[
        "backup-scheduled",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
    ]);
    assert!(!ok, "{stdout}");
    assert!(stderr.contains("backup.scheduled-busy"), "{stderr}");
    drop(lock);
    let status_after_lock = hivepost_server::platform::backup_status::load_backup_status(&data_dir);
    assert_eq!(status_after_lock, status_before, "锁冲突不应改动备份状态");
    assert_eq!(scheduled_names(&site), vec![fourth_name.clone()]);

    let (ok, _, stderr) = run_ops(&[
        "backup-scheduled",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--retention",
        "0",
    ]);
    assert!(!ok);
    assert!(stderr.contains("retention"), "{stderr}");
    let (ok, _, stderr) = run_ops(&[
        "backup-scheduled",
        "--password-file",
        password_file.to_str().unwrap(),
    ]);
    assert!(!ok);
    assert!(stderr.contains("--site-dir"), "{stderr}");
    assert_eq!(
        hivepost_server::platform::backup_status::load_backup_status(&data_dir),
        status_before,
        "参数校验失败不应改动备份状态"
    );

    // 7) 控制台调度视图读取真实状态：最近成功为最新 scheduled-*，计划不告警；
    //    启用 24h 后下次预计 = 最近尝试 + 24h。
    let enable = json!({ "enabled": true, "intervalHours": 24, "retention": 3 }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/backup-schedule",
        Some(&enable),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["schedule"]["enabled"], true);
    assert_eq!(view["status"]["configured"], true);
    assert_eq!(view["status"]["lastAttemptOk"], true);
    assert_eq!(view["status"]["backupId"], fourth_name.as_str());
    assert_eq!(view["plan"]["stale"], false);
    assert_eq!(view["plan"]["warnings"], json!([]));
    let last_attempt = view["status"]["lastAttemptAtMs"].as_i64().unwrap();
    assert_eq!(
        view["plan"]["nextDueAtMs"].as_i64().unwrap(),
        last_attempt + 24 * 3_600_000
    );
    let service = view["deploy"]["systemdService"].as_str().unwrap();
    assert!(service.contains("--retention 3"), "{service}");
    assert!(service.contains("--site-dir"), "{service}");
    assert!(!view.to_string().contains(BACKUP_PASSWORD));

    // 8) 通用任务调度：控制台视图、到期执行、显式执行、跳过与错误路径。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/tasks",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let tasks_view = json_body(&body);
    let tasks = tasks_view["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 4, "{tasks:?}");
    let update_auto_task = tasks
        .iter()
        .find(|task| task["id"] == "update.auto")
        .unwrap();
    assert_eq!(
        update_auto_task["enabled"], false,
        "自动安全更新默认关闭，未显式开启时不启用"
    );
    let agent_task = tasks
        .iter()
        .find(|task| task["id"] == "agent.scheduled")
        .unwrap();
    assert_eq!(
        agent_task["enabled"], false,
        "未定义启用的 Agent 定时任务时默认关闭"
    );
    let backup_task = tasks
        .iter()
        .find(|task| task["id"] == "backup.scheduled")
        .unwrap();
    assert_eq!(backup_task["enabled"], true);
    assert_eq!(backup_task["intervalHours"], 24);
    assert_eq!(backup_task["retention"], 3);
    assert_eq!(backup_task["due"], false, "刚完成过定时备份，未到下一次");
    assert!(backup_task["lastRun"]["lastOutcome"] == "success");
    let compact_task = tasks
        .iter()
        .find(|task| task["id"] == "notifications.compact")
        .unwrap();
    assert_eq!(compact_task["enabled"], true);
    assert_eq!(compact_task["needsPassword"], false);
    assert_eq!(compact_task["due"], true);
    let due_command = tasks_view["deploy"]["dueCommand"].as_str().unwrap();
    assert!(due_command.contains("task-run --site-dir"), "{due_command}");
    assert!(due_command.contains("--due-only"), "{due_command}");
    assert!(!tasks_view.to_string().contains(BACKUP_PASSWORD));

    // 到期执行：通知整理运行，未到期的备份跳过；退出码 0。
    let (ok, stdout, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--due-only",
    ]);
    assert!(ok, "task-run --due-only 失败：{stderr}\n{stdout}");
    let due_report = json_body(&stdout);
    assert_eq!(due_report["ok"], true);
    let due_tasks = due_report["tasks"].as_array().unwrap();
    let skipped_backup = due_tasks
        .iter()
        .find(|task| task["taskId"] == "backup.scheduled")
        .unwrap();
    assert_eq!(skipped_backup["ran"], false);
    assert_eq!(skipped_backup["skippedReason"], "not_due");
    let ran_compact = due_tasks
        .iter()
        .find(|task| task["taskId"] == "notifications.compact")
        .unwrap();
    assert_eq!(ran_compact["ran"], true);
    assert_eq!(ran_compact["ok"], true);
    assert_eq!(ran_compact["runRecorded"], true);
    let task_runs_raw = fs::read_to_string(data_dir.join("ops/task-runs.json")).unwrap();
    let task_runs: Value = serde_json::from_str(&task_runs_raw).unwrap();
    assert_eq!(task_runs["schema"], 1);
    assert_eq!(
        task_runs["tasks"]["notifications.compact"]["lastOutcome"],
        "success"
    );
    let events_raw = fs::read_to_string(data_dir.join("ops/events.jsonl")).unwrap();
    assert!(events_raw.contains("\"task.succeeded\""), "{events_raw}");
    assert!(
        events_raw.contains("\"backup.scheduled.failed\""),
        "{events_raw}"
    );
    assert!(
        events_raw.contains("\"backup.scheduled.succeeded\""),
        "{events_raw}"
    );

    // 再次到期执行：通知整理也不到期，全部跳过。
    let (ok, stdout, _) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--due-only",
    ]);
    assert!(ok);
    let again = json_body(&stdout);
    assert!(again["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|task| task["ran"] == false));
    assert!(again["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|task| task["skippedReason"] == "not_due" || task["skippedReason"] == "disabled"));

    // 显式执行备份任务（忽略到期判断），成功后不发送失败邮件。
    let (ok, stdout, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--task",
        "backup.scheduled",
    ]);
    assert!(
        ok,
        "task-run --task backup.scheduled 失败：{stderr}\n{stdout}"
    );
    let forced = json_body(&stdout);
    let forced_backup = &forced["tasks"][0];
    assert_eq!(forced_backup["taskId"], "backup.scheduled");
    assert_eq!(forced_backup["ran"], true);
    assert_eq!(forced_backup["ok"], true);
    assert_eq!(forced_backup["runRecorded"], true);
    assert!(forced_backup["summary"]
        .as_str()
        .unwrap()
        .contains("已创建并校验备份"));
    assert!(forced_backup["detail"]["backupName"]
        .as_str()
        .unwrap()
        .starts_with("scheduled-"));
    assert_eq!(fake.messages().len(), 1, "成功备份不发送失败通知");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/tasks",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let refreshed = json_body(&body);
    let refreshed_backup = refreshed["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["id"] == "backup.scheduled")
        .unwrap();
    assert_eq!(refreshed_backup["due"], false);
    assert_eq!(refreshed_backup["lastRun"]["lastOutcome"], "success");
    assert!(refreshed["recentEvents"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["kind"] == "task.succeeded"));

    // 显式 + --due-only：刚跑过，跳过 not_due。
    let (ok, stdout, _) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--task",
        "backup.scheduled",
        "--due-only",
    ]);
    assert!(ok);
    let forced_due = json_body(&stdout);
    assert_eq!(forced_due["tasks"][0]["ran"], false);
    assert_eq!(forced_due["tasks"][0]["skippedReason"], "not_due");

    // 缺少口令：显式执行备份任务返回非零并给出错误码。
    let (ok, stdout, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--task",
        "backup.scheduled",
    ]);
    assert!(!ok, "{stdout}");
    let missing_password = json_body(&stdout);
    assert_eq!(missing_password["ok"], false);
    assert_eq!(
        missing_password["tasks"][0]["errorCode"],
        "task.password-required"
    );
    assert!(stderr.contains("task.password-required"), "{stderr}");
    assert!(!stdout.contains(BACKUP_PASSWORD) && !stderr.contains(BACKUP_PASSWORD));

    // 未知任务报错。
    let (ok, _, stderr) = run_ops(&[
        "task-run",
        "--site-dir",
        site.to_str().unwrap(),
        "--task",
        "no.such.task",
    ]);
    assert!(!ok);
    assert!(stderr.contains("task.not-found"), "{stderr}");
}
