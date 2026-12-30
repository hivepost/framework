//! 升级系统 4C-1 · 升级前自动创建回滚点集成测试（真实 PostgreSQL + 站点目录模式）：
//! 升级准备 = 重新校验更新清单（验签/兼容门控）→ 升级锁与事务文件 → 自动开启维护模式 →
//! 自动创建 `trigger: upgrade` 回滚点 → 审计 `system.upgrade.start`；取消升级准备恢复维护状态、
//! 清除事务并保留回滚点并审计 `system.upgrade.fail`；并发准备 409、阻断清单 409 带 blockers、
//! 非管理员 403 与缺 CSRF 403。

mod support;

use hivepost_core::publisher::PublisherSigner;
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

const ADMIN_USERNAME: &str = "upg_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Upgrade-2026";
const ADMIN_EMAIL: &str = "upg_owner@example.com";
const MEMBER_USERNAME: &str = "upg_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Upgrade-2026";
const PLUGIN_ID: &str = "pin-host";
const NOTES_MARKER: &str = "升级说明正文-审计标记-X";
const PACKAGE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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

fn spawn_site(site: &Path, update_key: &str) -> (ServerGuard, u16) {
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
        .env_remove("HIVEPOST_UPDATE_FEED_URL")
        .env("HIVEPOST_UPDATE_PUBLIC_KEY", update_key)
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

fn login(port: u16, username: &str, password: &str) -> (String, String) {
    let body = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&body), &[]);
    assert_eq!(status, 200, "登录失败：{body}");
    let csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    (cookie_from_head(&head), csrf)
}

fn signed_manifest(signer: &PublisherSigner, version: &str, min_from: Option<&str>) -> Value {
    let body = json!({
        "schema": 1,
        "channel": "stable",
        "version": version,
        "minFromVersion": min_from,
        "schemaRange": { "min": 1, "max": 1 },
        "package": {
            "sha256": PACKAGE_SHA,
            "sizeBytes": 1048576,
            "url": "https://example.com/hivepost-server.zip"
        },
        "releaseNotes": NOTES_MARKER,
        "publishedAt": "2026-12-30T10:00:00Z",
        "platforms": ["linux-x64", "windows-x64", "macos-arm64"]
    });
    let mut value = body;
    let signature = signer.sign(&value).unwrap();
    value["signature"] = json!(signature);
    value
}

fn write_pinned_plugin(site: &Path) {
    let root = site.join("plugins").join(PLUGIN_ID);
    fs::create_dir_all(&root).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": PLUGIN_ID,
        "name": "锁定宿主的演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": "^0.4.0",
        "needs": {},
        "data": { "where": "local-vault", "operator": null },
        "permissions": [],
        "requires": [],
        "keeps": []
    });
    fs::write(
        root.join("plugin.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

fn prepare(port: u16, headers: &[(&str, &str)], manifest: Option<&Value>) -> (u16, Value, String) {
    let payload = match manifest {
        Some(manifest) => json!({ "manifest": manifest }),
        None => json!({}),
    }
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/prepare",
        Some(&payload),
        headers,
    );
    let parsed = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
    (status, parsed, body)
}

fn settings(port: u16, admin_cookie: &str) -> Value {
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/settings",
        None,
        &[("Cookie", admin_cookie)],
    );
    assert_eq!(status, 200, "{body}");
    json_body(&body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_prepare_auto_creates_rollback_point_and_abort_restores_state() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 upgrade_prepare_auto_creates_rollback_point_and_abort_restores_state：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    fs::create_dir_all(&site).unwrap();
    write_pinned_plugin(&site);
    let official = PublisherSigner::generate();
    let attacker = PublisherSigner::generate();
    let (_guard, port) = spawn_site(&site, official.public_key_spki());

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "升级准备测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let (admin_cookie, admin_csrf) = login(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let tx_path = site.join("data/ops/upgrade-transaction.json");

    // 1) 初始视图：无升级事务、无回滚点、维护模式关闭。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let view = json_body(&body);
    assert_eq!(view["upgrade"]["inProgress"], false);
    assert!(view["upgrade"]["transaction"].is_null());
    assert_eq!(view["rollback"]["count"], 0);
    assert_eq!(
        settings(port, &admin_cookie)["maintenance"]["enabled"],
        false
    );

    // 2) 错签名清单：预检拒绝，不产生事务/回滚点/维护模式，审计 system.upgrade.start 失败。
    let forged = signed_manifest(&attacker, "0.5.0", Some("0.3.0"));
    let (status, parsed, body) = prepare(port, &admin_headers, Some(&forged));
    assert_eq!(status, 400, "{body}");
    assert_eq!(parsed["code"], "update.signature");
    assert!(!tx_path.exists());
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["rollback"]["count"], 0);
    assert_eq!(
        settings(port, &admin_cookie)["maintenance"]["enabled"],
        false
    );

    // 3) 已安装锁定宿主插件（hostVersion ^0.4.0）：兼容门控阻断（409 update.incompatible 带 blockers）。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&json!({ "sourceId": PLUGIN_ID }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "安装插件失败：{body}");
    let available = signed_manifest(&official, "0.5.0", Some("0.3.0"));
    let (status, parsed, body) = prepare(port, &admin_headers, Some(&available));
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "update.incompatible");
    assert_eq!(parsed["blockers"][0]["id"], PLUGIN_ID);
    assert!(!tx_path.exists());
    assert_eq!(
        settings(port, &admin_cookie)["maintenance"]["enabled"],
        false
    );
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/uninstall"),
        Some("{}"),
        &admin_headers,
    );
    assert!(
        status == 200 || status == 204,
        "卸载插件失败：{status} {body}"
    );

    // 4) 同版本：无需升级（409 upgrade.not-available）。
    let current = env!("CARGO_PKG_VERSION");
    let same = signed_manifest(&official, current, Some("0.3.0"));
    let (status, parsed, body) = prepare(port, &admin_headers, Some(&same));
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.not-available");

    // 5) 有效清单：升级准备成功——事务文件、维护模式、自动创建 trigger=upgrade 回滚点、审计。
    let (status, parsed, body) = prepare(port, &admin_headers, Some(&available));
    assert_eq!(status, 200, "{body}");
    let tx = &parsed["upgrade"]["transaction"];
    assert_eq!(parsed["upgrade"]["inProgress"], true);
    assert_eq!(tx["stage"], "rollback-point-ready");
    assert_eq!(tx["fromVersion"], current);
    assert_eq!(tx["toVersion"], "0.5.0");
    assert_eq!(tx["channel"], "stable");
    assert_eq!(tx["sha256"], PACKAGE_SHA);
    let point_id = tx["rollbackPointId"].as_str().unwrap().to_string();
    assert!(point_id.starts_with("rb-"), "{point_id}");
    assert_eq!(parsed["rollback"]["count"], 1);
    assert_eq!(parsed["rollback"]["latest"]["pointId"], point_id);
    assert_eq!(parsed["rollback"]["latest"]["trigger"], "upgrade");
    assert_eq!(parsed["rollback"]["points"][0]["trigger"], "upgrade");
    assert!(!body.contains("\"token\""), "视图不得暴露升级事务令牌");
    // 更新徽标：升级事务进行中（rollback-point-ready），未到待切换阶段。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/badge",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let badge = json_body(&body);
    assert_eq!(badge["upgradeInProgress"], true, "{body}");
    assert_eq!(badge["transactionStage"], "rollback-point-ready", "{body}");
    assert_eq!(badge["transactionToVersion"], "0.5.0", "{body}");
    assert_eq!(badge["pendingSwitch"], false, "{body}");
    assert_eq!(badge["pendingRestart"], false, "{body}");

    assert!(tx_path.is_file(), "升级事务文件应落盘");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&tx_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "升级事务文件应为 0600");
    }
    let tx_raw = fs::read_to_string(&tx_path).unwrap();
    let tx_json = json_body(&tx_raw);
    assert_eq!(tx_json["schema"], 1);
    assert_eq!(tx_json["token"].as_str().unwrap().len(), 32);
    assert_eq!(tx_json["rollbackPointId"], point_id);
    assert!(
        !badge
            .to_string()
            .contains(tx_json["token"].as_str().unwrap()),
        "徽标不得泄露事务令牌"
    );
    assert!(
        !tx_raw.contains(NOTES_MARKER),
        "升级事务文件不保存更新日志正文"
    );

    let maintenance = settings(port, &admin_cookie)["maintenance"].clone();
    assert_eq!(maintenance["enabled"], true);
    assert_eq!(maintenance["message"], "站点正在升级，请稍候。");

    // 回滚点详情：trigger=upgrade，且校验通过。
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/updates/rollback-points/{point_id}"),
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["point"]["trigger"], "upgrade");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/updates/rollback-points/{point_id}/verify"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["ok"], true);

    // 6) 准备进行中再次准备：409 upgrade.in-progress，不产生第二个回滚点。
    let newer = signed_manifest(&official, "0.5.1", Some("0.3.0"));
    let (status, parsed, body) = prepare(port, &admin_headers, Some(&newer));
    assert_eq!(status, 409, "{body}");
    assert_eq!(parsed["code"], "upgrade.in-progress");
    assert_eq!(
        settings(port, &admin_cookie)["maintenance"]["enabled"],
        true
    );

    // 7) 取消升级准备：恢复维护状态、清除升级事务、保留已创建的升级回滚点。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let aborted = json_body(&body);
    assert_eq!(aborted["upgrade"]["inProgress"], false);
    assert!(aborted["upgrade"]["transaction"].is_null());
    assert_eq!(aborted["rollback"]["count"], 1);
    assert_eq!(aborted["rollback"]["latest"]["pointId"], point_id);
    assert!(!tx_path.exists(), "取消后升级事务文件应清除");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/updates/badge",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let badge = json_body(&body);
    assert_eq!(badge["upgradeInProgress"], false, "{body}");
    assert!(badge["transactionStage"].is_null(), "{body}");
    assert_eq!(badge["pendingSwitch"], false, "{body}");
    assert_eq!(
        settings(port, &admin_cookie)["maintenance"]["enabled"],
        false
    );
    assert!(
        site.join("data/ops/rollback-points")
            .join(&point_id)
            .join("manifest.json")
            .is_file(),
        "取消升级准备不得删除已创建的升级回滚点"
    );

    // 再次取消：409 upgrade.none。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "upgrade.none");

    // 8) 准备前已有自定义维护模式：准备期间改为升级提示，取消后还原为原状态与原文案。
    let custom_maintenance =
        json!({ "enabled": true, "message": "维护窗口-升级准备前" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&custom_maintenance),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, parsed, body) = prepare(port, &admin_headers, Some(&newer));
    assert_eq!(status, 200, "{body}");
    assert_eq!(parsed["upgrade"]["transaction"]["toVersion"], "0.5.1");
    assert_eq!(parsed["rollback"]["count"], 2);
    assert_eq!(parsed["rollback"]["latest"]["trigger"], "upgrade");
    let during = settings(port, &admin_cookie)["maintenance"].clone();
    assert_eq!(during["enabled"], true);
    assert_eq!(during["message"], "站点正在升级，请稍候。");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let after = settings(port, &admin_cookie)["maintenance"].clone();
    assert_eq!(after["enabled"], true);
    assert_eq!(after["message"], "维护窗口-升级准备前");
    // 关闭维护模式。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&json!({ "enabled": false }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 9) 请求体校验。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/prepare",
        Some("{\"unknown\":1}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "update.request");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{\"unknown\":1}"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "update.request");

    // 10) 审计：system.upgrade.start 成功/失败、system.upgrade.fail 取消记录、回滚点 create(trigger=upgrade)；
    //     审计不含更新日志正文与升级事务令牌。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.start",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    let starts = json_body(&body);
    let start_events = starts["events"].as_array().unwrap();
    assert!(
        start_events
            .iter()
            .any(|event| event["outcome"] == "success"
                && event["detail"]["stage"] == "rollback-point-ready"
                && event["detail"]["rollbackPointId"] == point_id),
        "{body}"
    );
    assert!(
        start_events
            .iter()
            .any(|event| event["outcome"] == "failure"
                && event["detail"]["code"] == "update.signature"),
        "{body}"
    );
    assert!(
        start_events
            .iter()
            .any(|event| event["outcome"] == "failure"
                && event["detail"]["code"] == "update.incompatible"),
        "{body}"
    );
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.fail",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"reason\":\"aborted\""), "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?action=system.upgrade.rollback",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"trigger\":\"upgrade\""), "{body}");
    let (status, _, audit_all) = http(
        port,
        "GET",
        "/api/console/audit?limit=100",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{audit_all}");
    assert!(
        !audit_all.contains(NOTES_MARKER),
        "审计不得包含更新日志正文"
    );
    assert!(
        !audit_all.contains(tx_json["token"].as_str().unwrap()),
        "审计不得包含升级事务令牌"
    );

    // 11) 成员 403 与缺 CSRF 403。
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
    let (member_cookie, member_csrf) = login(port, MEMBER_USERNAME, MEMBER_PASSWORD);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, parsed, body) = prepare(port, &member_headers, Some(&available));
    assert_eq!(status, 403, "{body}");
    assert_eq!(parsed["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/prepare",
        Some(&json!({ "manifest": available }).to_string()),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/updates/upgrade/abort",
        Some("{}"),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
}
