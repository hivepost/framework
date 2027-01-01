//! C1-B 媒体/附件与备份衔接验收（真实 PostgreSQL + 站点进程 + ops 恢复）：
//! 上传嗅探/拒绝活动内容/尺寸变体/重复内容去重/公开不可变缓存与 304 → 内容封面与正文图片块渲染
//! （srcset + og:image）→ 引用中禁止删除与孤儿清理 → 整站备份包含媒体对象闭包并可在干净恢复后
//! 继续公开访问；缺 CSRF、成员 403。

mod support;

use serde_json::{json, Value};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "media_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Media-2026";
const ADMIN_EMAIL: &str = "media_owner@example.com";
const MEMBER_USERNAME: &str = "media_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Media-2026";
const VAULT_PASSWORD: &str = "Media-Backup-Pass-2026!";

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

fn make_png(width: u32, height: u32) -> Vec<u8> {
    let image = image::RgbImage::from_fn(width, height, |x, y| {
        image::Rgb([
            ((x * 3) % 251) as u8,
            ((y * 5) % 241) as u8,
            ((x + y) % 239) as u8,
        ])
    });
    let mut out = Vec::new();
    image
        .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn media_library_variants_content_and_backup_roundtrip() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 media_library_variants_content_and_backup_roundtrip：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "媒体测试站点",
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
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    let (status, _, body) = http_json(port, "GET", "/api/console/content/media", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["assets"].as_array().unwrap().len(), 0);
    assert_eq!(json_body(&body)["usage"]["count"], 0);

    // 1) 上传 600×300 PNG（生成 480w 小图变体）+ 重复内容去重。
    let png = make_png(600, 300);
    let alt_query = "%E5%88%9D%E5%A7%8B%20alt";
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        &format!("/api/console/content/media/upload?filename=cover.png&alt={alt_query}"),
        Some(&png),
        Some("application/octet-stream"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(status, 200, "{body}");
    let upload = json_body(&body);
    assert_eq!(upload["duplicate"], false);
    let asset = upload["asset"].clone();
    let media_id = asset["id"].as_str().unwrap().to_string();
    let image_sha = asset["sha256"].as_str().unwrap().to_string();
    assert_eq!(asset["mime"], "image/png");
    assert_eq!(asset["width"], 600);
    assert_eq!(asset["height"], 300);
    assert_eq!(asset["alt"], "初始 alt");
    assert_eq!(asset["usedBy"], 0);
    let variants = asset["variants"].as_array().unwrap();
    assert_eq!(variants.len(), 1, "{asset}");
    assert_eq!(variants[0]["name"], "small");
    assert_eq!(variants[0]["width"], 480);
    assert_eq!(variants[0]["height"], 240);
    let small_sha = variants[0]["sha256"].as_str().unwrap().to_string();
    assert!(site
        .join("data/media/objects")
        .join(&image_sha[..2])
        .join(&image_sha)
        .is_file());

    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=again.png",
        Some(&png),
        Some("application/octet-stream"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["duplicate"], true);
    assert_eq!(json_body(&body)["asset"]["id"], media_id.as_str());

    // 2) 拒绝活动内容、空文件、缺 CSRF、超限；允许纯文本附件。
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=evil.svg",
        Some(b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"),
        Some("application/octet-stream"),
        &admin_headers,
    );
    assert_eq!(status, 400, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(
        json_body(&String::from_utf8_lossy(&bytes))["code"],
        "content.media-type"
    );
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=empty.txt",
        Some(b""),
        Some("application/octet-stream"),
        &admin_headers,
    );
    assert_eq!(status, 400);
    assert_eq!(
        json_body(&String::from_utf8_lossy(&bytes))["code"],
        "content.media-empty"
    );
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=x.txt",
        Some(b"hello"),
        Some("application/octet-stream"),
        &admin_only,
    );
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(
        json_body(&String::from_utf8_lossy(&bytes))["code"],
        "auth.csrf"
    );
    let oversized = vec![0u8; 8 * 1024 * 1024 + 16];
    let (status, _, _) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=big.txt",
        Some(&oversized),
        Some("application/octet-stream"),
        &admin_headers,
    );
    assert!(
        status == 413 || status == 400,
        "超限上传应被拒绝，实际 {status}"
    );
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=note.md",
        Some("附件说明文档".as_bytes()),
        Some("application/octet-stream"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(status, 200, "{body}");
    let text_asset = json_body(&body)["asset"].clone();
    let text_id = text_asset["id"].as_str().unwrap().to_string();
    let text_sha = text_asset["sha256"].as_str().unwrap().to_string();
    assert_eq!(text_asset["mime"], "text/markdown");
    assert_eq!(text_asset["width"], Value::Null);

    // 3) 公开媒体服务：不可变缓存、内容类型、附件下载策略、变体与 304。
    let (status, head, bytes) =
        http_raw(port, "GET", &format!("/media/{image_sha}"), None, None, &[]);
    assert_eq!(status, 200);
    assert_eq!(bytes, png, "公开服务应返回原始字节");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("content-type: image/png"), "{head}");
    assert!(
        lower.contains("cache-control: public, max-age=31536000, immutable"),
        "{head}"
    );
    assert!(lower.contains("content-disposition: inline"), "{head}");
    assert!(lower.contains("x-content-type-options: nosniff"), "{head}");
    let etag = head
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("etag:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default();
    assert!(etag.contains(&image_sha), "{head}");
    let (status, head304, body304) = http_raw(
        port,
        "GET",
        &format!("/media/{image_sha}"),
        None,
        None,
        &[("If-None-Match", etag.as_str())],
    );
    assert_eq!(status, 304, "{head304}");
    assert!(body304.is_empty());
    let (status, head, bytes) =
        http_raw(port, "GET", &format!("/media/{small_sha}"), None, None, &[]);
    assert_eq!(status, 200);
    assert!(head
        .to_ascii_lowercase()
        .contains("content-type: image/png"));
    let decoded = image::load_from_memory(&bytes).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (480, 240));
    let (status, head, bytes) =
        http_raw(port, "GET", &format!("/media/{text_sha}"), None, None, &[]);
    assert_eq!(status, 200);
    assert_eq!(bytes, "附件说明文档".as_bytes());
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("content-type: text/markdown"), "{head}");
    assert!(
        lower.contains("content-disposition: attachment;"),
        "非图片附件应强制下载：{head}"
    );
    let (status, _, _) = http_raw(port, "GET", "/media/not-a-sha", None, None, &[]);
    assert_eq!(status, 404);

    // 4) 元数据更新与校验。
    let (status, _, body) = http_json(
        port,
        "POST",
        &format!("/api/console/content/media/{media_id}"),
        Some(&json!({ "alt": "更新后的 alt" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["asset"]["alt"], "更新后的 alt");
    let (status, _, body) = http_json(
        port,
        "POST",
        &format!("/api/console/content/media/{media_id}"),
        Some(&json!({ "alt": "bad\u{0007}alt" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");

    // 5) 内容引用：封面图 + 正文图片块（srcset + og:image）；引用中禁止删除。
    let entry_payload = json!({
        "typeKey": "post",
        "title": "带封面的图文",
        "slug": "with-media",
        "excerpt": "媒体闭环验收",
        "body": format!("## 图文\n\n正文段落。\n\n![示意图](/media/{image_sha})"),
        "fields": { "subtitle": "媒体副标题" },
        "termIds": [],
        "featuredMediaId": media_id,
        "status": "published"
    });
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&entry_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let entry = json_body(&body)["entry"].clone();
    let entry_id = entry["id"].as_str().unwrap().to_string();
    assert_eq!(entry["featuredMediaId"], media_id.as_str());
    assert_eq!(entry["featuredMedia"]["sha256"], image_sha.as_str());

    let (status, head, body) = http_json(port, "GET", "/c/post/with-media", None, &[]);
    assert_eq!(status, 200, "{body}");
    let lower_head = head.to_ascii_lowercase();
    assert!(lower_head.contains("cache-control: public, max-age=0, must-revalidate"));
    assert!(
        body.contains(&format!(
            "<meta property=\"og:image\" content=\"http://127.0.0.1:{port}/media/{image_sha}\">"
        )),
        "{body}"
    );
    assert!(
        body.contains("<meta name=\"twitter:card\" content=\"summary_large_image\">"),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<img class=\"hp-image\" src=\"/media/{image_sha}\" alt=\"更新后的 alt\" width=\"600\" height=\"300\" srcset=\"/media/{small_sha} 480w, /media/{image_sha} 600w\" sizes=\"(max-width: 720px) 100vw, 720px\""
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<img class=\"hp-image\" src=\"/media/{image_sha}\" alt=\"示意图\""
        )),
        "{body}"
    );

    let (status, _, body) = http_json(port, "GET", "/api/console/content/media", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    let listed = json_body(&body);
    let image_entry = listed["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == media_id.as_str())
        .unwrap();
    assert_eq!(image_entry["usedBy"], 1);

    let (status, _, body) = http_json(
        port,
        "DELETE",
        &format!("/api/console/content/media/{media_id}"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "content.media-in-use");

    // 正文引用不存在的图片 / 封面用非图片资产均拒绝。
    let mut bad_body = entry_payload.clone();
    bad_body["slug"] = json!("bad-image");
    bad_body["body"] = json!(format!("![x](/media/{})", "0".repeat(64)));
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&bad_body.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.media");
    let mut bad_featured = entry_payload.clone();
    bad_featured["slug"] = json!("bad-featured");
    bad_featured["featuredMediaId"] = json!(text_id);
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&bad_featured.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.media");

    // 6) 删除未被引用的附件（文件与公开地址一起失效）；孤儿清理保留被引用图片。
    let (status, _, body) = http_json(
        port,
        "DELETE",
        &format!("/api/console/content/media/{text_id}"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = http_raw(port, "GET", &format!("/media/{text_sha}"), None, None, &[]);
    assert_eq!(status, 404);
    assert!(!site
        .join("data/media/objects")
        .join(&text_sha[..2])
        .join(&text_sha)
        .exists());

    let orphan_png = make_png(64, 48);
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=orphan.png",
        Some(&orphan_png),
        Some("application/octet-stream"),
        &admin_headers,
    );
    let body = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(status, 200, "{body}");
    let orphan_sha = json_body(&body)["asset"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/content/media/cleanup",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["removed"], 1);
    let (status, _, _) = http_raw(
        port,
        "GET",
        &format!("/media/{orphan_sha}"),
        None,
        None,
        &[],
    );
    assert_eq!(status, 404);
    let (status, _, _) = http_raw(port, "GET", &format!("/media/{image_sha}"), None, None, &[]);
    assert_eq!(status, 200, "被引用图片不得被清理");

    // 成员 403。
    let create_member = json!({
        "username": MEMBER_USERNAME,
        "password": MEMBER_PASSWORD,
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
    let member_cookie = cookie_from_head(&head);
    let (status, _, body) = http_json(
        port,
        "GET",
        "/api/console/content/media",
        None,
        &[("Cookie", member_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");

    // 7) 整站备份：覆盖媒体平台表（30 表）与 media/objects 闭包；恢复后公开内容与媒体仍可用。
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/vault/create",
        Some(&json!({ "password": VAULT_PASSWORD }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "初始化保险柜失败：{body}");
    let (status, _, body) = http_json(
        port,
        "POST",
        "/api/console/backups",
        Some(&json!({ "password": VAULT_PASSWORD }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建备份失败：{body}");
    let backup_name = json_body(&body)["backup"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    let backup_dir = site.join("backups").join(&backup_name);
    assert!(backup_dir
        .join("media/objects")
        .join(&image_sha[..2])
        .join(&image_sha)
        .is_file());
    let (status, _, body) = http_json(
        port,
        "POST",
        &format!("/api/console/backups/{backup_name}/verify"),
        Some(&json!({ "password": VAULT_PASSWORD }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "校验备份失败：{body}");
    let verified = json_body(&body);
    assert_eq!(verified["report"]["platform"]["schemaVersion"], 16);
    assert_eq!(
        verified["report"]["platform"]["tables"]["media_assets"], 1,
        "{body}"
    );
    assert!(verified["report"]["media"]["files"].as_u64().unwrap() >= 2);
    assert!(verified["report"]["media"]["bytes"].as_u64().unwrap() >= 2);
    assert_eq!(
        verified["report"]["media"]["sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    // 备份后撤回内容（公开 404），停服并做离线整站恢复。
    let (status, _, body) = http_json(
        port,
        "POST",
        &format!("/api/console/content/entries/{entry_id}/status"),
        Some(&json!({ "status": "draft" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    drop(guard);

    let password_file = tmp.path().join("media-backup-password.txt");
    fs::write(&password_file, format!("{VAULT_PASSWORD}\n")).unwrap();
    let (ok, stdout, stderr) = run_ops(&[
        "verify",
        backup_dir.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
    ]);
    assert!(ok, "离线校验失败：{stderr}\n{stdout}");
    let verify_cli: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verify_cli["media"]["files"].as_u64().unwrap(), 2);
    let (ok, stdout, stderr) = run_ops(&[
        "restore-site",
        backup_dir.to_str().unwrap(),
        "--site-dir",
        site.to_str().unwrap(),
        "--password-file",
        password_file.to_str().unwrap(),
        "--skip-pre-restore-backup",
    ]);
    assert!(ok, "整站恢复失败：{stderr}\n{stdout}");

    let (_guard2, port2) = spawn_site(&site);
    let (status, _, body) = http_json(port2, "GET", "/c/post/with-media", None, &[]);
    assert_eq!(status, 200, "恢复后公开内容应可访问：{body}");
    assert!(body.contains("/media/"), "{body}");
    let (status, head, bytes) = http_raw(
        port2,
        "GET",
        &format!("/media/{image_sha}"),
        None,
        None,
        &[],
    );
    assert_eq!(status, 200, "恢复后媒体应可访问：{head}");
    assert_eq!(bytes, png, "恢复后的媒体字节应与原始一致");
    let (status, _, _) = http_raw(
        port2,
        "GET",
        &format!("/media/{small_sha}"),
        None,
        None,
        &[],
    );
    assert_eq!(status, 200, "恢复后尺寸变体应可访问");
    let (status, _, body) = http_json(
        port2,
        "GET",
        &format!("/api/console/content/entries/{entry_id}"),
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "恢复后内容条目应存在：{body}");
}
