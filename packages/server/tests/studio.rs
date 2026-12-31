//! 创作台 R2-3 验收（真实 PostgreSQL + 站点进程）：
//! `/studio` 页面与 `/api/studio/*` 普通成员作者权限 API——仅本人内容可读写、越权 404、
//! 控制台接口仍 403、CSRF/登录/受限会话守卫、内容契约/字段/分类校验复用、公开渲染与审计脱敏。

mod support;

use serde_json::{json, Value};
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "studio_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Studio-2026";
const MEMBER_USERNAME: &str = "studio_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Studio-2026";
const OTHER_USERNAME: &str = "studio_other";
const OTHER_PASSWORD: &str = "Birch-Vault-Pass-Studio-2026";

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

fn header_line(head: &str, name: &str) -> String {
    head.lines()
        .find(|line| {
            line.to_ascii_lowercase()
                .starts_with(&format!("{}:", name.to_ascii_lowercase()))
        })
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default()
}

fn cookie_from_head(head: &str) -> String {
    head.split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
        .expect("响应应带会话 Cookie")
}

fn login(port: u16, username: &str, password: &str) -> (String, String, Value) {
    let payload = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&payload), &[]);
    assert_eq!(status, 200, "登录失败（{username}）：{body}");
    let cookie = cookie_from_head(&head);
    let parsed = json_body(&body);
    let csrf = parsed["csrfToken"].as_str().unwrap().to_string();
    (cookie, csrf, parsed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn studio_member_authoring_permissions_and_page() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 studio_member_authoring_permissions_and_page：未配置 PostgreSQL 测试环境"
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
        "siteName": "创作站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": "studio_owner@example.com",
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    let (admin_cookie, admin_csrf, admin_login) = login(port, ADMIN_USERNAME, ADMIN_PASSWORD);
    assert_eq!(admin_login["redirectTo"], "/console");
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    // 创建两个普通成员账号。
    for (username, password) in [
        (MEMBER_USERNAME, MEMBER_PASSWORD),
        (OTHER_USERNAME, OTHER_PASSWORD),
    ] {
        let create = json!({
            "username": username,
            "password": password,
            "instanceAdmin": false,
            "workspaceRole": "workspace_viewer",
        })
        .to_string();
        let (status, _, body) = http(
            port,
            "POST",
            "/api/platform/admin/accounts",
            Some(&create),
            &admin_headers,
        );
        assert_eq!(status, 200, "创建成员失败：{body}");
    }
    let (member_cookie, member_csrf, member_login) = login(port, MEMBER_USERNAME, MEMBER_PASSWORD);
    assert_eq!(member_login["redirectTo"], "/space/studio_member");
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let member_only = [("Cookie", member_cookie.as_str())];
    let (other_cookie, other_csrf, _) = login(port, OTHER_USERNAME, OTHER_PASSWORD);
    let other_headers = [
        ("Cookie", other_cookie.as_str()),
        ("X-Hivepost-CSRF", other_csrf.as_str()),
    ];

    // 管理员建立分类、自定义内容类型（含必填字段）与一篇管理员内容。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/terms",
        Some(&json!({ "taxonomy": "category", "slug": "news", "name": "新闻" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let news_term_id = json_body(&body)["term"]["id"].as_str().unwrap().to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/terms",
        Some(&json!({ "taxonomy": "tag", "slug": "rust", "name": "Rust" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let rust_term_id = json_body(&body)["term"]["id"].as_str().unwrap().to_string();
    let review_type = json!({
        "key": "review",
        "label": "评测",
        "description": "带评分的评测",
        "fields": [
            { "key": "rating", "label": "评分", "kind": "number", "required": true },
            { "key": "summary", "label": "结论", "kind": "text", "maxChars": 40 }
        ]
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/types",
        Some(&review_type.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建类型失败：{body}");
    let admin_entry = json!({
        "typeKey": "post",
        "title": "管理员内容",
        "slug": "admin-post",
        "excerpt": "管理员摘要",
        "body": "管理员正文",
        "fields": {},
        "termIds": [],
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&admin_entry.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建管理员内容失败：{body}");
    let admin_entry_id = json_body(&body)["entry"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1) 未登录：`/studio` 302 登录页 next 白名单；成员/管理员登录后 200，严格 CSP + 无 wasm + no-store。
    let (status, head, _) = http(port, "GET", "/studio", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "/login?next=%2Fstudio");
    let (status, _, body) = http(port, "GET", "/api/studio/content", None, &[]);
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");
    for (headers, label) in [(&member_only, "成员"), (&admin_only, "管理员")] {
        let (status, head, body) = http(port, "GET", "/studio", None, headers);
        assert_eq!(status, 200, "{label} 应可访问创作台：{body}");
        let csp = header_line(&head, "content-security-policy");
        assert!(csp.contains("script-src 'self'"), "{csp}");
        assert!(csp.contains("style-src 'self'"), "{csp}");
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert!(!csp.contains("wasm-unsafe-eval"), "{csp}");
        assert_eq!(header_line(&head, "cache-control"), "no-store");
        assert!(body.contains("data-studio-shell=\"true\""), "{body}");
        assert!(body.contains("<title>创作站 创作台</title>"), "{body}");
        assert!(body.contains("/assets/studio."), "{body}");
        assert!(body.contains("href=\"/workspace\""), "{body}");
        assert!(body.contains("href=\"/account\""), "{body}");
        assert!(!body.contains("<script>"), "{body}");
    }
    let (status, _, studio_js) = {
        let (_, _, html) = http(port, "GET", "/studio", None, &member_only);
        let js_path = html
            .split("src=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap()
            .to_string();
        let (status, _, js) = http(port, "GET", &js_path, None, &[]);
        (status, js_path, js)
    };
    assert_eq!(status, 200);
    for marker in [
        "/api/studio/content",
        "/api/studio/content/entries",
        "/api/studio/content/preview",
        "/api/studio/content/media/upload",
        "studio-entry-list",
        "studio-entry-form",
        "studio-save-draft",
        "studio-blocks",
        "studio-add-block",
        "studio-preview",
        "studio-featured",
        "studio-media-picker",
        "studio-media-grid",
    ] {
        assert!(studio_js.contains(marker), "studio.js 缺少 {marker}");
    }

    // 2) 成员创作台概览：只能看到自己的内容（管理员内容不出现），类型/分类法可读，媒体仅本人范围。
    let (status, _, body) = http(port, "GET", "/api/studio/content", None, &member_only);
    assert_eq!(status, 200, "{body}");
    let overview = json_body(&body);
    assert!(overview["types"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["key"] == "review"));
    assert!(overview["terms"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == news_term_id.as_str()));
    assert_eq!(overview["entries"]["items"].as_array().unwrap().len(), 0);
    assert!(!body.contains(&admin_entry_id));

    // 3) 写接口必须带 CSRF；成员不能走控制台内容接口或维护类型/分类法。
    let draft_payload = json!({
        "typeKey": "review",
        "title": "我的第一篇评测",
        "slug": "my-first-review",
        "excerpt": "摘要",
        "body": "## 小标题\n\n正文段落 <script>x</script>",
        "fields": { "rating": 4.5, "summary": "值得一试" },
        "termIds": [news_term_id],
        "status": "draft",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&draft_payload.to_string()),
        &member_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http(port, "GET", "/api/console/content", None, &member_only);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&draft_payload.to_string()),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, _) = http(
        port,
        "POST",
        "/api/studio/content/types",
        Some(&json!({ "key": "x", "label": "x" }).to_string()),
        &member_headers,
    );
    assert_eq!(status, 404);
    let (status, _, _) = http(
        port,
        "POST",
        "/api/studio/content/terms",
        Some(&json!({ "taxonomy": "tag", "slug": "x", "name": "x" }).to_string()),
        &member_headers,
    );
    assert_eq!(status, 404);

    // 4) 字段契约复用：缺必填字段拒绝；合法创建草稿成功并归属当前账号。
    let missing_field = json!({
        "typeKey": "review",
        "title": "缺字段",
        "slug": "missing-field",
        "body": "正文",
        "fields": {},
        "termIds": [],
        "status": "draft",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&missing_field.to_string()),
        &member_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.fields");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&draft_payload.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "成员创建草稿失败：{body}");
    let entry = json_body(&body)["entry"].clone();
    let entry_id = entry["id"].as_str().unwrap().to_string();
    let member_account_id = member_login["user"]["id"].as_str().unwrap().to_string();
    assert_eq!(entry["authorId"], member_account_id.as_str());
    assert_eq!(entry["status"], "draft");
    assert_eq!(entry["fields"]["rating"], json!(4.5));
    assert_eq!(entry["termIds"][0], news_term_id.as_str());

    // 5) 成员只能读/改自己的内容：管理员内容通过创作台接口一律 404。
    let (status, _, body) = http(port, "GET", "/api/studio/content", None, &member_only);
    assert_eq!(status, 200, "{body}");
    let items = json_body(&body)["entries"]["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], entry_id.as_str());
    let admin_update_body = json!({
        "typeKey": "post",
        "title": "越权修改",
        "slug": "hacked",
        "body": "x",
        "fields": {},
        "termIds": [],
        "status": "draft",
    });
    for (method, path, payload) in [
        (
            "GET",
            format!("/api/studio/content/entries/{admin_entry_id}"),
            None,
        ),
        (
            "POST",
            format!("/api/studio/content/entries/{admin_entry_id}"),
            Some(admin_update_body.to_string()),
        ),
        (
            "POST",
            format!("/api/studio/content/entries/{admin_entry_id}/status"),
            Some(json!({ "status": "archived" }).to_string()),
        ),
        (
            "DELETE",
            format!("/api/studio/content/entries/{admin_entry_id}"),
            Some("{}".to_string()),
        ),
    ] {
        let (status, _, body) = http(port, method, &path, payload.as_deref(), &member_headers);
        assert_eq!(status, 404, "{method} {path} 应 404：{body}");
        assert_eq!(json_body(&body)["code"], "content.not-found");
    }
    // 其他成员的会话同样不能访问。
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/studio/content/entries/{entry_id}"),
        None,
        &other_headers,
    );
    assert_eq!(status, 404, "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/content/entries/{admin_entry_id}"),
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["entry"]["title"], "管理员内容");
    let (status, _, body) = http(port, "GET", "/c/post/admin-post", None, &[]);
    assert_eq!(status, 200, "{body}");

    // 6) 更新 / 查询 / 预览 / 发布 / 公开页与个人空间。
    let detail = json!({
        "typeKey": "review",
        "title": "我的第一篇评测（修订）",
        "slug": "my-first-review",
        "excerpt": "修订摘要",
        "body": "## 小标题\n\n修订段落\n\n> 引用",
        "fields": { "rating": 5, "summary": "强烈推荐" },
        "termIds": [news_term_id, rust_term_id],
        "status": "draft",
    });
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/studio/content/entries/{entry_id}"),
        Some(&detail.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "成员更新失败：{body}");
    assert_eq!(json_body(&body)["entry"]["title"], "我的第一篇评测（修订）");
    let preview_payload = json!({
        "title": "预览",
        "blocks": [{ "type": "paragraph", "text": "预览段落 <b>x</b>" }]
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/preview",
        Some(preview_payload.as_str()),
        &member_headers,
    );
    assert_eq!(status, 200, "{body}");
    let preview = json_body(&body);
    assert_eq!(preview["valid"], true, "{preview}");
    assert!(preview["html"]
        .as_str()
        .unwrap_or("")
        .contains("预览段落 &lt;b&gt;x&lt;/b&gt;"));
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/studio/content/entries/{entry_id}/status"),
        Some(&json!({ "status": "published" }).to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["entry"]["status"], "published");
    let (status, _, body) = http(port, "GET", "/c/review/my-first-review", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("我的第一篇评测（修订）"), "{body}");
    assert!(body.contains("修订段落"), "{body}");
    assert!(body.contains("强烈推荐"), "{body}");
    assert!(body.contains("href=\"/space/studio_member\""), "{body}");
    let (status, _, body) = http(port, "GET", "/space/studio_member", None, &member_only);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("我的第一篇评测（修订）"), "{body}");
    assert!(body.contains("href=\"/studio\""), "{body}");
    assert!(body.contains("创作台"), "{body}");
    // 访客访问成员空间：能看到已发布内容但不显示管理入口。
    let (status, _, body) = http(port, "GET", "/space/studio_member", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("我的第一篇评测（修订）"), "{body}");
    assert!(!body.contains("创作台"), "{body}");

    // 7) 列表筛选（仅本人）与 slug 冲突 409。
    let second = json!({
        "typeKey": "post",
        "title": "我的草稿",
        "slug": "my-draft",
        "body": "草稿正文",
        "fields": {},
        "termIds": [],
        "status": "draft",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&second.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "{body}");
    let second_id = json_body(&body)["entry"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(
        port,
        "GET",
        "/api/studio/content?status=published",
        None,
        &member_only,
    );
    assert_eq!(status, 200, "{body}");
    let published = json_body(&body)["entries"]["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0]["id"], entry_id.as_str());
    let (status, _, body) = http(
        port,
        "GET",
        "/api/studio/content?status=draft",
        None,
        &member_only,
    );
    assert_eq!(status, 200, "{body}");
    let drafts = json_body(&body)["entries"]["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0]["id"], second_id.as_str());
    let (status, _, body) = http(
        port,
        "GET",
        "/api/studio/content?type=review&q=%E4%BF%AE%E8%AE%A2",
        None,
        &member_only,
    );
    assert_eq!(status, 200, "{body}");
    let matched = json_body(&body)["entries"]["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0]["id"], entry_id.as_str());
    let (status, _, body) = http(
        port,
        "GET",
        "/api/studio/content?q=no-such-keyword",
        None,
        &member_only,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["entries"]["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let (status, _, body) = http(
        port,
        "GET",
        "/api/studio/content?status=bad",
        None,
        &member_only,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.status");
    // 同类型 slug 全局唯一（管理员已占用的 slug 冲突 409）。
    let conflict = json!({
        "typeKey": "post",
        "title": "撞 slug",
        "slug": "admin-post",
        "body": "正文",
        "fields": {},
        "termIds": [],
        "status": "draft",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&conflict.to_string()),
        &member_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "content.slug-exists");

    // 8) 删除仅本人：成员删除自己的草稿成功；删除管理员内容 404。
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/studio/content/entries/{second_id}"),
        Some("{}"),
        &member_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["deleted"], true);
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/studio/content/entries/{second_id}"),
        None,
        &member_only,
    );
    assert_eq!(status, 404, "{body}");
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/studio/content/entries/{admin_entry_id}"),
        Some("{}"),
        &member_headers,
    );
    assert_eq!(status, 404, "{body}");

    // 8b) 创作台媒体上传（仅本人范围 + CSRF）与结构化正文块/封面选择/服务端预览。
    let png = make_png(64, 32);
    let upload_path = "/api/studio/content/media/upload?filename=member.png&alt=%E6%88%90%E5%91%98%E5%9B%BE%E7%89%87";
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        upload_path,
        Some(&png),
        Some("application/octet-stream"),
        &member_only,
    );
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(
        json_body(&String::from_utf8_lossy(&bytes))["code"],
        "auth.csrf"
    );
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        upload_path,
        Some(&png),
        Some("application/octet-stream"),
        &member_headers,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    let upload = json_body(&String::from_utf8_lossy(&bytes));
    assert_eq!(upload["duplicate"], false);
    let asset = upload["asset"].clone();
    let media_id = asset["id"].as_str().unwrap().to_string();
    let media_sha = asset["sha256"].as_str().unwrap().to_string();
    assert_eq!(asset["alt"], "成员图片");
    assert_eq!(asset["width"], 64);
    assert_eq!(asset["height"], 32);
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        upload_path,
        Some(&png),
        Some("application/octet-stream"),
        &member_headers,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    let duplicate = json_body(&String::from_utf8_lossy(&bytes));
    assert_eq!(duplicate["duplicate"], true);
    assert_eq!(duplicate["asset"]["id"], media_id.as_str());
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/studio/content/media/upload?filename=evil.svg",
        Some(svg),
        Some("application/octet-stream"),
        &member_headers,
    );
    assert_eq!(status, 400, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(
        json_body(&String::from_utf8_lossy(&bytes))["code"],
        "content.media-type"
    );
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/studio/content/media/upload?filename=note.txt",
        Some(b"hello studio"),
        Some("application/octet-stream"),
        &member_headers,
    );
    assert_eq!(status, 400, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(
        json_body(&String::from_utf8_lossy(&bytes))["code"],
        "content.media-type"
    );
    let (status, _, body) = http(port, "GET", "/api/studio/content", None, &member_only);
    assert_eq!(status, 200, "{body}");
    let member_media = json_body(&body)["mediaImages"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        member_media
            .iter()
            .any(|item| item["sha256"] == media_sha.as_str() && item["id"] == media_id.as_str()),
        "成员创作台媒体列表应包含本人刚上传的图片：{member_media:?}"
    );
    let (status, _, body) = http(port, "GET", "/api/studio/content", None, &other_headers);
    assert_eq!(status, 200, "{body}");
    assert!(
        !json_body(&body)["mediaImages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["sha256"] == media_sha.as_str()),
        "其他成员不应看到他人媒体：{body}"
    );
    let structured_preview = json!({
        "title": "结构化预览",
        "description": "",
        "blocks": [
            { "type": "paragraph", "text": "预览段落 <b>x</b>" },
            { "type": "image", "sha256": media_sha, "alt": "成员图片" }
        ]
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/preview",
        Some(&structured_preview.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "{body}");
    let structured_preview = json_body(&body);
    assert_eq!(structured_preview["valid"], true, "{structured_preview}");
    let preview_html = structured_preview["html"].as_str().unwrap_or("");
    assert!(
        preview_html.contains("预览段落 &lt;b&gt;x&lt;/b&gt;"),
        "{preview_html}"
    );
    assert!(
        preview_html.contains(&format!("/media/{media_sha}")),
        "{preview_html}"
    );
    let structured_payload = json!({
        "typeKey": "post",
        "title": "图文结构化内容",
        "slug": "studio-structured-media",
        "excerpt": "结构化正文",
        "blocks": [
            { "type": "heading", "level": 2, "text": "图文章节" },
            { "type": "paragraph", "text": "结构化段落 <script>x</script>" },
            { "type": "image", "sha256": media_sha, "alt": "成员图片" }
        ],
        "fields": {},
        "termIds": [],
        "featuredMediaId": media_id,
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&structured_payload.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "成员创建结构化内容失败：{body}");
    let structured_entry = json_body(&body)["entry"].clone();
    assert_eq!(structured_entry["featuredMediaId"], media_id.as_str());
    assert_eq!(
        structured_entry["featuredMedia"]["sha256"],
        media_sha.as_str()
    );
    let stored_blocks = structured_entry["blocks"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(stored_blocks.len(), 3, "{stored_blocks:?}");
    assert_eq!(stored_blocks[0]["type"], "heading");
    assert_eq!(stored_blocks[0]["schemaVersion"], 1);
    assert_eq!(stored_blocks[2]["type"], "image");
    assert_eq!(stored_blocks[2]["sha256"], media_sha.as_str());
    let (status, _, body) = http(port, "GET", "/c/post/studio-structured-media", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("图文章节"), "{body}");
    assert!(
        body.contains("结构化段落 &lt;script&gt;x&lt;/script&gt;"),
        "{body}"
    );
    assert!(
        body.contains(&format!("src=\"/media/{media_sha}\"")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<meta property=\"og:image\" content=\"http://127.0.0.1:{port}/media/{media_sha}\">"
        )),
        "{body}"
    );

    // 9) 管理员创作台只列出管理员自己的内容（成员的已发布内容不混入）。
    let (status, _, body) = http(port, "GET", "/api/studio/content", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    let admin_items = json_body(&body)["entries"]["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(admin_items.len(), 1);
    assert_eq!(admin_items[0]["id"], admin_entry_id.as_str());

    // 10) 审计：动作齐全且不含正文/摘要正文标记。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?limit=200",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let audit = json_body(&body);
    let events = audit["events"].as_array().cloned().unwrap_or_default();
    let actions: Vec<String> = events
        .iter()
        .filter_map(|event| {
            event
                .get("action")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    for expected in [
        "content.entry.create",
        "content.entry.update",
        "content.entry.status",
        "content.entry.delete",
        "content.media.upload",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "缺少审计 {expected}：{actions:?}"
        );
    }
    let audit_text = body.to_string();
    assert!(
        !audit_text.contains("修订段落"),
        "审计不得包含正文：{audit_text}"
    );
    assert!(
        !audit_text.contains("强烈推荐"),
        "审计不得包含字段正文：{audit_text}"
    );
}
