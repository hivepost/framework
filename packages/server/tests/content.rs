//! 类型化内容最小验收（真实 PostgreSQL + 站点进程）：
//! 迁移种子内容类型 → 控制台类型/字段契约/分类法/条目 CRUD 与校验（缺 CSRF 403、成员 403）→
//! 草稿不公开 → 发布后 `/c/{type}` 列表与 `/c/{type}/{slug}` 详情由主题服务端渲染（转义 + 严格 CSP +
//! 结构化正文块 + 分类标签 + 自定义字段）→ 撤回/归档隐藏 → 审计不含正文 → 维护模式 503。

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

const ADMIN_USERNAME: &str = "content_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Content-2026";
const ADMIN_EMAIL: &str = "content_owner@example.com";
const MEMBER_USERNAME: &str = "content_member";
const MEMBER_PASSWORD: &str = "Cedar-Vault-Pass-Content-2026";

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

fn cookie_from_head(head: &str) -> String {
    head.split('\n')
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().split(';').next().unwrap_or("").to_string())
        .expect("响应应带会话 Cookie")
}

fn assert_public_security(head: &str, body: &str, label: &str) {
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: text/html; charset=utf-8"),
        "{label} 缺少 HTML 类型：{head}"
    );
    assert!(
        lower.contains("content-security-policy: default-src 'none'; style-src 'self'"),
        "{label} CSP 不严格：{head}"
    );
    assert!(
        !lower.contains("script-src"),
        "{label} CSP 不应允许脚本：{head}"
    );
    assert!(
        !lower.contains("unsafe-inline"),
        "{label} CSP 不应允许内联：{head}"
    );
    assert!(
        !body.contains("<script"),
        "{label} 响应不得含脚本标签：{body}"
    );
    assert!(
        !lower.contains("\r\nlocation:"),
        "{label} 不得重定向到登录：{head}"
    );
}

fn assert_content_cacheable(head: &str, body: &str, label: &str) {
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("cache-control: public, max-age=0, must-revalidate"),
        "{label} 应可条件缓存：{head}"
    );
    assert!(lower.contains("etag: \""), "{label} 应带 ETag：{head}");
    assert!(!body.is_empty(), "{label} 响应体不应为空");
}

fn header_line(head: &str, name: &str) -> String {
    head.lines()
        .find(|line| line.to_ascii_lowercase().starts_with(&format!("{name}:")))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_content_console_and_public_vertical_slice() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 typed_content_console_and_public_vertical_slice：未配置 PostgreSQL 测试环境"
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
        "siteName": "内容测试站点",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    // 0) 种子内容类型已存在：未发布前公开列表为空页，未知类型/条目 404。
    let (status, head, body) = http(port, "GET", "/c/post", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert_public_security(&head, &body, "空列表");
    assert_content_cacheable(&head, &body, "空列表");
    assert!(body.contains("暂无已发布内容。"), "{body}");
    for path in ["/c/unknown", "/c/Post", "/c/post/missing", "/c", "/c/post/"] {
        let (status, head, body) = http(port, "GET", path, None, &[]);
        assert_eq!(status, 404, "{path} 应 404：{body}");
        assert_public_security(&head, &body, path);
        assert!(
            head.to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{path} 错误页应 no-store：{head}"
        );
        assert!(body.contains("页面不存在"), "{path}：{body}");
    }

    // 1) 管理员登录。
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    let (status, _, body) = http(port, "GET", "/api/console/content", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    let overview = json_body(&body);
    let types = overview["types"].as_array().unwrap();
    assert_eq!(types.len(), 2);
    assert_eq!(types[0]["key"], "post");
    assert_eq!(types[0]["builtin"], true);
    assert_eq!(types[0]["fields"][0]["key"], "subtitle");
    assert_eq!(types[1]["key"], "page");
    assert_eq!(overview["entries"]["items"].as_array().unwrap().len(), 0);
    assert_eq!(overview["terms"].as_array().unwrap().len(), 0);

    // 缺 CSRF 403。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some("{}"),
        &admin_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");

    // 2) 分类法：新增分类与标签，重复 slug 幂等更新名称。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/terms",
        Some(&json!({ "taxonomy": "category", "slug": "tech", "name": "技术" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let tech_term = json_body(&body)["term"].clone();
    let tech_id = tech_term["id"].as_str().unwrap().to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/terms",
        Some(&json!({ "taxonomy": "tag", "slug": "rust", "name": "Rust" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let rust_id = json_body(&body)["term"]["id"].as_str().unwrap().to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/terms",
        Some(&json!({ "taxonomy": "tag", "slug": "rust", "name": "Rust 语言" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["term"]["id"], rust_id.as_str());
    assert_eq!(json_body(&body)["term"]["name"], "Rust 语言");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/terms",
        Some(&json!({ "taxonomy": "bad", "slug": "x", "name": "x" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.term");

    // 3) 自定义内容类型与字段契约。
    let type_payload = json!({
        "key": "review",
        "label": "评测",
        "description": "带评分的评测内容",
        "fields": [
            { "key": "rating", "label": "评分", "kind": "number", "required": true },
            { "key": "summary", "label": "一句话结论", "kind": "text", "maxChars": 40 }
        ]
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/types",
        Some(&type_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["type"]["key"], "review");
    assert_eq!(json_body(&body)["type"]["builtin"], false);
    let bad_type = json!({
        "key": "review",
        "label": "评测",
        "fields": [{ "key": "BadKey", "label": "x", "kind": "text" }]
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/types",
        Some(&bad_type.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.type-fields");

    // 4) 创建文章草稿：校验字段/正文/slug 冲突。
    let body_marker = "正文泄露标记-不应出现在审计";
    let base_entry = json!({
        "typeKey": "post",
        "title": "你好 <script>alert(1)</script>",
        "slug": "hello-world",
        "excerpt": "摘要 & <b>粗体</b>",
        "body": format!("第一段包含 {body_marker} 与 <script>alert(2)</script>。\n\n## 二级标题 <b>x</b>\n\n> 引用 <i>内容</i>\n\n- 条目一\n- 条目二\n\n1. 有序一\n2. 有序二\n\n```rust\nfn main() {{ println!(\"<tag>\"); }}\n```"),
        "fields": { "subtitle": "副标题 <b>不解析</b>" },
        "termIds": [tech_id, rust_id],
        "status": "draft"
    });
    // 未声明字段与类型不符的字段拒绝。
    for bad_fields in [
        json!({ "subtitle": "x", "extra": "y" }),
        json!({ "subtitle": 42 }),
    ] {
        let mut bad = base_entry.clone();
        bad["fields"] = bad_fields;
        let (status, _, body) = http(
            port,
            "POST",
            "/api/console/content/entries",
            Some(&bad.to_string()),
            &admin_headers,
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], "content.fields");
    }
    let mut bad_body = base_entry.clone();
    bad_body["body"] = json!("```rust\nlet x = 1;");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&bad_body.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.body");

    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&base_entry.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let created = json_body(&body)["entry"].clone();
    let entry_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["status"], "draft");
    assert_eq!(created["publicPath"], Value::Null);
    assert_eq!(created["blocks"].as_array().unwrap().len(), 6, "{created}");
    assert_eq!(created["termIds"].as_array().unwrap().len(), 2);
    assert!(created["body"]
        .as_str()
        .unwrap()
        .contains("## 二级标题 <b>x</b>"));

    // 同类型 slug 冲突 409。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&base_entry.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "content.slug-exists");

    // 草稿在公开层不可见。
    let (status, _, body) = http(port, "GET", "/c/post/hello-world", None, &[]);
    assert_eq!(status, 404, "草稿不应公开：{body}");

    // 5) 发布：更新状态后公开列表与详情可访问。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/content/entries/{entry_id}/status"),
        Some(&json!({ "status": "published" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let published = json_body(&body)["entry"].clone();
    assert_eq!(published["status"], "published");
    assert_eq!(published["publicPath"], "/c/post/hello-world");
    assert!(published["publishedAt"].as_str().unwrap().len() == 10);

    let (status, head, body) = http(port, "GET", "/c/post", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert_public_security(&head, &body, "公开列表");
    assert_content_cacheable(&head, &body, "公开列表");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://127.0.0.1:{port}/c/post\">"
        )),
        "{body}"
    );
    assert!(
        body.contains("<meta name=\"robots\" content=\"index,follow\">"),
        "{body}"
    );
    assert!(
        body.contains("<meta property=\"og:type\" content=\"website\">"),
        "{body}"
    );
    assert!(
        body.contains("<h1 class=\"hp-page-title\">文章</h1>"),
        "{body}"
    );
    assert!(
        body.contains("<a class=\"hp-card-link\" href=\"/c/post/hello-world\">你好 &lt;script&gt;alert(1)&lt;/script&gt;</a>"),
        "{body}"
    );
    assert!(
        body.contains("摘要 &amp; &lt;b&gt;粗体&lt;/b&gt;"),
        "{body}"
    );
    assert!(body.contains("技术"), "{body}");

    let (status, head, body) = http(port, "GET", "/c/post/hello-world", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert_public_security(&head, &body, "公开详情");
    assert_content_cacheable(&head, &body, "公开详情");
    assert!(
        body.contains(&format!(
            "<link rel=\"canonical\" href=\"http://127.0.0.1:{port}/c/post/hello-world\">"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<meta property=\"og:url\" content=\"http://127.0.0.1:{port}/c/post/hello-world\">"
        )),
        "{body}"
    );
    assert!(
        body.contains("<meta property=\"og:type\" content=\"article\">"),
        "{body}"
    );
    assert!(
        body.contains("<meta name=\"twitter:card\" content=\"summary\">"),
        "{body}"
    );
    assert!(
        body.contains("<title>你好 &lt;script&gt;alert(1)&lt;/script&gt; · 内容测试站点</title>"),
        "{body}"
    );
    assert!(
        body.contains("<p class=\"hp-page-lead\">摘要 &amp; &lt;b&gt;粗体&lt;/b&gt;</p>"),
        "{body}"
    );
    assert!(
        body.contains("<h2 class=\"hp-block-heading\">二级标题 &lt;b&gt;x&lt;/b&gt;</h2>"),
        "{body}"
    );
    assert!(
        body.contains(
            "<blockquote class=\"hp-quote\"><p>引用 &lt;i&gt;内容&lt;/i&gt;</p></blockquote>"
        ),
        "{body}"
    );
    assert!(
        body.contains("<ul class=\"hp-list\"><li>条目一</li><li>条目二</li></ul>"),
        "{body}"
    );
    assert!(
        body.contains("<ol class=\"hp-list\"><li>有序一</li><li>有序二</li></ol>"),
        "{body}"
    );
    assert!(
        body.contains("<pre class=\"hp-code\"><code data-lang=\"rust\">fn main() { println!(&quot;&lt;tag&gt;&quot;); }</code></pre>"),
        "{body}"
    );
    assert!(body.contains("<dt>发布日期</dt>"), "{body}");
    assert!(body.contains("<dt>分类</dt><dd>技术</dd>"), "{body}");
    assert!(body.contains("<dt>标签</dt><dd>Rust 语言</dd>"), "{body}");
    assert!(
        body.contains("<dt>副标题</dt><dd>副标题 &lt;b&gt;不解析&lt;/b&gt;</dd>"),
        "{body}"
    );
    assert!(
        body.contains("<a class=\"hp-link\" href=\"/c/post\">← 返回文章</a>"),
        "{body}"
    );
    assert!(
        body.contains(&format!("第一段包含 {body_marker}")),
        "{body}"
    );
    assert!(!body.contains("<script"), "{body}");

    // 条件请求 304（ETag 一致时不返回正文）。
    let etag = header_line(&head, "etag");
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
    let (status, head304, body304) = http(
        port,
        "GET",
        "/c/post/hello-world",
        None,
        &[("If-None-Match", etag.as_str())],
    );
    assert_eq!(status, 304, "{body304}");
    assert!(body304.is_empty(), "304 不应返回正文：{body304}");
    let lower304 = head304.to_ascii_lowercase();
    assert!(lower304.contains("etag:"), "{head304}");
    assert!(
        lower304.contains("content-security-policy: default-src 'none'"),
        "{head304}"
    );

    // robots.txt 与 sitemap.xml：只包含已发布内容。
    let (status, head, body) = http(port, "GET", "/robots.txt", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: text/plain; charset=utf-8"),
        "{head}"
    );
    assert!(
        body.contains(&format!("Sitemap: http://127.0.0.1:{port}/sitemap.xml")),
        "{body}"
    );
    let (status, head, body) = http(port, "GET", "/sitemap.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/xml; charset=utf-8"),
        "{head}"
    );
    assert!(
        body.contains(&format!(
            "<loc>http://127.0.0.1:{port}/c/post/hello-world</loc>"
        )),
        "{body}"
    );
    // 外部用户契约预留端点：默认 fail-closed，且不签发操作者 Cookie。
    let (status, _, body) = http(port, "GET", "/api/external/v1/status", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["configured"], false);
    assert_eq!(json_body(&body)["persistence"], "reserved-no-tables");
    assert_eq!(json_body(&body)["operatorSessionIssued"], false);
    let (status, head, body) = http(
        port,
        "POST",
        "/api/external/v1/authenticate",
        Some(&json!({ "credential": "visitor-token" }).to_string()),
        &[],
    );
    assert_eq!(status, 503, "{body}");
    assert_eq!(json_body(&body)["code"], "external-user.unavailable");
    assert!(!head.to_ascii_lowercase().contains("set-cookie:"), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{head}"
    );

    // 自定义类型：必填字段校验 + 公开字段渲染。
    let mut review_bad = json!({
        "typeKey": "review",
        "title": "评测草稿",
        "slug": "first-review",
        "body": "",
        "fields": { "summary": "只有结论" },
        "status": "published"
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&review_bad.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.fields");
    review_bad["fields"] = json!({ "rating": 4.5, "summary": "值得一试" });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&review_bad.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let review_id = json_body(&body)["entry"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = http(port, "GET", "/c/review/first-review", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<h1 class=\"hp-page-title\">评测草稿</h1>"),
        "{body}"
    );
    assert!(
        body.contains("<dt>评分</dt><dd>4.5</dd>"),
        "自定义字段应按契约渲染：{body}"
    );
    assert!(
        body.contains("<dt>一句话结论</dt><dd>值得一试</dd>"),
        "{body}"
    );
    let (status, _, body) = http(port, "GET", "/sitemap.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!(
            "<loc>http://127.0.0.1:{port}/c/review/first-review</loc>"
        )),
        "发布后应进入站点地图：{body}"
    );

    // 6) 控制台筛选与更新（slug 冲突 409 / 保存正文与字段）。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/content?type=post&status=published&q=hello",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["entries"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/content?q=zzz-no-match",
        None,
        &admin_only,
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
        "/api/console/content?status=bad",
        None,
        &admin_only,
    );
    assert_eq!(status, 400, "{body}");

    let mut second = base_entry.clone();
    second["title"] = json!("第二篇文章");
    second["slug"] = json!("second-post");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&second.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let second_id = json_body(&body)["entry"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut conflict = base_entry.clone();
    conflict["slug"] = json!("second-post");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/content/entries/{entry_id}"),
        Some(&conflict.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 409, "同类型 slug 冲突应 409：{body}");
    assert_eq!(json_body(&body)["code"], "content.slug-exists");
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/content/entries/{second_id}"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    let mut updated = base_entry.clone();
    updated["title"] = json!("更新后的标题");
    updated["body"] = json!("## 新正文\n\n第二段落。");
    updated["fields"] = json!({});
    updated["termIds"] = json!([tech_id]);
    updated["status"] = json!("published");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/content/entries/{entry_id}"),
        Some(&updated.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let updated_entry = json_body(&body)["entry"].clone();
    assert_eq!(updated_entry["title"], "更新后的标题");
    assert_eq!(updated_entry["termIds"].as_array().unwrap().len(), 1);
    let (status, _, body) = http(port, "GET", "/c/post/hello-world", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("更新后的标题"), "{body}");
    assert!(
        !body.contains("<dt>标签</dt>"),
        "移除标签后不再展示：{body}"
    );

    // 7) 撤回/归档对公开层不可见。
    for hidden_status in ["draft", "archived"] {
        let (status, _, body) = http(
            port,
            "POST",
            &format!("/api/console/content/entries/{entry_id}/status"),
            Some(&json!({ "status": hidden_status }).to_string()),
            &admin_headers,
        );
        assert_eq!(status, 200, "{body}");
        let (status, _, body) = http(port, "GET", "/c/post/hello-world", None, &[]);
        assert_eq!(status, 404, "{hidden_status} 不应公开：{body}");
        let (status, _, body) = http(port, "GET", "/c/post", None, &[]);
        assert_eq!(status, 200, "{body}");
        assert!(
            !body.contains("hello-world"),
            "{hidden_status} 不应出现在列表：{body}"
        );
    }
    // 重新发布。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/console/content/entries/{entry_id}/status"),
        Some(&json!({ "status": "published" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 8) 类型/分类删除约束。
    let (status, _, body) = http(
        port,
        "DELETE",
        "/api/console/content/types/post",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "content.type-builtin");
    let (status, _, body) = http(
        port,
        "DELETE",
        "/api/console/content/types/review",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "content.type-in-use");
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/content/entries/{review_id}"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "DELETE",
        "/api/console/content/types/review",
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/content/terms/{rust_id}"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/content/terms/{rust_id}"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(json_body(&body)["code"], "content.not-found");

    // 9) 审计：动作齐全且不含正文标记。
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
        "content.type.save",
        "content.type.delete",
        "content.term.save",
        "content.term.delete",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "缺少审计 {expected}：{actions:?}"
        );
    }
    let audit_text = body.to_string();
    assert!(
        !audit_text.contains(body_marker),
        "审计不得包含正文：{audit_text}"
    );

    // 10) 维护模式：公开内容页返回 503 维护提示且无脚本。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&json!({ "enabled": true, "message": "内容维护中 <b>x</b>" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, head, body) = http(port, "GET", "/c/post/hello-world", None, &[]);
    assert_eq!(status, 503, "{body}");
    let lower_head = head.to_ascii_lowercase();
    assert!(
        lower_head.contains("content-type: text/html; charset=utf-8"),
        "{head}"
    );
    assert!(lower_head.contains("cache-control: no-store"), "{head}");
    assert!(
        lower_head.contains("content-security-policy: default-src 'none'"),
        "{head}"
    );
    assert!(!lower_head.contains("script-src"), "{head}");
    assert!(!body.contains("<script"), "{body}");
    assert!(body.contains("内容维护中 &lt;b&gt;x&lt;/b&gt;"), "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&json!({ "enabled": false }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");

    // 11) 成员 403（读与写）。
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
    let member_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let member_cookie = cookie_from_head(&head);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, _, body) = http(port, "GET", "/api/console/content", None, &member_headers);
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&base_entry.to_string()),
        &member_headers,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "console.forbidden");

    // 12) 删除内容后公开详情 404、列表不包含。
    let (status, _, body) = http(
        port,
        "DELETE",
        &format!("/api/console/content/entries/{entry_id}"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(port, "GET", "/c/post/hello-world", None, &[]);
    assert_eq!(status, 404, "{body}");
    let (status, _, body) = http(port, "GET", "/c/post", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("暂无已发布内容。"), "{body}");
    let (status, _, body) = http(port, "GET", "/sitemap.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        !body.contains("hello-world"),
        "删除后不应出现在站点地图：{body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_home_space_and_workspace_route_split() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 public_home_space_and_workspace_route_split：未配置 PostgreSQL 测试环境"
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
        "siteName": "路由测试站",
        "adminUsername": "route_owner",
        "adminEmail": "route_owner@example.com",
        "adminPassword": "Maple-Vault-Pass-Route-2026",
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    let admin_login = json!({
        "username": "route_owner",
        "password": "Maple-Vault-Pass-Route-2026",
    })
    .to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&admin_login), &[]);
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    assert_eq!(json_body(&body)["redirectTo"], "/console");
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    // 管理员发布一条内容 + 一条草稿。
    let published_payload = json!({
        "typeKey": "post",
        "title": "作者文章 <b>x</b>",
        "slug": "author-post",
        "excerpt": "摘要 <script>y</script>",
        "body": "## 小标题\n\n正文段落",
        "fields": {},
        "termIds": [],
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&published_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "发布内容失败：{body}");
    let draft_payload = json!({
        "typeKey": "post",
        "title": "草稿标题",
        "slug": "draft-hidden",
        "excerpt": "草稿摘要",
        "body": "草稿正文",
        "fields": {},
        "termIds": [],
        "status": "draft",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&draft_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建草稿失败：{body}");

    // 普通成员账号 + 登录分流到个人空间。
    let create_member = json!({
        "username": "route_member",
        "password": "Cedar-Vault-Pass-Route-2026",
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
    let member_login = json!({
        "username": "route_member",
        "password": "Cedar-Vault-Pass-Route-2026",
    })
    .to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&member_login), &[]);
    assert_eq!(status, 200, "成员登录失败：{body}");
    let member_body = json_body(&body);
    assert_eq!(
        member_body["redirectTo"], "/space/route_member",
        "{member_body}"
    );
    let member_csrf = member_body["csrfToken"].as_str().unwrap().to_string();
    let member_cookie = cookie_from_head(&head);
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let (status, _, body) = http(port, "GET", "/api/auth/me", None, &member_headers);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_body(&body)["redirectTo"], "/space/route_member");

    // 登录页 next 白名单包含 /workspace、/console、/account、/studio（顺序与实现一致）。
    let (status, _, login_html) = http(port, "GET", "/login", None, &[]);
    assert_eq!(status, 200);
    assert!(
        login_html.contains(
            "data-allowed-next=\"[&quot;/workspace&quot;,&quot;/console&quot;,&quot;/account&quot;,&quot;/studio&quot;]\""
        ),
        "{login_html}"
    );

    // 公开首页 `/`：无需登录、主题渲染、已发布内容卡片、草稿隐藏、可缓存。
    let (status, head, body) = http(port, "GET", "/", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert_public_security(&head, &body, "公开首页");
    assert_content_cacheable(&head, &body, "公开首页");
    assert!(body.contains("<title>路由测试站</title>"), "{body}");
    assert!(body.contains("作者文章 &lt;b&gt;x&lt;/b&gt;"), "{body}");
    assert!(body.contains("href=\"/c/post/author-post\""), "{body}");
    assert!(
        body.contains(&format!(
            "rel=\"canonical\" href=\"http://127.0.0.1:{port}/\""
        )),
        "{body}"
    );
    assert!(!body.contains("草稿标题"), "{body}");
    assert!(!body.contains("draft-hidden"), "{body}");
    assert!(!body.contains("hivepost_workspace_wasm"), "{body}");
    assert!(!body.contains("<script"), "{body}");
    // 管理员访问 `/` 也仍是公开首页，不是旧工作区应用。
    let (status, _, body) = http(port, "GET", "/", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("hivepost_workspace_wasm"), "{body}");

    // 公开个人空间 `/space/{username}`：公开资料 + 已发布内容；访客不显示管理入口；无邮箱泄露。
    let (status, head, body) = http(port, "GET", "/space/route_owner", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert_public_security(&head, &body, "公开个人空间");
    assert_content_cacheable(&head, &body, "公开个人空间");
    assert!(body.contains("@route_owner"), "{body}");
    assert!(body.contains("作者文章 &lt;b&gt;x&lt;/b&gt;"), "{body}");
    assert!(body.contains("href=\"/c/post/author-post\""), "{body}");
    assert!(
        body.contains(&format!(
            "rel=\"canonical\" href=\"http://127.0.0.1:{port}/space/route_owner\""
        )),
        "{body}"
    );
    assert!(!body.contains("route_owner@example.com"), "{body}");
    assert!(!body.contains("草稿标题"), "{body}");
    assert!(!body.contains("进入工作区"), "{body}");
    assert!(!body.contains("创作台"), "{body}");
    assert!(!body.contains("账户设置"), "{body}");
    assert!(!body.contains("href=\"/account\""), "{body}");
    // 用户名大小写不敏感，规范链接使用账号原用户名。
    let (status, _, body) = http(port, "GET", "/space/ROUTE_OWNER", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("/space/route_owner"), "{body}");
    // 本人访问：显示管理入口且不缓存（no-store、无 ETag）。
    let (status, head, body) = http(port, "GET", "/space/route_owner", None, &admin_only);
    assert_eq!(status, 200, "{body}");
    assert_public_security(&head, &body, "本人个人空间");
    assert!(body.contains("进入工作区"), "{body}");
    assert!(body.contains("href=\"/workspace\""), "{body}");
    assert!(body.contains("创作台"), "{body}");
    assert!(body.contains("href=\"/studio\""), "{body}");
    assert!(body.contains("账户设置"), "{body}");
    assert!(body.contains("href=\"/account\""), "{body}");
    let low_head = head.to_ascii_lowercase();
    assert!(low_head.contains("cache-control: no-store"), "{head}");
    assert!(!low_head.contains("etag:"), "{head}");
    // 普通成员自己的空间：空态 + 管理入口；访客看空态但无管理入口。
    let (status, head, body) = http(port, "GET", "/space/route_member", None, &member_headers);
    assert_eq!(status, 200, "{body}");
    assert_public_security(&head, &body, "成员本人空间");
    assert!(body.contains("暂无已发布内容。"), "{body}");
    assert!(body.contains("进入工作区"), "{body}");
    assert!(body.contains("创作台"), "{body}");
    assert!(body.contains("href=\"/studio\""), "{body}");
    assert!(body.contains("账户设置"), "{body}");
    assert!(body.contains("href=\"/account\""), "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{head}"
    );
    let (status, head, body) = http(port, "GET", "/space/route_member", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert_content_cacheable(&head, &body, "成员公开空间");
    assert!(body.contains("暂无已发布内容。"), "{body}");
    assert!(!body.contains("进入工作区"), "{body}");
    assert!(!body.contains("创作台"), "{body}");
    assert!(!body.contains("账户设置"), "{body}");
    // 非本人登录访问别人空间：仍是公开缓存页，不显示管理入口。
    let (status, head, body) = http(port, "GET", "/space/route_owner", None, &member_headers);
    assert_eq!(status, 200, "{body}");
    assert_content_cacheable(&head, &body, "他人查看个人空间");
    assert!(!body.contains("进入工作区"), "{body}");
    assert!(!body.contains("创作台"), "{body}");
    assert!(!body.contains("账户设置"), "{body}");
    // 未知用户/空路径 404。
    for path in ["/space/nobody", "/space", "/space/"] {
        let (status, head, body) = http(port, "GET", path, None, &[]);
        assert_eq!(status, 404, "{path} 应 404：{body}");
        assert_public_security(&head, &body, path);
        assert!(body.contains("页面不存在"), "{path}：{body}");
    }

    // 内容详情页带作者链接到个人空间。
    let (status, _, body) = http(port, "GET", "/c/post/author-post", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("href=\"/space/route_owner\""), "{body}");
    assert!(body.contains("作者：route_owner"), "{body}");

    // `/account` 是受保护的账户设置页（成员与管理员均可访问，仅本人数据）。
    let (status, head, _) = http(port, "GET", "/account", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "/login?next=%2Faccount");
    let mut app_js_path = String::new();
    for (cookie, label) in [(&member_cookie, "成员"), (&admin_cookie, "管理员")] {
        let headers = [("Cookie", cookie.as_str())];
        let (status, head, body) = http(port, "GET", "/account", None, &headers);
        assert_eq!(status, 200, "{label} 应可访问账户设置：{body}");
        let csp = header_line(&head, "content-security-policy");
        assert!(
            csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
            "{csp}"
        );
        assert!(csp.contains("style-src 'self'"), "{csp}");
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert_eq!(header_line(&head, "cache-control"), "no-store");
        assert!(body.contains("/assets/app."), "{body}");
        assert!(body.contains("data-app-view=\"account\""), "{body}");
        assert!(
            body.contains("<title>路由测试站 账户设置</title>"),
            "{body}"
        );
        assert!(body.contains("账号与安全"), "{body}");
        assert!(body.contains("隐私与数据导出"), "{body}");
        assert!(body.contains("href=\"/workspace\""), "{body}");
        assert!(body.contains("href=\"/studio\""), "{body}");
        assert!(!body.contains("<script>"), "{body}");
        assert!(!body.contains("style="), "{body}");
        if app_js_path.is_empty() {
            app_js_path = body
                .split("src=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap()
                .to_string();
        }
    }
    assert!(app_js_path.starts_with("/assets/app.") && app_js_path.ends_with(".js"));
    let (status, _, app_js) = http(port, "GET", &app_js_path, None, &[]);
    assert_eq!(status, 200, "{app_js}");
    for marker in [
        "security-panel",
        "security-password-form",
        "totp-setup",
        "privacy-export-button",
        "/api/auth/password",
        "/api/auth/totp/setup",
        "/api/auth/totp/confirm",
        "/api/auth/totp/disable",
        "/api/account/privacy/export",
        "nav-workspace-link",
        "nav-account-link",
        "IS_ACCOUNT_VIEW",
        "/account?onboarding=password",
    ] {
        assert!(app_js.contains(marker), "app.js 缺少 {marker}");
    }

    // `/workspace` 是受保护的工作区应用；未登录跳登录，成员与管理员可进；旧 `/` 不再返回应用。
    let (status, head, _) = http(port, "GET", "/workspace", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "/login?next=%2Fworkspace");
    for (cookie, label) in [(&member_cookie, "成员"), (&admin_cookie, "管理员")] {
        let headers = [("Cookie", cookie.as_str())];
        let (status, head, body) = http(port, "GET", "/workspace", None, &headers);
        assert_eq!(status, 200, "{label} 应可访问工作区：{body}");
        let csp = header_line(&head, "content-security-policy");
        assert!(
            csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
            "{csp}"
        );
        assert!(body.contains("/assets/app."), "{body}");
        assert!(body.contains("data-wasm-asset="), "{body}");
        assert!(body.contains("data-app-view=\"workspace\""), "{body}");
        assert!(body.contains("<title>路由测试站 工作区</title>"), "{body}");
        // 账号与安全面板已拆到 `/account`：`/workspace` 页面壳不再包含账号安全面板标记。
        assert!(!body.contains("账号与安全"), "{body}");
        assert!(!body.contains("security-panel"), "{body}");
        assert!(!body.contains("隐私与数据导出"), "{body}");
        assert!(!body.contains("href=\"/account\""), "{body}");
        assert_eq!(header_line(&head, "cache-control"), "no-store");
    }
    // 旧 `/app`、`/admin` 保持 404。
    for old in ["/app", "/admin"] {
        let (status, _, _) = http(port, "GET", old, None, &[("Cookie", admin_cookie.as_str())]);
        assert_eq!(status, 404, "{old} 应保持 404");
    }
    // 成员访问 `/console` 被送回自己的个人空间。
    let (status, head, _) = http(port, "GET", "/console", None, &member_headers);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "/space/route_member");
    let (status, _, body) = http(port, "GET", "/console", None, &admin_only);
    assert_eq!(status, 200, "{body}");

    // `/studio` 创作台页面：未登录跳登录，成员与管理员均 200（严格 CSP、无 wasm、no-store）。
    let (status, head, _) = http(port, "GET", "/studio", None, &[]);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "/login?next=%2Fstudio");
    for (cookie, label) in [(&member_cookie, "成员"), (&admin_cookie, "管理员")] {
        let (status, head, body) =
            http(port, "GET", "/studio", None, &[("Cookie", cookie.as_str())]);
        assert_eq!(status, 200, "{label} 应可访问创作台：{body}");
        let csp = header_line(&head, "content-security-policy");
        assert!(csp.contains("script-src 'self'"), "{csp}");
        assert!(csp.contains("style-src 'self'"), "{csp}");
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert!(!csp.contains("wasm-unsafe-eval"), "{csp}");
        assert_eq!(header_line(&head, "cache-control"), "no-store");
        assert!(body.contains("data-studio-shell=\"true\""), "{body}");
        assert!(body.contains("/assets/studio."), "{body}");
        assert!(body.contains("<title>路由测试站 创作台</title>"), "{body}");
        assert!(!body.contains("<script>"), "{body}");
        assert!(!body.contains("style="), "{body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_profile_handle_history_and_sitemap() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 public_profile_handle_history_and_sitemap：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "公开资料站",
        "adminUsername": "profile_owner",
        "adminEmail": "profile_owner@example.com",
        "adminPassword": "Maple-Vault-Pass-Profile-2026",
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
    let (admin_cookie, admin_csrf, admin_login) =
        login_or_fail(port, "profile_owner", "Maple-Vault-Pass-Profile-2026");
    assert_eq!(admin_login["redirectTo"], "/console");
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    for (username, password) in [
        ("profile_member", "Cedar-Vault-Pass-Profile-2026"),
        ("profile_other", "Birch-Vault-Pass-Profile-2026"),
        ("profile_disabled", "Spruce-Vault-Pass-Profile-2026"),
    ] {
        let create = json!({
            "username": username,
            "password": password,
            "instanceAdmin": false,
            "workspaceRole": "workspace_viewer",
        });
        let (status, _, body) = http(
            port,
            "POST",
            "/api/platform/admin/accounts",
            Some(&create.to_string()),
            &admin_headers,
        );
        assert_eq!(status, 200, "创建成员 {username} 失败：{body}");
    }
    let (member_cookie, member_csrf, member_login) =
        login_or_fail(port, "profile_member", "Cedar-Vault-Pass-Profile-2026");
    assert_eq!(member_login["redirectTo"], "/space/profile_member");
    assert_eq!(
        member_login["user"]["publicHandle"], "profile_member",
        "{member_login}"
    );
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let member_only = [("Cookie", member_cookie.as_str())];
    let (other_cookie, other_csrf, other_login) =
        login_or_fail(port, "profile_other", "Birch-Vault-Pass-Profile-2026");
    assert_eq!(other_login["redirectTo"], "/space/profile_other");
    let other_headers = [
        ("Cookie", other_cookie.as_str()),
        ("X-Hivepost-CSRF", other_csrf.as_str()),
    ];

    // 成员发布一篇内容，后续验证作者链接改指向公开 handle。
    let entry_payload = json!({
        "typeKey": "post",
        "title": "成员公开文章",
        "slug": "profile-post",
        "excerpt": "作者文章摘要",
        "body": "作者文章正文",
        "fields": {},
        "termIds": [],
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&entry_payload.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "成员发布内容失败：{body}");

    // 公开资料接口：未登录 401、缺 CSRF 403、默认 handle 等于登录用户名。
    let (status, _, body) = http(port, "GET", "/api/account/profile", None, &[]);
    assert_eq!(status, 401, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");
    let initial_update = json!({
        "handle": "profile_member",
        "displayName": "",
        "bio": "",
        "avatarMediaId": null,
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/account/profile",
        Some(&initial_update.to_string()),
        &member_only,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");
    let (status, _, body) = http(port, "GET", "/api/account/profile", None, &member_only);
    assert_eq!(status, 200, "{body}");
    let initial_profile = json_body(&body)["profile"].clone();
    assert_eq!(initial_profile["handle"], "profile_member");
    assert_eq!(initial_profile["publicPath"], "/space/profile_member");
    assert_eq!(initial_profile["username"], "profile_member");
    assert_eq!(initial_profile["bio"], "");
    assert!(initial_profile["avatarUrl"].is_null(), "{initial_profile}");

    // 上传头像（复用创作台图片上传，仅本人范围）并保存公开资料：大小写归一化为小写。
    let png = make_png(120, 80);
    let (status, _, bytes) = http_raw(
        port,
        "POST",
        "/api/studio/content/media/upload?filename=avatar.png",
        Some(&png),
        Some("application/octet-stream"),
        &member_headers,
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    let asset = json_body(&String::from_utf8_lossy(&bytes))["asset"].clone();
    let avatar_id = asset["id"].as_str().unwrap().to_string();
    let avatar_sha = asset["sha256"].as_str().unwrap().to_string();
    let profile_payload = json!({
        "handle": "MyHandle",
        "displayName": "我的昵称",
        "bio": "简介第一行\n<script>x</script>",
        "avatarMediaId": avatar_id,
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/account/profile",
        Some(&profile_payload.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "保存公开资料失败：{body}");
    let profile = json_body(&body)["profile"].clone();
    assert_eq!(profile["handle"], "myhandle");
    assert_eq!(profile["publicPath"], "/space/myhandle");
    assert_eq!(profile["displayName"], "我的昵称");
    assert_eq!(profile["bio"], "简介第一行\n<script>x</script>");
    assert_eq!(profile["avatarMediaId"], avatar_id.as_str());
    assert_eq!(
        profile["avatarUrl"],
        format!("/media/{avatar_sha}").as_str()
    );

    // 登录后会话与落地页跟随公开 handle。
    let (status, _, body) = http(port, "GET", "/api/auth/me", None, &member_only);
    assert_eq!(status, 200, "{body}");
    let me = json_body(&body);
    assert_eq!(me["user"]["publicHandle"], "myhandle");
    assert_eq!(me["redirectTo"], "/space/myhandle");
    let (_, _, relogin) = login_or_fail(port, "profile_member", "Cedar-Vault-Pass-Profile-2026");
    assert_eq!(relogin["redirectTo"], "/space/myhandle");
    let (status, head, _) = http(port, "GET", "/console", None, &member_only);
    assert_eq!(status, 302, "{head}");
    assert_eq!(header_line(&head, "location"), "/space/myhandle");

    // 公开主页：当前 handle 可缓存、规范链接、资料转义、头像与已发布内容；不泄露登录用户名/邮箱。
    let (status, head, body) = http(port, "GET", "/space/myhandle", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert_public_security(&head, &body, "公开 handle 主页");
    assert_content_cacheable(&head, &body, "公开 handle 主页");
    assert!(body.contains("@myhandle"), "{body}");
    assert!(body.contains("我的昵称（@myhandle）的公开主页"), "{body}");
    assert!(body.contains("简介第一行"), "{body}");
    assert!(body.contains("&lt;script&gt;x&lt;/script&gt;"), "{body}");
    assert!(!body.contains("<script>x</script>"), "{body}");
    assert!(
        body.contains(&format!(
            "src=\"/media/{avatar_sha}\" alt=\"我的昵称\" width=\"96\" height=\"64\""
        )),
        "{body}"
    );
    assert!(body.contains("成员公开文章"), "{body}");
    assert!(body.contains("href=\"/c/post/profile-post\""), "{body}");
    assert!(
        body.contains(&format!(
            "rel=\"canonical\" href=\"http://127.0.0.1:{port}/space/myhandle\""
        )),
        "{body}"
    );
    assert!(!body.contains("profile_member@example.com"), "{body}");
    assert!(!body.contains("profile_member"), "{body}");
    assert!(!body.contains("进入工作区"), "{body}");
    // 当前 handle 大小写不敏感（直接 200，规范链接仍用小写 handle）。
    let (status, _, body) = http(port, "GET", "/space/MYHANDLE", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("/space/myhandle"), "{body}");
    // 旧用户名链接 302 到新 handle，no-store。
    let (status, head, body) = http(port, "GET", "/space/profile_member", None, &[]);
    assert_eq!(status, 302, "{body}");
    assert_eq!(header_line(&head, "location"), "/space/myhandle");
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{head}"
    );
    // 内容详情页作者链接与标签改为公开 handle。
    let (status, _, body) = http(port, "GET", "/c/post/profile-post", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("href=\"/space/myhandle\""), "{body}");
    assert!(body.contains("作者：myhandle"), "{body}");
    assert!(!body.contains("/space/profile_member"), "{body}");

    // 校验失败：保留字 / 格式 / 超长 / 未知字段 / 非法头像 / 他人占用（当前与历史 handle）。
    for (handle, expected_status, expected_code) in [
        ("admin", 400, "profile.handle-reserved"),
        ("studio", 400, "profile.handle-reserved"),
        ("ab", 400, "profile.handle"),
        ("bad!", 400, "profile.handle"),
        ("-leading", 400, "profile.handle"),
    ] {
        let payload = json!({
            "handle": handle,
            "displayName": "",
            "bio": "",
            "avatarMediaId": null,
        });
        let (status, _, body) = http(
            port,
            "POST",
            "/api/account/profile",
            Some(&payload.to_string()),
            &member_headers,
        );
        assert_eq!(status, expected_status, "{handle}：{body}");
        assert_eq!(json_body(&body)["code"], expected_code, "{handle}：{body}");
    }
    let long_handle = "a".repeat(33);
    let long_bio = "简".repeat(501);
    let long_name = "名".repeat(81);
    for (payload, expected_code) in [
        (
            json!({ "handle": long_handle, "displayName": "", "bio": "", "avatarMediaId": null }),
            "profile.handle",
        ),
        (
            json!({ "handle": "myhandle", "displayName": long_name, "bio": "", "avatarMediaId": null }),
            "profile.display-name",
        ),
        (
            json!({ "handle": "myhandle", "displayName": "昵称", "bio": long_bio, "avatarMediaId": null }),
            "profile.bio",
        ),
        (
            json!({ "handle": "myhandle", "displayName": "昵称", "bio": "", "avatarMediaId": "med_missing" }),
            "profile.avatar",
        ),
        (
            json!({ "displayName": "", "bio": "", "avatarMediaId": null }),
            "profile.request",
        ),
        (
            json!({ "handle": "myhandle", "displayName": "", "bio": "", "avatarMediaId": null, "extra": 1 }),
            "profile.request",
        ),
    ] {
        let (status, _, body) = http(
            port,
            "POST",
            "/api/account/profile",
            Some(&payload.to_string()),
            &member_headers,
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(json_body(&body)["code"], expected_code, "{body}");
    }
    for taken_handle in ["myhandle", "profile_member", "myhandle"] {
        let payload = json!({
            "handle": taken_handle,
            "displayName": "",
            "bio": "",
            "avatarMediaId": null,
        });
        let (status, _, body) = http(
            port,
            "POST",
            "/api/account/profile",
            Some(&payload.to_string()),
            &other_headers,
        );
        assert_eq!(status, 409, "{taken_handle}：{body}");
        assert_eq!(json_body(&body)["code"], "profile.handle-taken");
    }

    // 再次改名：旧 handle 链均 302 到最新地址；清空简介/头像后公开页恢复默认资料。
    let second_payload = json!({
        "handle": "second_handle",
        "displayName": "",
        "bio": "",
        "avatarMediaId": null,
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/account/profile",
        Some(&second_payload.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "{body}");
    let second = json_body(&body)["profile"].clone();
    assert_eq!(second["handle"], "second_handle");
    assert_eq!(second["bio"], "");
    assert!(second["avatarUrl"].is_null(), "{second}");
    for old in ["/space/myhandle", "/space/profile_member"] {
        let (status, head, _) = http(port, "GET", old, None, &[]);
        assert_eq!(status, 302, "{old} 应 302");
        assert_eq!(header_line(&head, "location"), "/space/second_handle");
        assert!(
            head.to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{head}"
        );
    }
    let (status, _, body) = http(port, "GET", "/space/second_handle", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("@second_handle"), "{body}");
    assert!(body.contains("second_handle 的公开主页"), "{body}");
    assert!(!body.contains("src=\"/media/"), "{body}");
    assert!(!body.contains("简介第一行"), "{body}");
    assert!(!body.contains("我的昵称"), "{body}");
    assert!(!body.contains("profile_member"), "{body}");

    // 历史 handle 仍占用命名空间：不能作为新账号用户名注册。
    let reuse = json!({
        "username": "myhandle",
        "password": "Willow-Vault-Pass-Profile-2026",
        "instanceAdmin": false,
        "workspaceRole": "workspace_viewer",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts",
        Some(&reuse.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.username-taken");

    // 停用账号：当前 handle 与历史 handle 均 404（不 302、不泄露公开资料）。
    let (disabled_cookie, disabled_csrf, _) =
        login_or_fail(port, "profile_disabled", "Spruce-Vault-Pass-Profile-2026");
    let disabled_headers = [
        ("Cookie", disabled_cookie.as_str()),
        ("X-Hivepost-CSRF", disabled_csrf.as_str()),
    ];
    let disabled_update = json!({
        "handle": "disabled_handle",
        "displayName": "停用用户",
        "bio": "不应公开",
        "avatarMediaId": null,
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/account/profile",
        Some(&disabled_update.to_string()),
        &disabled_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/accounts/profile_disabled/disabled",
        Some(&json!({ "disabled": true }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    for path in ["/space/disabled_handle", "/space/profile_disabled"] {
        let (status, head, body) = http(port, "GET", path, None, &[]);
        assert_eq!(status, 404, "{path}：{body}");
        assert!(
            head.to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{head}"
        );
        assert!(body.contains("页面不存在"), "{body}");
        assert!(!body.contains("停用用户"), "{body}");
        assert!(!body.contains("不应公开"), "{body}");
    }

    // 站点地图：包含首页与启用账号当前公开 handle，不含旧 handle/停用账号。
    let (status, _, body) = http(port, "GET", "/sitemap.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(&format!("<loc>http://127.0.0.1:{port}/</loc>")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<loc>http://127.0.0.1:{port}/space/second_handle</loc>"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<loc>http://127.0.0.1:{port}/space/profile_other</loc>"
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<loc>http://127.0.0.1:{port}/c/post/profile-post</loc>"
        )),
        "{body}"
    );
    for absent in [
        "/space/myhandle",
        "/space/profile_member",
        "/space/disabled_handle",
        "/space/profile_disabled",
    ] {
        assert!(!body.contains(absent), "站点地图不应包含 {absent}：{body}");
    }

    // 审计含 account.profile.update 且不包含简介正文。
    let (status, _, body) = http(
        port,
        "GET",
        "/api/console/audit?limit=200",
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let events = json_body(&body)["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        events
            .iter()
            .any(|event| event["action"] == "account.profile.update"),
        "缺少公开资料审计：{body}"
    );
    assert!(!body.contains("简介第一行"), "审计不得包含简介正文：{body}");
    assert!(!body.contains("<script>"), "审计不得包含简介标记：{body}");
}

fn login_or_fail(port: u16, username: &str, password: &str) -> (String, String, Value) {
    let payload = json!({ "username": username, "password": password }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&payload), &[]);
    assert_eq!(status, 200, "登录失败（{username}）：{body}");
    let cookie = cookie_from_head(&head);
    let parsed = json_body(&body);
    let csrf = parsed["csrfToken"].as_str().unwrap().to_string();
    (cookie, csrf, parsed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_rss_feeds_and_autodiscovery() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 public_rss_feeds_and_autodiscovery：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "订阅源测试站",
        "adminUsername": "feed_owner",
        "adminEmail": "feed_owner@example.com",
        "adminPassword": "Maple-Vault-Pass-Feed-2026",
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    let (admin_cookie, admin_csrf, _) =
        login_or_fail(port, "feed_owner", "Maple-Vault-Pass-Feed-2026");
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];
    let admin_only = [("Cookie", admin_cookie.as_str())];

    // 分类术语 → 订阅条目输出 <category>。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/terms",
        Some(&json!({ "taxonomy": "category", "slug": "tech", "name": "技术" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let term_id = json_body(&body)["term"]["id"].as_str().unwrap().to_string();

    // 管理员发布一篇 post、一篇 page 与一篇草稿。
    let admin_post = json!({
        "typeKey": "post",
        "title": "订阅标题 <b>&\"x\"</b>",
        "slug": "feed-post-1",
        "excerpt": "摘要 <script>alert(1)</script> & 说明",
        "body": "正文段落",
        "fields": {},
        "termIds": [term_id],
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&admin_post.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "管理员发布文章失败：{body}");
    let page_payload = json!({
        "typeKey": "page",
        "title": "关于我们",
        "slug": "about",
        "excerpt": "页面摘要",
        "body": "页面正文",
        "fields": {},
        "termIds": [],
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&page_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "管理员发布页面失败：{body}");
    let draft_payload = json!({
        "typeKey": "post",
        "title": "草稿不应出现",
        "slug": "draft-hidden",
        "excerpt": "草稿摘要",
        "body": "草稿正文",
        "fields": {},
        "termIds": [],
        "status": "draft",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&draft_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "管理员创建草稿失败：{body}");

    // 普通成员：先改公开资料（自定义 handle/昵称/简介），再经创作台发布一篇文章与一篇草稿。
    let create_member = json!({
        "username": "feed_member",
        "password": "Cedar-Vault-Pass-Feed-2026",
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
    let (member_cookie, member_csrf, _) =
        login_or_fail(port, "feed_member", "Cedar-Vault-Pass-Feed-2026");
    let member_headers = [
        ("Cookie", member_cookie.as_str()),
        ("X-Hivepost-CSRF", member_csrf.as_str()),
    ];
    let profile_payload = json!({
        "handle": "feed_writer",
        "displayName": "订阅作者",
        "bio": "作者简介 & <b>粗体</b>",
        "avatarMediaId": null,
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/account/profile",
        Some(&profile_payload.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "保存公开资料失败：{body}");
    let member_post = json!({
        "typeKey": "post",
        "title": "作者文章",
        "slug": "author-feed-post",
        "excerpt": "作者摘要",
        "body": "作者正文",
        "fields": {},
        "termIds": [],
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&member_post.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "成员发布文章失败：{body}");
    let member_draft = json!({
        "typeKey": "post",
        "title": "成员草稿不应出现",
        "slug": "member-draft",
        "excerpt": "成员草稿摘要",
        "body": "成员草稿正文",
        "fields": {},
        "termIds": [],
        "status": "draft",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/studio/content/entries",
        Some(&member_draft.to_string()),
        &member_headers,
    );
    assert_eq!(status, 200, "成员创建草稿失败：{body}");

    let origin = format!("http://127.0.0.1:{port}");

    // 1) 全站订阅源：RSS 2.0、缓存头、转义、仅已发布内容、绝对链接。
    let (status, head, body) = http(port, "GET", "/feed.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: application/rss+xml; charset=utf-8"),
        "{head}"
    );
    assert!(
        lower.contains("cache-control: public, max-age=0, must-revalidate"),
        "{head}"
    );
    assert!(lower.contains("etag: \""), "{head}");
    assert!(
        body.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
        "{body}"
    );
    assert!(
        body.contains("<rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\">"),
        "{body}"
    );
    assert!(body.contains("<title>订阅源测试站</title>"), "{body}");
    assert!(body.contains(&format!("<link>{origin}/</link>")), "{body}");
    assert!(
        body.contains(&format!(
            "<atom:link href=\"{origin}/feed.xml\" rel=\"self\" type=\"application/rss+xml\"/>"
        )),
        "{body}"
    );
    assert!(body.contains("<lastBuildDate>"), "{body}");
    assert!(
        body.contains("<title>订阅标题 &lt;b&gt;&amp;&quot;x&quot;&lt;/b&gt;</title>"),
        "{body}"
    );
    assert!(
        body.contains(
            "<description>摘要 &lt;script&gt;alert(1)&lt;/script&gt; &amp; 说明</description>"
        ),
        "{body}"
    );
    assert!(
        body.contains(&format!("<link>{origin}/c/post/feed-post-1</link>")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<guid isPermaLink=\"true\">{origin}/c/post/feed-post-1</guid>"
        )),
        "{body}"
    );
    assert!(body.contains("<category>技术</category>"), "{body}");
    assert!(body.contains("<title>关于我们</title>"), "{body}");
    assert!(body.contains("<title>作者文章</title>"), "{body}");
    assert!(!body.contains("草稿不应出现"), "{body}");
    assert!(!body.contains("成员草稿不应出现"), "{body}");
    assert!(!body.contains("<script>"), "{body}");
    assert!(body.contains("+0000</pubDate>"), "{body}");
    assert!(body.contains("</channel>\n</rss>\n"), "{body}");
    assert_eq!(body.matches("<item>").count(), 3, "{body}");

    // 条件请求：匹配 ETag 返回 304（空正文），不匹配返回 200。
    let etag = header_line(&head, "etag");
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
    let (status, head304, body304) = http(
        port,
        "GET",
        "/feed.xml",
        None,
        &[("If-None-Match", etag.as_str())],
    );
    assert_eq!(status, 304, "{body304}");
    let lower304 = head304.to_ascii_lowercase();
    assert!(lower304.contains("etag: "), "{head304}");
    assert!(
        lower304.contains("cache-control: public, max-age=0, must-revalidate"),
        "{head304}"
    );
    assert!(body304.is_empty(), "{body304}");
    let (status, _, body200) = http(
        port,
        "GET",
        "/feed.xml",
        None,
        &[("If-None-Match", "\"stale-etag\"")],
    );
    assert_eq!(status, 200, "{body200}");
    assert!(body200.contains("<title>订阅源测试站</title>"), "{body200}");

    // 2) 类型订阅源：仅该类型已发布内容，未知/非法类型 404。
    let (status, head, body) = http(port, "GET", "/c/post/feed.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/rss+xml; charset=utf-8"),
        "{head}"
    );
    assert!(
        body.contains("<title>文章 - 订阅源测试站</title>"),
        "{body}"
    );
    assert!(
        body.contains(&format!("<link>{origin}/c/post</link>")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<atom:link href=\"{origin}/c/post/feed.xml\" rel=\"self\" type=\"application/rss+xml\"/>"
        )),
        "{body}"
    );
    assert!(
        body.contains("<title>订阅标题 &lt;b&gt;&amp;&quot;x&quot;&lt;/b&gt;</title>"),
        "{body}"
    );
    assert!(body.contains("<title>作者文章</title>"), "{body}");
    assert!(!body.contains("关于我们"), "{body}");
    assert!(!body.contains("草稿不应出现"), "{body}");
    assert!(!body.contains("成员草稿不应出现"), "{body}");
    assert_eq!(body.matches("<item>").count(), 2, "{body}");

    let (status, _, body) = http(port, "GET", "/c/page/feed.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<title>页面 - 订阅源测试站</title>"),
        "{body}"
    );
    assert!(body.contains("<title>关于我们</title>"), "{body}");
    assert!(!body.contains("订阅标题"), "{body}");
    assert!(!body.contains("作者文章"), "{body}");
    assert_eq!(body.matches("<item>").count(), 1, "{body}");

    for bad in ["/c/nope/feed.xml", "/c/Bad_Key/feed.xml"] {
        let (status, head, body) = http(port, "GET", bad, None, &[]);
        assert_eq!(status, 404, "{bad}: {body}");
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: text/plain; charset=utf-8"),
            "{bad}: {head}"
        );
        assert!(lower.contains("cache-control: no-store"), "{bad}: {head}");
        assert_eq!(body.trim(), "Not Found", "{bad}");
    }

    // 3) 作者订阅源：按当前公开 handle（大小写不敏感）、旧 handle 302 到新 handle、未知 404。
    let (status, head, body) = http(port, "GET", "/space/feed_writer/feed.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/rss+xml; charset=utf-8"),
        "{head}"
    );
    assert!(
        body.contains("<title>订阅作者 - 订阅源测试站</title>"),
        "{body}"
    );
    assert!(
        body.contains("<description>作者简介 &amp; &lt;b&gt;粗体&lt;/b&gt;</description>"),
        "{body}"
    );
    assert!(
        body.contains(&format!("<link>{origin}/space/feed_writer</link>")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<atom:link href=\"{origin}/space/feed_writer/feed.xml\" rel=\"self\" type=\"application/rss+xml\"/>"
        )),
        "{body}"
    );
    assert!(body.contains("<title>作者文章</title>"), "{body}");
    assert!(!body.contains("订阅标题"), "{body}");
    assert!(!body.contains("关于我们"), "{body}");
    assert!(!body.contains("成员草稿不应出现"), "{body}");
    assert_eq!(body.matches("<item>").count(), 1, "{body}");

    let (status, _, body) = http(port, "GET", "/space/FEED_WRITER/feed.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("<title>作者文章</title>"), "{body}");

    let (status, head, body) = http(port, "GET", "/space/feed_member/feed.xml", None, &[]);
    assert_eq!(status, 302, "{body}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("location: /space/feed_writer/feed.xml"),
        "{head}"
    );
    assert!(lower.contains("cache-control: no-store"), "{head}");

    let (status, head, body) = http(port, "GET", "/space/nobody_here/feed.xml", None, &[]);
    assert_eq!(status, 404, "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{head}"
    );
    assert_eq!(body.trim(), "Not Found");

    // 4) 公开页 head 自动发现链接（首页 / 类型列表 / 内容详情 / 个人空间）。
    let site_link = format!(
        "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"订阅源测试站\" href=\"{origin}/feed.xml\">"
    );
    let (status, _, body) = http(port, "GET", "/", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&site_link), "{body}");
    assert_eq!(body.matches("rel=\"alternate\"").count(), 1, "{body}");

    let (status, _, body) = http(port, "GET", "/c/post", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&site_link), "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"文章 - 订阅源测试站\" href=\"{origin}/c/post/feed.xml\">"
        )),
        "{body}"
    );

    let (status, _, body) = http(port, "GET", "/c/post/feed-post-1", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&site_link), "{body}");
    assert!(
        body.contains(&format!("href=\"{origin}/c/post/feed.xml\"")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"feed_owner - 订阅源测试站\" href=\"{origin}/space/feed_owner/feed.xml\">"
        )),
        "{body}"
    );

    let (status, _, body) = http(port, "GET", "/space/feed_writer", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&site_link), "{body}");
    assert!(
        body.contains(&format!(
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"订阅作者 - 订阅源测试站\" href=\"{origin}/space/feed_writer/feed.xml\">"
        )),
        "{body}"
    );

    // 5) 维护模式：三个订阅源均 503 纯文本且 no-store，关闭后恢复 200。
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&json!({ "enabled": true, "message": "维护中" }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    for path in [
        "/feed.xml",
        "/c/post/feed.xml",
        "/space/feed_writer/feed.xml",
    ] {
        let (status, head, body) = http(port, "GET", path, None, &[]);
        assert_eq!(status, 503, "{path}: {body}");
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: text/plain; charset=utf-8"),
            "{path}: {head}"
        );
        assert!(lower.contains("cache-control: no-store"), "{path}: {head}");
        assert_eq!(body.trim(), "Service Unavailable", "{path}");
    }
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&json!({ "enabled": false }).to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = http(port, "GET", "/feed.xml", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("<title>订阅源测试站</title>"), "{body}");
    // admin_only 仅用于证明未拆的账号会话头结构正确（未参与写操作）。
    let _ = admin_only;
}
