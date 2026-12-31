//! 统一块（组件）契约 S1 验收（真实 PostgreSQL + 站点进程）：
//! - 正文写入 API 持久化 `schemaVersion`，语义块数据仍保持旧扁平形状与旧正文 API 行为；
//! - 旧正文块（标题/段落/引用/列表/代码/图片）公开页输出逐项不回归；
//! - 直接落库的版本化节点（schemaVersion=1 规范节点）与旧扁平块都能迁移渲染；
//! - 直接落库的未知块类型在公开页安全降级（转义文本/跳过），不 500、不 panic、不 XSS；
//! - 内容 API 仍校验正文并返回原条目结构（未知块不导致管理接口崩溃）。

mod support;

use image::{ImageFormat, Rgb, RgbImage};
use serde_json::{json, Value};
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::pg::TestDatabase;
use tempfile::tempdir;

const ADMIN_USERNAME: &str = "block_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Block-2026";
const ADMIN_EMAIL: &str = "block_owner@example.com";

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
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, response[body_start..].to_vec())
}

fn http(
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
    let image = RgbImage::from_fn(width, height, |x, y| {
        Rgb([(x % 256) as u8, (y % 256) as u8, 128])
    });
    let mut out = Cursor::new(Vec::new());
    image.write_to(&mut out, ImageFormat::Png).unwrap();
    out.into_inner()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_registry_contract_preserves_content_api_and_public_render() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!("跳过 block_registry_contract_preserves_content_api_and_public_render：未配置 PostgreSQL 测试环境");
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "块契约测试站",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");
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

    // 上传图片供正文图片块引用。
    let png = make_png(600, 300);
    let (status, head, bytes) = http_raw(
        port,
        "POST",
        "/api/console/content/media/upload?filename=block.png&alt=%E7%A4%BA%E6%84%8F%E5%9B%BE",
        Some(&png),
        Some("application/octet-stream"),
        &admin_headers,
    );
    let upload_body = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(status, 200, "{head}\n{upload_body}");
    let image_sha = json_body(&upload_body)["asset"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // 1) 内容 API 写入旧 Markdown 正文：返回 blocks 仍为旧扁平形状 + schemaVersion 持久化。
    let body_text = format!(
        "## 二级标题 <b>x</b>\n\n第一段 <script>alert(1)</script>\n\n> 引用 <i>内容</i>\n\n- 条目一\n- 条目二\n\n1. 有序一\n2. 有序二\n\n```rust\nfn main() {{ println!(\"<tag>\"); }}\n```\n\n![示意图](/media/{image_sha})"
    );
    let entry_payload = json!({
        "typeKey": "post",
        "title": "块契约正文",
        "slug": "block-contract",
        "excerpt": "块契约摘要",
        "body": body_text,
        "fields": { "subtitle": "副标题" },
        "termIds": [],
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&entry_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建内容失败：{body}");
    let entry = json_body(&body)["entry"].clone();
    let entry_id = entry["id"].as_str().unwrap().to_string();
    let blocks = entry["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 7, "{entry}");
    for block in blocks {
        assert_eq!(
            block["schemaVersion"], 1,
            "写入路径应持久化 schemaVersion：{block}"
        );
    }
    assert_eq!(blocks[0]["type"], "heading");
    assert_eq!(blocks[0]["level"], 2);
    assert_eq!(blocks[0]["text"], "二级标题 <b>x</b>");
    assert!(blocks[0].get("props").is_none());
    assert_eq!(blocks[2]["type"], "quote");
    assert_eq!(blocks[2]["text"], "引用 <i>内容</i>");
    assert_eq!(blocks[6]["type"], "image");
    assert_eq!(blocks[6]["sha256"], image_sha.as_str());
    assert!(entry["body"]
        .as_str()
        .unwrap()
        .contains("## 二级标题 <b>x</b>"));

    // 内容 API 校验行为不变：非法正文仍 400 content.body，缺 CSRF 仍 403。
    let mut bad = entry_payload.clone();
    bad["slug"] = json!("block-bad");
    bad["body"] = json!("```rust\nlet x = 1;");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&bad.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(json_body(&body)["code"], "content.body");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&entry_payload.to_string()),
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_body(&body)["code"], "auth.csrf");

    // 2) 旧正文公开页渲染不回归（既有块类型输出保持不变、严格 CSP、转义）。
    let (status, head, body) = http(port, "GET", "/c/post/block-contract", None, &[]);
    assert_eq!(status, 200, "{body}");
    let low_head = head.to_ascii_lowercase();
    assert!(
        low_head.contains("content-security-policy: default-src 'none'; style-src 'self'"),
        "{head}"
    );
    assert!(!low_head.contains("script-src"), "{head}");
    assert!(
        low_head.contains("content-type: text/html; charset=utf-8"),
        "{head}"
    );
    assert!(
        body.contains("<h2 class=\"hp-block-heading\">二级标题 &lt;b&gt;x&lt;/b&gt;</h2>"),
        "{body}"
    );
    assert!(
        body.contains("<p class=\"hp-paragraph\">第一段 &lt;script&gt;alert(1)&lt;/script&gt;</p>"),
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
        body.contains(
            "<pre class=\"hp-code\"><code data-lang=\"rust\">fn main() { println!(&quot;&lt;tag&gt;&quot;); }</code></pre>"
        ),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "<img class=\"hp-image\" src=\"/media/{image_sha}\" alt=\"示意图\" width=\"600\" height=\"300\""
        )),
        "{body}"
    );
    assert!(
        body.contains("loading=\"lazy\" decoding=\"async\">"),
        "{body}"
    );
    assert!(body.contains("<dt>发布日期</dt>"), "{body}");
    assert!(
        body.contains("<a class=\"hp-link\" href=\"/c/post\">← 返回文章</a>"),
        "{body}"
    );
    assert!(!body.contains("<script"), "{body}");
    assert!(!body.contains("<b>x</b>"), "{body}");
    assert!(!body.contains("<i>内容</i>"), "{body}");

    // 列表页 cards 块同样由注册表渲染，保持旧输出。
    let (status, _, body) = http(port, "GET", "/c/post", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<a class=\"hp-card-link\" href=\"/c/post/block-contract\">块契约正文</a>"),
        "{body}"
    );

    // 3) 直接落库版本化/未知节点：旧扁平块、规范 v1 节点均可迁移渲染；未知类型安全降级。
    let (client, connection) = tokio_postgres::connect(db.app_url(), tokio_postgres::NoTls)
        .await
        .expect("connect app pg");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mixed_blocks = json!([
        { "type": "paragraph", "schemaVersion": 1, "text": "旧扁平正文 <b>a</b>" },
        { "type": "core/quote", "schemaVersion": 1, "props": { "text": "规范节点引用 <b>x</b>" } },
        { "type": "future-widget", "text": "未知块 <script>alert(1)</script>" },
        { "type": "mystery", "props": { "title": "未知标题 <i>y</i>" } }
    ]);
    client
        .execute(
            "UPDATE hivepost_platform.content_entries SET body = $1::text::jsonb WHERE id = $2",
            &[&mixed_blocks.to_string(), &entry_id],
        )
        .await
        .expect("update stored body");
    let (status, _, body) = http(port, "GET", "/c/post/block-contract", None, &[]);
    assert_eq!(status, 200, "未知类型不应导致 500：{body}");
    assert!(
        body.contains("<p class=\"hp-paragraph\">旧扁平正文 &lt;b&gt;a&lt;/b&gt;</p>"),
        "{body}"
    );
    assert!(
        body.contains(
            "<blockquote class=\"hp-quote\"><p>规范节点引用 &lt;b&gt;x&lt;/b&gt;</p></blockquote>"
        ),
        "{body}"
    );
    assert!(body.contains("hp-block-fallback"), "{body}");
    assert!(
        body.contains("未知块 &lt;script&gt;alert(1)&lt;/script&gt;"),
        "{body}"
    );
    assert!(body.contains("未知标题 &lt;i&gt;y&lt;/i&gt;"), "{body}");
    assert!(!body.contains("<script"), "{body}");
    assert!(!body.contains("<b>x</b>"), "{body}");
    assert!(!body.contains("<i>y</i>"), "{body}");

    // 内容管理接口仍可读取该条目（未知块原样保存，不崩溃）。
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/content/entries/{entry_id}"),
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    let detail = json_body(&body);
    assert_eq!(
        detail["entry"]["blocks"].as_array().unwrap().len(),
        4,
        "{detail}"
    );
    assert_eq!(detail["entry"]["blocks"][2]["type"], "future-widget");
}
