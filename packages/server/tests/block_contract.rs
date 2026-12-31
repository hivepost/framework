//! 统一块（组件）契约 S1 验收（真实 PostgreSQL + 站点进程）：
//! - 正文写入 API 持久化 `schemaVersion`，语义块数据仍保持旧扁平形状与旧正文 API 行为；
//! - 旧正文块（标题/段落/引用/列表/代码/图片）公开页输出逐项不回归；
//! - 直接落库的版本化节点（schemaVersion=1 规范节点）与旧扁平块都能迁移渲染；
//! - 直接落库的未知块类型在公开页安全降级（转义文本/跳过），不 500、不 panic、不 XSS；
//! - 内容 API 仍校验正文并返回原条目结构（未知块不导致管理接口崩溃）。

mod support;

use image::{ImageFormat, Rgb, RgbImage};
use serde_json::{json, Value};
use std::fs;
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
const BLOCK_PLUGIN_ID: &str = "block-demo";

fn write_block_demo_plugin(site: &Path) {
    let root: PathBuf = site.join("plugins").join(BLOCK_PLUGIN_ID);
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": BLOCK_PLUGIN_ID,
        "name": "块演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.3.0",
        "needs": { "js-runtime": "required", "public-entry": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "只读动作生成公开页文档并渲染插件自定义块。" },
            { "id": "network", "why": "声明公开只读页并对外提供 /p/ 路由。" }
        ],
        "requires": [],
        "keeps": [],
        "main": "app/index.js",
        "actions": [
            {
                "id": "page",
                "title": "插件块公开页",
                "purpose": "返回包含自定义块的演示页面文档",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "additionalProperties": false
                },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false,
                "binding": { "entry": "app" }
            }
        ],
        "publicPages": [
            { "path": "/p/blocks-demo", "title": "插件块演示", "action": "page" }
        ],
        "blocks": [
            {
                "id": "callout",
                "title": "提示框",
                "purpose": "在页面文档中展示带标题的提示信息",
                "fields": [
                    { "name": "title", "label": "标题", "required": true, "maxChars": 60, "multiline": false },
                    { "name": "text", "label": "正文", "required": false, "maxChars": 200, "multiline": true }
                ]
            }
        ]
    });
    fs::write(
        root.join("plugin.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("app/index.js"),
        r#"function run(input) {
  var req = {};
  try { req = JSON.parse(String(input || '{}')); } catch (e) { req = {}; }
  if (req && req.action === 'page') {
    return {
      title: '插件块页',
      description: '插件自定义块渲染',
      blocks: [
        {
          type: 'plugin/block-demo/callout',
          schemaVersion: 1,
          title: '提示 <b>标题</b>',
          text: '第一行\n<script>alert(1)</script>'
        },
        { type: 'paragraph', text: '普通段落' }
      ]
    };
  }
  return { error: 'unknown action' };
}
"#,
    )
    .unwrap();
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
    fs::create_dir_all(&site).unwrap();
    write_block_demo_plugin(&site);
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

    // 4) 插件自定义块（S4）：安装并授权插件后，插件公开页/正文指令均可使用，渲染全转义；
    //    未启用插件/未知插件块/非法字段在写入与渲染两侧 fail-closed 或安全降级。
    let install_plugin = json!({ "sourceId": BLOCK_PLUGIN_ID }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/platform/admin/plugins/install",
        Some(&install_plugin),
        &admin_headers,
    );
    assert_eq!(status, 200, "安装插件失败：{body}");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{BLOCK_PLUGIN_ID}/enable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "启用插件失败：{body}");
    for permission in ["read-local", "network"] {
        let (status, _, body) = http(
            port,
            "POST",
            &format!(
                "/api/platform/admin/plugins/{BLOCK_PLUGIN_ID}/permissions/{permission}/grant"
            ),
            Some("{}"),
            &admin_headers,
        );
        assert_eq!(status, 200, "授予权限 {permission} 失败：{body}");
    }
    let (status, head, body) = http(port, "GET", "/p/blocks-demo", None, &[]);
    assert_eq!(status, 200, "插件公开页应可访问：{body}");
    let low_head = head.to_ascii_lowercase();
    assert!(
        low_head.contains("content-security-policy: default-src 'none'; style-src 'self'"),
        "{head}"
    );
    assert!(
        body.contains("data-block=\"plugin/block-demo/callout\""),
        "{body}"
    );
    assert!(body.contains("hp-plugin-field-label"), "{body}");
    assert!(body.contains("提示 &lt;b&gt;标题&lt;/b&gt;"), "{body}");
    assert!(
        body.contains("第一行\n&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{body}"
    );
    assert!(!body.contains("<script"), "{body}");
    assert!(!body.contains("<b>标题</b>"), "{body}");

    let directive_body = ":::plugin/block-demo/callout\ntitle: 内容标题 <b>x</b>\ntext: 正文 <script>y</script>\n:::\n\n普通段落";
    let plugin_payload = json!({
        "typeKey": "post",
        "title": "插件块正文",
        "slug": "plugin-block-body",
        "excerpt": "插件块正文摘要",
        "body": directive_body,
        "fields": {},
        "termIds": [],
        "status": "published",
    });
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&plugin_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 200, "创建插件块内容失败：{body}");
    let created = json_body(&body);
    let plugin_entry_id = created["entry"]["id"].as_str().unwrap().to_string();
    let plugin_blocks = created["entry"]["blocks"].as_array().unwrap();
    assert_eq!(plugin_blocks.len(), 2, "{created}");
    assert_eq!(plugin_blocks[0]["type"], "plugin/block-demo/callout");
    assert_eq!(plugin_blocks[0]["schemaVersion"], 1);
    assert_eq!(plugin_blocks[0]["title"], "内容标题 <b>x</b>");
    let (status, _, body) = http(port, "GET", "/c/post/plugin-block-body", None, &[]);
    assert_eq!(status, 200, "插件块内容公开页失败：{body}");
    assert!(
        body.contains("data-block=\"plugin/block-demo/callout\""),
        "{body}"
    );
    assert!(body.contains("内容标题 &lt;b&gt;x&lt;/b&gt;"), "{body}");
    assert!(
        body.contains("正文 &lt;script&gt;y&lt;/script&gt;"),
        "{body}"
    );
    assert!(body.contains("普通段落"), "{body}");
    assert!(!body.contains("<script"), "{body}");
    assert!(!body.contains("<b>x</b>"), "{body}");

    for bad_directive in [
        ":::plugin/block-demo/callout\ntext: 缺少必填标题\n:::",
        ":::plugin/block-demo/callout\ntitle: ok\nextra: 未声明字段\n:::",
        ":::plugin/block-demo/missing\ntitle: ok\n:::",
        ":::plugin/block-demo/callout\ntitle: 未闭合",
        ":::plugin/block-demo/callout\nTitle: 非法字段名\n:::",
        ":::plugin/block-demo/callout\ntitle: 重复\ntitle: 重复\n:::",
    ] {
        let mut bad_plugin = plugin_payload.clone();
        bad_plugin["slug"] = json!(format!("bad-plugin-{}", bad_directive.len()));
        bad_plugin["body"] = json!(bad_directive);
        let (status, _, body) = http(
            port,
            "POST",
            "/api/console/content/entries",
            Some(&bad_plugin.to_string()),
            &admin_headers,
        );
        assert_eq!(status, 400, "非法插件块应被拒绝：{bad_directive}\n{body}");
        assert_eq!(json_body(&body)["code"], "content.body");
    }

    // 停用插件：公开内容中的插件块安全降级（无脚本/无插件模板），新增写入拒绝，公开页 404。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{BLOCK_PLUGIN_ID}/disable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "停用插件失败：{body}");
    let (status, _, body) = http(port, "GET", "/c/post/plugin-block-body", None, &[]);
    assert_eq!(status, 200, "停用后内容仍应可访问并降级：{body}");
    assert!(body.contains("hp-block-fallback"), "{body}");
    assert!(
        !body.contains("data-block=\"plugin/block-demo/callout\""),
        "{body}"
    );
    assert!(
        body.contains("正文 &lt;script&gt;y&lt;/script&gt;"),
        "{body}"
    );
    assert!(!body.contains("<script"), "{body}");
    assert!(!body.contains("<b>x</b>"), "{body}");
    let (status, _, body) = http(port, "GET", "/p/blocks-demo", None, &[]);
    assert_eq!(status, 404, "停用后插件公开页应 404：{body}");
    let mut disabled_payload = plugin_payload.clone();
    disabled_payload["slug"] = json!("plugin-block-disabled");
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/content/entries",
        Some(&disabled_payload.to_string()),
        &admin_headers,
    );
    assert_eq!(status, 400, "停用插件后写入插件块应拒绝：{body}");
    assert_eq!(json_body(&body)["code"], "content.body");

    // 重新启用后，已落库的插件块恢复渲染，管理接口仍可读取原条目。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{BLOCK_PLUGIN_ID}/enable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "重新启用插件失败：{body}");
    let (status, _, body) = http(port, "GET", "/c/post/plugin-block-body", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("data-block=\"plugin/block-demo/callout\""),
        "{body}"
    );
    let (status, _, body) = http(
        port,
        "GET",
        &format!("/api/console/content/entries/{plugin_entry_id}"),
        None,
        &admin_only,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["entry"]["blocks"][0]["type"],
        "plugin/block-demo/callout"
    );
}
