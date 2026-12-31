//! 公开只读页纵切集成测试（真实 PostgreSQL + 站点进程）：
//! 未安装插件/未授权/撤销权限/停用/卸载均 fail-closed 404（不跳登录）→ 授权后由内置默认主题
//! 服务端渲染（HTML 转义、严格 CSP、外置样式表）→ 切换站点主题与主题设置后按 publicLayout
//! 渲染并转义设置值 → 动作输出不符合页面契约返回不泄露细节的 500 → 维护模式 503 提示页。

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

const ADMIN_USERNAME: &str = "pub_owner";
const ADMIN_PASSWORD: &str = "Maple-Vault-Pass-Pub-2026";
const ADMIN_EMAIL: &str = "pub_owner@example.com";
const PLUGIN_ID: &str = "pub-demo";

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

fn write_public_demo_plugin(site: &Path) {
    let root: PathBuf = site.join("plugins").join(PLUGIN_ID);
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": PLUGIN_ID,
        "name": "公开页演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.3.0",
        "needs": { "js-runtime": "required", "public-entry": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "只读动作生成公开页文档，不读取其他数据。" },
            { "id": "network", "why": "声明公开只读页并对外提供 /p/ 路由。" }
        ],
        "requires": [],
        "keeps": [],
        "main": "app/index.js",
        "actions": [
            {
                "id": "page",
                "title": "演示公开页",
                "purpose": "返回演示公开页面文档",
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
            },
            {
                "id": "broken",
                "title": "坏页面",
                "purpose": "返回不符合页面契约的文档",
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
            { "path": "/p/demo", "title": "演示公开页", "action": "page" },
            { "path": "/p/broken", "title": "坏页面", "action": "broken" }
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
  var action = req && req.action;
  if (action === 'page') {
    var path = req && req.input && req.input.path ? String(req.input.path) : '';
    return {
      title: '演示 <公开页>',
      description: '摘要 & "引号"',
      blocks: [
        { type: 'heading', level: 2, text: '二级标题 <b>不解析</b>' },
        { type: 'paragraph', text: '路径：' + path + '\n第二行 & <script>alert(1)</script>' },
        { type: 'list', items: ['条目一 <i>', '条目二'] },
        { type: 'cards', items: [{ title: '卡片一', text: '卡片说明 <u>', meta: '标签 & 一' }] },
        { type: 'note', text: '提示 <strong>x</strong>' }
      ]
    };
  }
  if (action === 'broken') {
    return { title: '坏页面', blocks: [{ type: 'rawHtml', text: '<script>alert(1)</script>' }] };
  }
  return { error: 'unknown action' };
}
"#,
    )
    .unwrap();
}

fn write_public_theme(site: &Path) {
    fs::create_dir_all(site.join("themes/pub-theme")).unwrap();
    let theme = json!({
        "schema": 1,
        "id": "pub-theme",
        "name": "公开测试主题",
        "version": "0.1.0",
        "description": "测试 publicLayout 渲染与设置覆盖",
        "form": "desktop",
        "default": false,
        "layout": { "root": { "type": "heading", "props": { "text": "工作台" } } },
        "publicLayout": {
            "schema": 1,
            "root": {
                "type": "stack",
                "props": { "gap": "lg" },
                "children": [
                    { "type": "heading", "props": { "text": "{{settings.banner}}", "level": 2 } },
                    { "type": "text", "props": { "text": "站点：{{site.name}} · 页面：{{page.title}} · 主题：{{theme.name}} · 未知：{{settings.nope}}", "tone": "muted" } },
                    { "type": "page" },
                    { "type": "text", "props": { "text": "{{settings.footer}}", "tone": "muted" } }
                ]
            }
        },
        "settings": [
            { "key": "banner", "label": "横幅", "kind": "text", "default": "默认横幅" },
            { "key": "footer", "label": "页脚", "kind": "text", "default": "默认页脚" }
        ],
        "tokens": {}
    });
    fs::write(
        site.join("themes/pub-theme/theme.json"),
        serde_json::to_string_pretty(&theme).unwrap(),
    )
    .unwrap();
}

fn assert_public_page_security(head: &str, body: &str, label: &str) {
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
        lower.contains("cache-control: no-store"),
        "{label} 应 no-store：{head}"
    );
    assert!(
        lower.contains("x-content-type-options: nosniff"),
        "{label}：{head}"
    );
    assert!(lower.contains("x-frame-options: deny"), "{label}：{head}");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_readonly_page_vertical_slice_end_to_end() {
    let db = match TestDatabase::create().await {
        Ok(Some(db)) => db,
        Ok(None) => {
            eprintln!(
                "跳过 public_readonly_page_vertical_slice_end_to_end：未配置 PostgreSQL 测试环境"
            );
            return;
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    };
    let tmp = tempdir().unwrap();
    let site: PathBuf = tmp.path().join("site");
    write_public_demo_plugin(&site);
    write_public_theme(&site);
    let (_guard, port) = spawn_site(&site);

    let install = json!({
        "databaseUrl": db.app_url(),
        "siteName": "公开站点",
        "adminUsername": ADMIN_USERNAME,
        "adminEmail": ADMIN_EMAIL,
        "adminPassword": ADMIN_PASSWORD,
    })
    .to_string();
    let (status, _, body) = http(port, "POST", "/api/install/run", Some(&install), &[]);
    assert_eq!(status, 200, "安装失败：{body}");

    // 1) 插件尚未安装：公开路径无需登录即得 fail-closed 404 主题错误页（不跳 /login）。
    let (status, head, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 404, "{body}");
    assert_public_page_security(&head, &body, "未安装 404");
    assert!(body.contains("页面不存在"), "{body}");
    assert!(body.contains("你访问的页面不存在或未公开。"), "{body}");
    assert!(
        !body.contains("演示 &lt;公开页&gt;"),
        "未安装不应泄露页面内容：{body}"
    );
    for path in ["/p", "/p/missing", "/p/Demo", "/p/demo/"] {
        let (status, head, body) = http(port, "GET", path, None, &[]);
        assert_eq!(status, 404, "{path} 应 404：{body}");
        assert_public_page_security(&head, &body, path);
    }

    // 2) 登录管理员，安装并启用插件；权限未授予前仍 404。
    let login_body = json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }).to_string();
    let (status, head, body) = http(port, "POST", "/api/auth/login", Some(&login_body), &[]);
    assert_eq!(status, 200, "管理员登录失败：{body}");
    let admin_csrf = json_body(&body)["csrfToken"].as_str().unwrap().to_string();
    let admin_cookie = cookie_from_head(&head);
    let admin_headers = [
        ("Cookie", admin_cookie.as_str()),
        ("X-Hivepost-CSRF", admin_csrf.as_str()),
    ];

    let install_plugin = json!({ "sourceId": PLUGIN_ID }).to_string();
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
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/enable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "启用插件失败：{body}");

    let (status, head, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 404, "缺权限应 fail-closed 404：{body}");
    assert_public_page_security(&head, &body, "缺权限 404");

    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/read-local/grant"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "授予 read-local 失败：{body}");
    let (status, _, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 404, "缺 network 权限仍需 404：{body}");

    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/network/grant"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "授予 network 失败：{body}");

    // 3) 授权后可公开访问：默认主题 publicLayout 服务端渲染，全部文本转义、严格 CSP、外置样式表。
    let (status, head, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 200, "公开页应可访问：{body}");
    assert_public_page_security(&head, &body, "200 公开页");
    assert!(body.starts_with("<!doctype html>"), "{body}");
    assert!(body.contains("data-theme=\"hivepost-default\""), "{body}");
    assert!(
        body.contains("<title>演示 &lt;公开页&gt; · 公开站点</title>"),
        "{body}"
    );
    assert!(
        body.contains("<meta name=\"description\" content=\"摘要 &amp; &quot;引号&quot;\">"),
        "{body}"
    );
    assert!(
        body.contains("<h1 class=\"hp-page-title\">演示 &lt;公开页&gt;</h1>"),
        "{body}"
    );
    assert!(
        body.contains("<p class=\"hp-page-lead\">摘要 &amp; &quot;引号&quot;</p>"),
        "{body}"
    );
    assert!(
        body.contains("<h2 class=\"hp-block-heading\">二级标题 &lt;b&gt;不解析&lt;/b&gt;</h2>"),
        "{body}"
    );
    assert!(
        body.contains("路径：/p/demo"),
        "动作应收到 path 输入：{body}"
    );
    assert!(
        body.contains("第二行 &amp; &lt;script&gt;alert(1)&lt;/script&gt;"),
        "{body}"
    );
    assert!(body.contains("<li>条目一 &lt;i&gt;</li>"), "{body}");
    assert!(
        body.contains("<span class=\"hp-card-meta\">标签 &amp; 一</span>"),
        "{body}"
    );
    assert!(
        body.contains("<h3 class=\"hp-card-title\">卡片一</h3>"),
        "{body}"
    );
    assert!(
        body.contains("<p class=\"hp-card-text\">卡片说明 &lt;u&gt;</p>"),
        "{body}"
    );
    assert!(
        body.contains("<aside class=\"hp-note\">提示 &lt;strong&gt;x&lt;/strong&gt;</aside>"),
        "{body}"
    );
    assert!(
        body.contains("<p class=\"hp-text hp-text-brand\">公开站点</p>"),
        "{body}"
    );
    assert!(body.contains("HivePost 默认工作台 · 公开站点"), "{body}");
    assert!(!body.contains("<b>不解析"), "{body}");
    assert!(!body.contains("<i>条目"), "{body}");
    assert!(!body.contains("<u>"), "{body}");
    assert!(!body.contains("<strong>x"), "{body}");
    let css_path = body
        .split("href=\"")
        .find_map(|part| {
            let value = part.split('"').next().unwrap_or("");
            if value.starts_with("/assets/public.") && value.ends_with(".css") {
                Some(value.to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("页面应引用公开页外置样式表：{body}"));
    let (status, head, css) = http(port, "GET", &css_path, None, &[]);
    assert_eq!(status, 200, "样式表应可访问：{head}");
    assert!(head.to_ascii_lowercase().contains("content-type: text/css"));
    assert!(
        css.contains(".hp-public") && css.contains(".hp-page"),
        "{css}"
    );

    // 4) 动作输出不符合页面文档契约：500 通用错误页，不泄露内部错误与原始内容。
    let (status, head, body) = http(port, "GET", "/p/broken", None, &[]);
    assert_eq!(status, 500, "{body}");
    assert_public_page_security(&head, &body, "坏页面 500");
    assert!(body.contains("页面暂不可用"), "{body}");
    assert!(body.contains("页面暂时无法显示，请稍后再试。"), "{body}");
    assert!(!body.contains("rawHtml"), "{body}");
    assert!(!body.contains("坏页面"), "{body}");

    // 4b) 主题预览与截图：预览按候选主题的 publicLayout 与设置值渲染，不切换当前启用主题；
    // 截图返回转义后的 SVG；未登录 401、未知主题 404 theme.not-found。
    let (status, head, body) = http(
        port,
        "GET",
        "/api/themes/pub-theme/preview",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "主题预览应成功：{body}");
    assert_public_page_security(&head, &body, "主题预览");
    assert!(body.contains("data-theme=\"pub-theme\""), "{body}");
    assert!(
        body.contains("<title>公开测试主题 · 主题预览 · 公开站点</title>"),
        "{body}"
    );
    assert!(
        body.contains("noindex,nofollow"),
        "预览页不应被索引：{body}"
    );
    assert!(
        body.contains("<h2 class=\"hp-heading\">默认横幅</h2>"),
        "{body}"
    );
    assert!(
        body.contains("主题：公开测试主题"),
        "预览应使用候选主题 publicLayout 与主题名：{body}"
    );
    assert!(body.contains("/assets/public."), "{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/themes",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        json_body(&body)["activeThemeId"],
        "hivepost-default",
        "预览不得切换当前启用主题"
    );
    let (status, _, body) = http(port, "GET", "/api/themes/pub-theme/preview", None, &[]);
    assert_eq!(status, 401, "未登录预览应被拒绝：{body}");
    assert_eq!(json_body(&body)["code"], "auth.required");
    let (status, head, body) = http(
        port,
        "GET",
        "/api/themes/pub-theme/screenshot",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "主题截图应成功：{body}");
    let shot_head = head.to_ascii_lowercase();
    assert!(shot_head.contains("content-type: image/svg+xml"), "{head}");
    assert!(shot_head.contains("cache-control: no-store"), "{head}");
    assert!(body.starts_with("<svg"), "{body}");
    assert!(
        body.contains("公开测试主题")
            && body.contains("测试 publicLayout 渲染与设置覆盖")
            && body.contains("pub-theme · v0.1.0 · 主题预览"),
        "{body}"
    );
    assert!(!body.contains("<script"), "{body}");
    for path in ["/api/themes/ghost/preview", "/api/themes/ghost/screenshot"] {
        let (status, _, body) = http(
            port,
            "GET",
            path,
            None,
            &[("Cookie", admin_cookie.as_str())],
        );
        assert_eq!(status, 404, "{path} 未知主题应 404：{body}");
        assert_eq!(json_body(&body)["code"], "theme.not-found", "{path}");
    }

    // 5) 切换主题与保存设置：公开页按新主题 publicLayout 渲染，设置值同样转义。
    let activate = json!({ "themeId": "pub-theme" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/themes/active",
        Some(&activate),
        &admin_headers,
    );
    assert_eq!(status, 200, "切换主题失败：{body}");
    assert_eq!(json_body(&body)["activeThemeId"], "pub-theme");

    let (status, _, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("data-theme=\"pub-theme\""), "{body}");
    assert!(
        body.contains("<h2 class=\"hp-heading\">默认横幅</h2>"),
        "{body}"
    );
    assert!(
        body.contains(
            "站点：公开站点 · 页面：演示 &lt;公开页&gt; · 主题：公开测试主题 · 未知：</p>"
        ),
        "{body}"
    );
    assert!(
        body.contains("<p class=\"hp-text hp-text-muted\">默认页脚</p>"),
        "{body}"
    );

    let theme_settings = json!({
        "themeId": "pub-theme",
        "values": { "banner": "新横幅 <i>注入</i>", "footer": "页脚 & 尾" }
    })
    .to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/themes/settings",
        Some(&theme_settings),
        &admin_headers,
    );
    assert_eq!(status, 200, "保存主题设置失败：{body}");
    let (status, _, body) = http(
        port,
        "GET",
        "/api/themes/pub-theme/preview",
        None,
        &[("Cookie", admin_cookie.as_str())],
    );
    assert_eq!(status, 200, "保存设置后的主题预览应成功：{body}");
    assert!(
        body.contains("<h2 class=\"hp-heading\">新横幅 &lt;i&gt;注入&lt;/i&gt;</h2>"),
        "预览应使用已保存设置并转义：{body}"
    );
    assert!(!body.contains("<i>注入"), "{body}");
    let (status, _, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<h2 class=\"hp-heading\">新横幅 &lt;i&gt;注入&lt;/i&gt;</h2>"),
        "{body}"
    );
    assert!(
        body.contains("<p class=\"hp-text hp-text-muted\">页脚 &amp; 尾</p>"),
        "{body}"
    );
    assert!(!body.contains("<i>注入"), "{body}");

    // 6) 维护模式：公开页返回 503 维护提示页（文案转义），关闭后恢复。
    let maintenance_on = json!({ "enabled": true, "message": "升级中 <结束>" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&maintenance_on),
        &admin_headers,
    );
    assert_eq!(status, 200, "开启维护失败：{body}");
    let (status, head, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 503, "{body}");
    assert!(head
        .to_ascii_lowercase()
        .contains("content-type: text/html"));
    assert!(
        head.to_ascii_lowercase().contains("retry-after: 120"),
        "{head}"
    );
    assert!(body.contains("站点维护中"), "{body}");
    assert!(body.contains("升级中 &lt;结束&gt;"), "{body}");
    assert!(!body.contains("升级中 <结束>"), "{body}");
    assert!(
        !body.contains("演示 &lt;公开页&gt;"),
        "维护期间不应渲染公开页：{body}"
    );
    assert!(!body.contains("<script"), "{body}");

    let maintenance_off = json!({ "enabled": false, "message": "" }).to_string();
    let (status, _, body) = http(
        port,
        "POST",
        "/api/console/maintenance",
        Some(&maintenance_off),
        &admin_headers,
    );
    assert_eq!(status, 200, "关闭维护失败：{body}");
    let (status, _, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 200, "关闭维护后应恢复公开页：{body}");

    // 7) 撤销权限 / 停用 / 卸载立即 fail-closed 404；重新授予/启用后恢复 200。
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/network/revoke"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "撤销 network 失败：{body}");
    let (status, _, _) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 404, "撤销 network 后应 404");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/permissions/network/grant"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "重新授予 network 失败：{body}");
    let (status, _, _) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 200);

    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/disable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "停用插件失败：{body}");
    let (status, _, _) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 404, "停用插件后应 404");
    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/enable"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "重新启用失败：{body}");
    let (status, _, _) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 200);

    let (status, _, body) = http(
        port,
        "POST",
        &format!("/api/platform/admin/plugins/{PLUGIN_ID}/uninstall"),
        Some("{}"),
        &admin_headers,
    );
    assert_eq!(status, 200, "卸载插件失败：{body}");
    let (status, head, body) = http(port, "GET", "/p/demo", None, &[]);
    assert_eq!(status, 404, "卸载插件后应 404：{body}");
    assert_public_page_security(&head, &body, "卸载后 404");
}
