#![allow(dead_code)]

//! 集成测试宿主 profile 夹具（ADR 0084）：能力集与 `apps/desktop/host-profile.json`、
//! `apps/server/src/main.rs` 的生产宿主声明保持一致，用于构造测试用 HostProfile。

use hivepost_core::kernel::HostProfile;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const DESKTOP_CAPABILITIES: &[&str] = &[
    "wasm-engine",
    "crypto-sha256",
    "js-runtime",
    "pick-write",
    "network",
];

pub const SERVER_CAPABILITIES: &[&str] = &[
    "wasm-engine",
    "crypto-sha256",
    "js-runtime",
    "cloud-recovery",
    "always-online",
    "pick-write",
    "network",
    "public-entry",
];

pub fn desktop_profile() -> HostProfile {
    HostProfile::new(
        "桌面参考宿主",
        env!("CARGO_PKG_VERSION"),
        DESKTOP_CAPABILITIES,
    )
    .with_components(&[
        "stack",
        "row",
        "heading",
        "text",
        "plugin-panel",
        "plugin-run",
        "sample-workbench",
    ])
    .with_default_plugins(&["layout-editor", "fact-log"])
}

pub fn server_profile(platform_hsm_key_hex: &str) -> HostProfile {
    HostProfile::new(
        "服务器参考宿主",
        env!("CARGO_PKG_VERSION"),
        SERVER_CAPABILITIES,
    )
    .with_platform_hsm_key(platform_hsm_key_hex)
    .with_default_plugins(&["fact-log", "user-admin"])
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), &to).unwrap();
        }
    }
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// 测试夹具根：仓库 `plugins/` 中的正式插件原样复制；测试所需的示例面板 / 校验引擎 /
/// 助理插件与两个示例套件在临时目录按需生成，不属于发行版插件目录。
pub fn fixture_root() -> &'static PathBuf {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let root =
            std::env::temp_dir().join(format!("hivepost-fixture-seed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let plugins = root.join("plugins");
        let bundles = root.join("bundles");
        fs::create_dir_all(&plugins).unwrap();
        fs::create_dir_all(&bundles).unwrap();
        let repo_plugins = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins");
        for entry in fs::read_dir(&repo_plugins).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &plugins.join(entry.file_name()));
            }
        }
        write_file(&plugins, "sample/plugin.json", SAMPLE_MANIFEST);
        write_file(&plugins, "sample/ui/index.html", SAMPLE_PANEL);
        write_file(
            &plugins,
            "sample-engine/plugin.json",
            SAMPLE_ENGINE_MANIFEST,
        );
        fs::create_dir_all(plugins.join("sample-engine/engine")).unwrap();
        fs::copy(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/verifier.wasm"),
            plugins.join("sample-engine/engine/verifier.wasm"),
        )
        .unwrap();
        write_file(
            &plugins,
            "sample-assistant/plugin.json",
            SAMPLE_ASSISTANT_MANIFEST,
        );
        write_file(
            &plugins,
            "sample-assistant/app/index.js",
            SAMPLE_ASSISTANT_JS,
        );
        write_file(&bundles, "hivepost-demo/bundle.json", DEMO_BUNDLE);
        write_file(&bundles, "hivepost-demo/layout.json", DEMO_LAYOUT);
        write_file(&bundles, "hivepost-demo/listing.json", DEMO_LISTING);
        write_file(&bundles, "hivepost-lite/bundle.json", LITE_BUNDLE);
        write_file(&bundles, "hivepost-lite/listing.json", LITE_LISTING);
        root
    })
}

/// 测试用插件来源目录（`fixture_root()/plugins`，同级带 `bundles/`）。
pub fn fixture_sources() -> PathBuf {
    fixture_root().join("plugins")
}

const SAMPLE_MANIFEST: &str = r##"{
  "schema": 1,
  "id": "sample",
  "name": "示例插件 · 面板",
  "version": "0.1.0",
  "runs": "local",
  "hostVersion": ">=0.1",
  "needs": {},
  "data": { "where": "local-vault", "operator": null },
  "permissions": [
    { "id": "read-local", "why": "本插件只读取你选中的示例记录，用于在示例面板中展示与核对。" },
    { "id": "write-local-file", "why": "本插件只在你主动导出时，把示例数据写入你指定的本机位置，用于备份与迁移。" }
  ],
  "requires": [],
  "keeps": ["records", "settings"],
  "panel": "ui/index.html"
}"##;

const SAMPLE_PANEL: &str = r##"<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8" /><title>示例面板</title></head>
<body><h1>示例面板（测试夹具）</h1><p>用于验证清单 / 权限 / 沙箱面板链路。</p></body>
</html>
"##;

const SAMPLE_ENGINE_MANIFEST: &str = r##"{
  "schema": 1,
  "id": "sample-engine",
  "name": "示例插件 · 校验引擎",
  "version": "0.1.0",
  "runs": "local",
  "hostVersion": ">=0.1",
  "needs": { "wasm-engine": "required", "crypto-sha256": "required" },
  "data": { "where": "local-vault", "operator": null },
  "permissions": [
    { "id": "read-local", "why": "本插件只读取你交给校验引擎的内容片段，用于计算校验摘要并核对内容是否一致。" }
  ],
  "requires": [],
  "keeps": ["settings"],
  "engine": "engine/verifier.wasm"
}"##;

const SAMPLE_ASSISTANT_MANIFEST: &str = r##"{
  "schema": 1,
  "id": "sample-assistant",
  "name": "示例插件 · 助理",
  "version": "0.1.0",
  "runs": "local",
  "hostVersion": ">=0.1",
  "needs": { "js-runtime": "required", "crypto-sha256": "required" },
  "data": { "where": "local-vault", "operator": null },
  "permissions": [
    { "id": "read-local", "why": "本插件只读取你已授权范围内的示例内容，用于整理摘要，不读取授权外的内容。" },
    { "id": "write-local-file", "why": "本插件只把整理好的摘要写入你指定的本机备注文件，每次经动作闸确认后执行。" }
  ],
  "requires": [],
  "keeps": [],
  "main": "app/index.js"
}"##;

const SAMPLE_ASSISTANT_JS: &str = r##"function run(input) {
  let req;
  try {
    req = JSON.parse(String(input || '{}'));
  } catch (e) {
    return { ok: false, error: 'input.invalid' };
  }
  if (typeof host.readContext !== 'function') {
    return { ok: false, error: 'context.unlock-required' };
  }
  const recordId = String(req.recordId || '');
  const purpose = String(req.purpose || '');
  let res;
  try {
    res = JSON.parse(host.readContext(recordId, purpose));
  } catch (e) {
    return { ok: false, error: 'context.error' };
  }
  if (!res || !res.ok) {
    return { ok: false, error: (res && res.error) || 'context.error' };
  }
  const summary = '# 示例摘要\n\n' + String(res.content || '');
  const digest = host.sha256(summary);
  const proposal = host.proposeAction(JSON.stringify({
    kind: 'write-local-file',
    intent: '把一条示例内容整理成摘要写入本机备注',
    target: 'notes/example-summary.md',
    payloadSha256: digest
  }), summary);
  return { ok: true, recordId: res.record.recordId, summaryChars: summary.length, proposal: proposal };
}
"##;

const DEMO_BUNDLE: &str = r##"{
  "schema": 1,
  "id": "hivepost-demo",
  "name": "示例套件（完整）",
  "version": "0.1.0",
  "hostVersion": ">=0.1",
  "profile": { "id": "hivepost-bundle", "name": "示例套件 · 完整" },
  "plugins": ["sample", "sample-engine", "notes"],
  "optionalPlugins": ["notes"],
  "patch": {
    "notes": { "config": { "tag": "套件默认", "source": "bundle:hivepost-demo" } },
    "sample-engine": { "config": { "tag": "bundle-verify" } }
  }
}"##;

const DEMO_LAYOUT: &str = r##"{
  "schema": 1,
  "id": "hivepost-desktop",
  "name": "示例 · 桌面布局",
  "form": "desktop",
  "root": {
    "type": "stack",
    "props": { "gap": "md" },
    "children": [
      { "type": "heading", "props": { "text": "示例 · 工作台", "level": 1 } },
      { "type": "text", "props": { "text": "示例布局：用于验证布局校验与渲染。", "tone": "muted" } },
      { "type": "sample-workbench", "props": { "title": "示例" } },
      {
        "type": "row",
        "props": { "gap": "md" },
        "children": [
          {
            "type": "plugin-run",
            "props": {
              "pluginId": "sample-engine",
              "kind": "engine",
              "title": "校验引擎",
              "label": "layout.txt",
              "input": "检查布局与产品包契约是否完整。",
              "button": "运行校验"
            }
          },
          {
            "type": "plugin-run",
            "props": {
              "pluginId": "notes",
              "kind": "app",
              "title": "便签摘要",
              "input": "今天把示例条目补齐。",
              "button": "生成摘要"
            }
          }
        ]
      }
    ]
  }
}"##;

const DEMO_LISTING: &str = r##"{
  "schema": 1,
  "id": "hivepost-demo",
  "publisher": { "id": "hivepost", "name": "HivePost" },
  "namespace": "hivepost"
}"##;

const LITE_BUNDLE: &str = r##"{
  "schema": 1,
  "id": "hivepost-lite",
  "name": "示例套件（精简）",
  "version": "0.1.0",
  "hostVersion": ">=0.1",
  "profile": { "id": "hivepost-lite", "name": "示例套件 · 精简" },
  "plugins": ["sample", "sample-engine", "notes"],
  "optionalPlugins": ["notes"],
  "patch": {
    "notes": {
      "disabled": true,
      "config": { "tag": "精简版不带便签", "source": "bundle:hivepost-lite" }
    }
  }
}"##;

const LITE_LISTING: &str = r##"{
  "schema": 1,
  "id": "hivepost-lite",
  "publisher": { "id": "hivepost", "name": "HivePost" },
  "namespace": "hivepost"
}"##;
