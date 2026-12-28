mod support;
use hivepost_core::kernel::Kernel;
use hivepost_core::layout::Layout;
use hivepost_core::KernelError;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

fn seed_sources() -> PathBuf {
    support::fixture_sources()
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_tree(&entry.path(), &to);
        } else if ty.is_file() {
            fs::copy(entry.path(), &to).unwrap();
        }
    }
}

#[test]
fn bundle_layout_commits_projects_and_rebuilds_from_facts() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    let bundles = kernel.available_bundles();
    let demo = bundles
        .iter()
        .find(|b| b.source_id == "hivepost-demo")
        .unwrap();
    assert!(demo.has_layout);
    assert_eq!(
        kernel.state().unwrap().host.components,
        vec![
            "stack".to_string(),
            "row".to_string(),
            "heading".to_string(),
            "text".to_string(),
            "plugin-panel".to_string(),
            "plugin-run".to_string(),
            "sample-workbench".to_string(),
        ]
    );

    assert_eq!(
        kernel.apply_bundle("hivepost-demo").unwrap(),
        "hivepost-bundle"
    );
    let state = kernel.state().unwrap();
    let profile = state
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-bundle")
        .unwrap();
    let view = profile
        .layouts
        .get("desktop")
        .expect("desktop layout committed");
    assert_eq!(view.layout.id, "hivepost-desktop");
    assert_eq!(view.layout.form, "desktop");
    assert_eq!(view.sha256.len(), 64);
    assert_eq!(
        view.layout.referenced_plugins(),
        vec!["sample-engine", "notes"]
    );
    assert!(state.facts.iter().any(|f| {
        f.kind == "layout.committed"
            && f.payload["profileId"] == "hivepost-bundle"
            && f.payload["layoutId"] == "hivepost-desktop"
            && f.payload["form"] == "desktop"
            && f.payload["sha256"] == view.sha256
    }));

    // 重建内核：布局完全来自 layout.committed 事实投影。
    let rebuilt = Kernel::new(data_dir, seed_sources(), support::desktop_profile()).unwrap();
    let state2 = rebuilt.state().unwrap();
    let profile2 = state2
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-bundle")
        .unwrap();
    let view2 = profile2.layouts.get("desktop").unwrap();
    assert_eq!(view2.sha256, view.sha256);
    assert_eq!(view2.layout, view.layout);
}

#[test]
fn commit_layout_validates_data_only_schema_and_host_components() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(data_dir, seed_sources(), support::desktop_profile()).unwrap();

    let err = kernel
        .commit_layout("ghost", layout_from_str(
            r#"{"schema":1,"id":"x","name":"x","form":"desktop","root":{"type":"text","props":{"text":"hi"}}}"#,
        ))
        .unwrap_err();
    assert!(matches!(err, KernelError::NotFound(_)));

    let profile_id = kernel.create_profile("手工组合", Some("manual")).unwrap();
    let layout = layout_from_str(
        r#"{
          "schema": 1, "id": "manual-desktop", "name": "手工布局", "form": "desktop",
          "root": {
            "type": "stack",
            "props": { "gap": "md" },
            "children": [
              { "type": "heading", "props": { "text": "手工布局", "level": 1 } },
              { "type": "text", "props": { "text": "内容只是数据" } }
            ]
          }
        }"#,
    );
    let committed = kernel.commit_layout(&profile_id, layout.clone()).unwrap();
    assert_eq!(committed.layout, layout);
    let state = kernel.state().unwrap();
    let profile = state.profiles.iter().find(|p| p.id == "manual").unwrap();
    assert_eq!(profile.layouts.get("desktop").unwrap().layout, layout);
    assert!(state.facts.iter().any(|f| {
        f.kind == "layout.committed"
            && f.payload["profileId"] == "manual"
            && f.payload["layout"]["root"]["type"] == "stack"
    }));

    // 事实数在失败提交时不变：非法形态 / 未知组件都不落事实。
    let facts_before = kernel.state().unwrap().facts.len();
    let wrong_form = layout_from_str(
        r#"{"schema":1,"id":"web-main","name":"web","form":"web-pc","root":{"type":"text","props":{"text":"hi"}}}"#,
    );
    let err = kernel.commit_layout(&profile_id, wrong_form).unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert!(err.to_string().contains("desktop"));

    let bad_component = layout_from_str(
        r#"{"schema":1,"id":"bad","name":"bad","form":"desktop","root":{"type":"script","props":{"src":"x"}}}"#,
    );
    let err = kernel
        .commit_layout(&profile_id, bad_component)
        .unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert!(err.to_string().contains("未知布局组件"));
    assert_eq!(kernel.state().unwrap().facts.len(), facts_before);

    // 再提交同形态布局：后写覆盖前一份。
    let replacement = layout_from_str(
        r#"{"schema":1,"id":"manual-desktop-v2","name":"手工布局 v2","form":"desktop","root":{"type":"text","props":{"text":"v2"}}}"#,
    );
    kernel
        .commit_layout(&profile_id, replacement.clone())
        .unwrap();
    let state = kernel.state().unwrap();
    let profile = state.profiles.iter().find(|p| p.id == "manual").unwrap();
    assert_eq!(profile.layouts.get("desktop").unwrap().layout, replacement);
}

fn layout_from_str(raw: &str) -> Layout {
    serde_json::from_str(raw).unwrap()
}

#[test]
fn exported_bundle_locks_layout_and_rejects_tampering() {
    let tmp = tempdir().unwrap();
    let k1 = Kernel::new(
        tmp.path().join("data1"),
        seed_sources(),
        support::desktop_profile(),
    )
    .unwrap();
    let exported = tmp.path().join("exported/hivepost-demo");
    k1.export_bundle("hivepost-demo", &exported).unwrap();
    assert!(exported.join("layout.json").is_file());
    let lock_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(exported.join("bundle.lock.json")).unwrap())
            .unwrap();
    let layout_sha =
        hivepost_core::bundle::sha256_bytes(&fs::read(exported.join("layout.json")).unwrap());
    assert_eq!(lock_json["layoutSha256"], layout_sha);

    // 自包含 Bundle 可应用并提交布局。
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(sandbox.join("plugins")).unwrap();
    copy_tree(&exported, &sandbox.join("bundles/hivepost-demo"));
    let mut k2 = Kernel::new(
        sandbox.join("data"),
        sandbox.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    k2.apply_bundle("hivepost-demo").unwrap();
    let state = k2.state().unwrap();
    let profile = state
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-bundle")
        .unwrap();
    assert!(profile.layouts.contains_key("desktop"));

    // 篡改 layout.json：lock 校验失败，拒绝应用且不安装任何插件。
    let tampered_root = tmp.path().join("tampered");
    fs::create_dir_all(tampered_root.join("plugins")).unwrap();
    let tampered = tampered_root.join("bundles/hivepost-demo");
    copy_tree(&exported, &tampered);
    let layout_path = tampered.join("layout.json");
    let mut text = fs::read_to_string(&layout_path).unwrap();
    text = text.replace("示例 · 工作台", "被改标题");
    fs::write(&layout_path, text).unwrap();
    let mut k3 = Kernel::new(
        tampered_root.join("data"),
        tampered_root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    let err = k3.apply_bundle("hivepost-demo").unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert!(err.to_string().contains("layoutSha256"));
    assert!(k3.state().unwrap().installed.is_empty());

    // 删除 layout.json：lock 声明 layoutSha256 但文件缺失，同样拒绝。
    let missing_root = tmp.path().join("missing");
    fs::create_dir_all(missing_root.join("plugins")).unwrap();
    let missing = missing_root.join("bundles/hivepost-demo");
    copy_tree(&exported, &missing);
    fs::remove_file(missing.join("layout.json")).unwrap();
    let mut k4 = Kernel::new(
        missing_root.join("data"),
        missing_root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    let err = k4.apply_bundle("hivepost-demo").unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert!(err.to_string().contains("layout.json"));
    assert!(k4.state().unwrap().installed.is_empty());
}

#[test]
fn invalid_bundle_layout_fails_before_installing_any_plugin() {
    let tmp = tempdir().unwrap();
    let plugins = tmp.path().join("plugins");
    copy_tree(&seed_sources().join("sample"), &plugins.join("sample"));
    let bundle_dir = tmp.path().join("bundles/bad-layout");
    fs::create_dir_all(&bundle_dir).unwrap();
    fs::write(
        bundle_dir.join("bundle.json"),
        r#"{
          "schema": 1, "id": "bad-layout", "name": "坏布局产品包", "version": "0.1.0",
          "hostVersion": ">=0.1",
          "profile": { "id": "bad-profile", "name": "坏布局组合" },
          "plugins": ["sample"]
        }"#,
    )
    .unwrap();
    fs::write(
        bundle_dir.join("layout.json"),
        r#"{"schema":1,"id":"bad","name":"bad","form":"desktop","root":{"type":"script","props":{"text":"x"}}}"#,
    )
    .unwrap();
    let mut kernel =
        Kernel::new(tmp.path().join("data"), plugins, support::desktop_profile()).unwrap();
    let err = kernel.apply_bundle("bad-layout").unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert!(err.to_string().contains("未知布局组件"));
    let state = kernel.state().unwrap();
    assert!(state.installed.is_empty());
    assert!(state.profiles.is_empty());
    assert!(state.facts.iter().all(|f| f.kind != "plugin.installed"));
}

#[test]
fn headless_server_applies_bundle_without_committing_desktop_layout() {
    let tmp = tempdir().unwrap();
    let mut server = Kernel::new(
        tmp.path().join("server-data"),
        seed_sources(),
        support::server_profile(&"4c".repeat(32)),
    )
    .unwrap();
    assert_eq!(
        server.apply_bundle("hivepost-demo").unwrap(),
        "hivepost-bundle"
    );
    let state = server.state().unwrap();
    assert!(state.host.components.is_empty());
    let profile = state
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-bundle")
        .unwrap();
    assert!(profile.layouts.is_empty());
    assert_eq!(state.installed.len(), 3);
    assert!(state.facts.iter().all(|f| f.kind != "layout.committed"));
}
