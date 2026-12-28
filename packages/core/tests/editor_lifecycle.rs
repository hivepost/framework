mod support;
use hivepost_core::bundle::{PatchRow, PatchRows};
use hivepost_core::kernel::Kernel;
use hivepost_core::layout::Layout;
use hivepost_core::manifest::Manifest;
use hivepost_core::KernelError;
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;

fn seed_sources() -> PathBuf {
    support::fixture_sources()
}

fn layout_from_str(raw: &str) -> Layout {
    serde_json::from_str(raw).unwrap()
}

#[test]
fn layout_editor_manifest_declares_role_with_zero_permissions() {
    let manifest = Manifest::from_file(&seed_sources().join("layout-editor/plugin.json")).unwrap();
    assert_eq!(manifest.id, "layout-editor");
    assert!(manifest.provides_role("layout-editor"));
    assert_eq!(manifest.runs, "local");
    assert!(manifest.permissions.is_empty());
    assert!(manifest.needs.is_empty());
    assert!(manifest.panel.is_some());

    let mut unknown = manifest.clone();
    unknown.provides = vec!["not-a-role".into()];
    assert!(unknown.validate().unwrap_err().contains("provides"));

    let mut duplicate = manifest.clone();
    duplicate.provides = vec!["layout-editor".into(), "layout-editor".into()];
    assert!(duplicate.validate().unwrap_err().contains("重复"));

    let mut no_panel = manifest.clone();
    no_panel.panel = None;
    assert!(no_panel.validate().unwrap_err().contains("panel"));

    let mut remote = manifest.clone();
    remote.runs = "remote-entry".into();
    assert!(remote.validate().unwrap_err().contains("local"));
}

#[test]
fn bootstrap_installs_default_plugins_once_and_uninstall_is_not_auto_reverted() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    // 桌面宿主声明默认插件（官方布局器 + 控制台事实日志）；引导前尚未自动安装（由宿主首次启动显式调用）。
    assert_eq!(
        kernel.state().unwrap().host.default_plugins,
        vec!["layout-editor", "fact-log"]
    );
    assert!(kernel.state().unwrap().installed.is_empty());
    assert!(kernel
        .available_sources()
        .iter()
        .any(|a| a.source_id == "layout-editor" && a.manifest.is_some()));
    assert!(kernel
        .available_sources()
        .iter()
        .any(|a| a.source_id == "fact-log" && a.manifest.is_some()));

    assert_eq!(
        kernel.bootstrap_default_plugins().unwrap(),
        vec!["layout-editor", "fact-log"]
    );
    let state = kernel.state().unwrap();
    assert_eq!(state.installed.len(), 2);
    let layout_editor = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "layout-editor")
        .expect("layout-editor default installed");
    assert!(layout_editor.enabled);
    assert_eq!(layout_editor.status, "enabled");
    assert!(layout_editor.granted_permissions.is_empty());
    let fact_log = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "fact-log")
        .expect("fact-log default installed");
    assert!(fact_log.enabled);
    assert_eq!(fact_log.status, "enabled");
    assert_eq!(fact_log.manifest.console_slot(), Some("facts"));
    assert!(fact_log.manifest.declares_console_api("facts.read"));
    let marker = state
        .facts
        .iter()
        .find(|f| f.kind == "host.defaults.bootstrapped")
        .expect("bootstrap marker fact");
    assert_eq!(
        marker.payload["defaultPlugins"],
        serde_json::json!(["layout-editor", "fact-log"])
    );
    assert_eq!(
        marker.payload["installed"],
        serde_json::json!(["layout-editor", "fact-log"])
    );
    assert_eq!(
        marker.payload["enabled"],
        serde_json::json!(["layout-editor", "fact-log"])
    );
    assert_eq!(marker.payload["skipped"], serde_json::json!([]));

    // 幂等：再次调用不写任何新事实。
    let facts_after_first = kernel.state().unwrap().facts.len();
    assert!(kernel.bootstrap_default_plugins().unwrap().is_empty());
    assert_eq!(kernel.state().unwrap().facts.len(), facts_after_first);

    // 自由卸载：插件副本删除、来源仍在「可用插件包」可重装；另一默认插件不受影响。
    kernel.uninstall("layout-editor").unwrap();
    let state = kernel.state().unwrap();
    assert_eq!(state.installed.len(), 1);
    assert_eq!(state.installed[0].manifest.id, "fact-log");
    assert!(!data_dir.join("plugins/layout-editor").exists());
    assert!(kernel
        .available_sources()
        .iter()
        .any(|a| a.source_id == "layout-editor"));
    assert!(state.facts.iter().any(|f| {
        f.kind == "plugin.uninstalled"
            && f.payload["pluginId"] == "layout-editor"
            && f.payload["keeps"] == serde_json::json!(["drafts", "settings"])
    }));

    // 卸载后再次启动引导：标记事实只写一次，不会被自动装回。
    let facts_after_uninstall = state.facts.len();
    assert!(kernel.bootstrap_default_plugins().unwrap().is_empty());
    let state = kernel.state().unwrap();
    assert_eq!(state.installed.len(), 1);
    assert_eq!(state.installed[0].manifest.id, "fact-log");
    assert_eq!(state.facts.len(), facts_after_uninstall);

    // 重装就是普通安装：旧授权不复活，需要重新启用。
    kernel.install("layout-editor").unwrap();
    let state = kernel.state().unwrap();
    assert_eq!(state.installed.len(), 2);
    let reinstalled = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "layout-editor")
        .unwrap();
    assert_eq!(reinstalled.status, "disabled");
    kernel.enable("layout-editor").unwrap();
    let state = kernel.state().unwrap();
    let enabled = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "layout-editor")
        .unwrap();
    assert_eq!(enabled.status, "enabled");
}

#[test]
fn server_host_only_bootstraps_console_section_plugins_not_layout_editor() {
    let tmp = tempdir().unwrap();
    let mut server = Kernel::new(
        tmp.path().join("server-data"),
        seed_sources(),
        support::server_profile(&"4c".repeat(32)),
    )
    .unwrap();
    assert_eq!(
        server.state().unwrap().host.default_plugins,
        vec!["fact-log", "user-admin"]
    );
    assert_eq!(
        server.bootstrap_default_plugins().unwrap(),
        vec!["fact-log", "user-admin"]
    );
    let state = server.state().unwrap();
    assert_eq!(state.installed.len(), 2);
    let fact_log = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "fact-log")
        .unwrap();
    let user_admin = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "user-admin")
        .unwrap();
    assert!(fact_log.enabled);
    assert!(user_admin.enabled);
    assert_eq!(user_admin.manifest.console_slot(), Some("users"));
    assert!(user_admin.manifest.declares_console_api("users.manage"));
    assert!(state
        .facts
        .iter()
        .any(|f| f.kind == "host.defaults.bootstrapped"));
    assert!(state
        .installed
        .iter()
        .all(|p| p.manifest.id != "layout-editor"));
    // 再次引导幂等。
    assert!(server.bootstrap_default_plugins().unwrap().is_empty());
}

#[test]
fn console_section_panel_open_is_readonly_while_normal_panel_logs() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();
    kernel.bootstrap_default_plugins().unwrap();
    kernel.install("user-admin").unwrap();
    kernel.enable("user-admin").unwrap();

    // 槽位面板（fact-log/user-admin）：只读渲染 HTML，不写事实、不建数据目录。
    let before = kernel.state().unwrap().facts.len();
    for plugin_id in ["fact-log", "user-admin"] {
        let panel = kernel.open_panel_for_host(plugin_id).unwrap();
        assert_eq!(panel.plugin_id, plugin_id);
        assert!(panel.html.contains("Content-Security-Policy"));
        assert!(panel.html.contains("connect-src 'none'"));
    }
    assert_eq!(kernel.state().unwrap().facts.len(), before);
    assert!(!data_dir.join("vault/plugin-data/fact-log").exists());
    assert!(!data_dir.join("vault/plugin-data/user-admin").exists());

    // 普通插件面板（layout-editor）仍走完整生命周期并写 panel.opened。
    let normal = kernel.open_panel_for_host("layout-editor").unwrap();
    assert_eq!(normal.plugin_id, "layout-editor");
    let state = kernel.state().unwrap();
    assert_eq!(state.facts.len(), before + 1);
    assert_eq!(state.facts.last().unwrap().kind, "panel.opened");
}

#[test]
fn uninstall_runs_generic_lifecycle_and_keeps_plugin_data() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    kernel.install("sample").unwrap();
    kernel.grant("sample", "read-local").unwrap();
    kernel.grant("sample", "write-local-file").unwrap();
    kernel.enable("sample").unwrap();
    let profile_id = kernel
        .create_profile("示例组合", Some("sample-combo"))
        .unwrap();
    kernel.add_plugin_to_profile(&profile_id, "sample").unwrap();
    let mut patch_rows = PatchRows::new();
    patch_rows.insert(
        "sample".to_string(),
        PatchRow {
            disabled: Some(true),
            config: None,
        },
    );
    kernel
        .add_patch(&profile_id, "临时停用示例", patch_rows)
        .unwrap();

    // 插件业务数据目录（数据归用户）。
    let data_file = data_dir.join("vault/plugin-data/sample/records.json");
    fs::create_dir_all(data_file.parent().unwrap()).unwrap();
    fs::write(&data_file, "{\"records\":1}").unwrap();
    assert!(data_dir.join("plugins/sample/plugin.json").is_file());

    kernel.uninstall("sample").unwrap();
    let state = kernel.state().unwrap();
    assert!(state.installed.is_empty());
    let profile = state.profiles.iter().find(|p| p.id == profile_id).unwrap();
    assert!(profile.plugin_ids.is_empty());
    assert!(profile.effective_plugin_ids.is_empty());
    // 补丁层里指向已卸载插件的行也要清理，重装/重新加入时不能复活旧补丁。
    assert!(profile
        .patches
        .iter()
        .all(|patch| !patch.rows.contains_key("sample")));

    assert!(!data_dir.join("plugins/sample").exists());
    assert_eq!(fs::read_to_string(&data_file).unwrap(), "{\"records\":1}");

    assert!(state.facts.iter().any(|f| {
        f.kind == "plugin.disabled"
            && f.payload["pluginId"] == "sample"
            && f.payload["reason"] == "uninstalled"
    }));
    let revoked: Vec<_> = state
        .facts
        .iter()
        .filter(|f| {
            f.kind == "permission.revoked"
                && f.payload["pluginId"] == "sample"
                && f.payload["reason"] == "uninstalled"
        })
        .collect();
    assert_eq!(revoked.len(), 2);
    assert!(state.facts.iter().any(|f| {
        f.kind == "profile.plugin.removed"
            && f.payload["profileId"] == profile_id
            && f.payload["pluginId"] == "sample"
            && f.payload["reason"] == "plugin-uninstalled"
    }));
    let uninstalled = state
        .facts
        .iter()
        .find(|f| f.kind == "plugin.uninstalled")
        .unwrap();
    assert_eq!(uninstalled.payload["pluginId"], "sample");
    assert_eq!(
        uninstalled.payload["keeps"],
        serde_json::json!(["records", "settings"])
    );
    assert_eq!(uninstalled.payload["dataDir"], "vault/plugin-data/sample");
    assert_eq!(uninstalled.payload["dataRetained"], true);
    assert_eq!(
        uninstalled.payload["profiles"],
        serde_json::json!(["sample-combo"])
    );

    // 事实可重建：重新打开数据目录后状态一致。
    let rebuilt =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();
    let rebuilt_state = rebuilt.state().unwrap();
    assert!(rebuilt_state.installed.is_empty());
    let profile = rebuilt_state
        .profiles
        .iter()
        .find(|p| p.id == profile_id)
        .unwrap();
    assert!(profile.plugin_ids.is_empty());
    assert_eq!(fs::read_to_string(&data_file).unwrap(), "{\"records\":1}");

    // 重新安装：旧授权不复活，需要重新授予并启用。
    kernel.install("sample").unwrap();
    let state = kernel.state().unwrap();
    let archive = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "sample")
        .unwrap();
    assert!(!archive.enabled);
    assert!(archive.granted_permissions.is_empty());
    assert!(archive.denied_permissions.is_empty());
    kernel.grant("sample", "read-local").unwrap();
    kernel.grant("sample", "write-local-file").unwrap();
    kernel.enable("sample").unwrap();

    let err = kernel.uninstall("ghost").unwrap_err();
    assert!(matches!(err, KernelError::NotFound(_)));
}

#[test]
fn validate_layout_checks_without_writing_facts() {
    let tmp = tempdir().unwrap();
    let mut kernel = Kernel::new(
        tmp.path().join("data"),
        seed_sources(),
        support::desktop_profile(),
    )
    .unwrap();
    let profile_id = kernel
        .create_profile("校验组合", Some("validate-combo"))
        .unwrap();
    let valid = layout_from_str(
        r#"{"schema":1,"id":"check","name":"草稿","form":"desktop","root":{"type":"stack","props":{"gap":"md"},"children":[{"type":"heading","props":{"text":"标题"}},{"type":"text","props":{"text":"内容"}}]}}"#,
    );
    let facts_before = kernel.state().unwrap().facts.len();
    kernel.validate_layout(&profile_id, &valid).unwrap();
    assert_eq!(kernel.state().unwrap().facts.len(), facts_before);

    let bad_component = layout_from_str(
        r#"{"schema":1,"id":"bad","name":"bad","form":"desktop","root":{"type":"script","props":{"x":"1"}}}"#,
    );
    let err = kernel
        .validate_layout(&profile_id, &bad_component)
        .unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert!(err.to_string().contains("未知布局组件"));

    let wrong_form = layout_from_str(
        r#"{"schema":1,"id":"web","name":"web","form":"web-pc","root":{"type":"text","props":{"text":"hi"}}}"#,
    );
    let err = kernel
        .validate_layout(&profile_id, &wrong_form)
        .unwrap_err();
    assert!(err.to_string().contains("desktop"));

    let err = kernel.validate_layout("ghost", &valid).unwrap_err();
    assert!(matches!(err, KernelError::NotFound(_)));
    assert_eq!(kernel.state().unwrap().facts.len(), facts_before);

    // 无头宿主没有组件目录：只校验拒绝，不落事实。
    let mut server = Kernel::new(
        tmp.path().join("server-data"),
        seed_sources(),
        support::server_profile(&"4c".repeat(32)),
    )
    .unwrap();
    let server_profile = server
        .create_profile("服务端组合", Some("server-combo"))
        .unwrap();
    let server_facts_before = server.state().unwrap().facts.len();
    let err = server.validate_layout(&server_profile, &valid).unwrap_err();
    assert!(matches!(err, KernelError::NotAllowed(_)));
    assert_eq!(server.state().unwrap().facts.len(), server_facts_before);

    // 真正保存仍走 commit_layout。
    kernel.commit_layout(&profile_id, valid.clone()).unwrap();
    let state = kernel.state().unwrap();
    let profile = state.profiles.iter().find(|p| p.id == profile_id).unwrap();
    assert_eq!(profile.layouts.get("desktop").unwrap().layout, valid);
}
