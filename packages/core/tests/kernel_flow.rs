mod support;
use hivepost_core::bundle::{PatchRow, PatchRows};
use hivepost_core::kernel::{HostProfile, Kernel};
use hivepost_core::KernelError;
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;

fn seed_sources() -> PathBuf {
    support::fixture_sources()
}

#[test]
fn install_grant_enable_open_revoke_is_fact_sourced() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    let available = kernel.available_sources();
    let archive = available
        .iter()
        .find(|a| a.source_id == "sample")
        .expect("archive source");
    assert!(archive.error.is_none());

    let err = kernel.enable("sample").unwrap_err();
    assert!(matches!(err, KernelError::NotFound(_)));

    kernel.install("sample").unwrap();
    assert!(data_dir.join("plugins/sample/plugin.json").is_file());

    let dup = kernel.install("sample").unwrap_err();
    assert!(matches!(dup, KernelError::Conflict(_)));

    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "sample")
        .unwrap();
    assert_eq!(view.status, "disabled");
    assert_eq!(view.granted_permissions.len(), 0);
    assert_eq!(view.missing_permissions.len(), 2);
    assert!(!view.degraded);

    kernel.grant("sample", "read-local").unwrap();
    kernel.grant("sample", "write-local-file").unwrap();
    kernel.grant("sample", "read-local").unwrap();

    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "sample")
        .unwrap();
    assert_eq!(view.status, "disabled");
    assert_eq!(view.granted_permissions.len(), 2);

    kernel.enable("sample").unwrap();
    let panel = kernel.open_panel("sample").unwrap();
    assert!(panel.html.contains("示例"));
    assert!(panel.html.contains("Content-Security-Policy"));
    assert!(panel.html.contains("connect-src 'none'"));

    // ADR 0069：撤销单项权限不再停用插件；面板只需要启用即可打开（本机插件无权限门）。
    kernel.revoke("sample", "read-local").unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "sample")
        .unwrap();
    assert!(view.enabled);
    assert_eq!(view.status, "enabled");
    assert!(view.degraded);
    assert_eq!(view.missing_permissions, vec!["read-local".to_string()]);
    let panel_feature = view.features.iter().find(|f| f.id == "panel").unwrap();
    assert!(panel_feature.unavailable_reason.is_none());
    let panel_after_revoke = kernel.open_panel("sample").unwrap();
    assert!(panel_after_revoke.html.contains("示例"));

    let facts_before = kernel.state().unwrap().facts;
    assert!(facts_before
        .iter()
        .any(|f| f.kind == "permission.granted" && f.payload["permission"] == "read-local"));
    assert!(!facts_before
        .iter()
        .any(|f| f.kind == "plugin.disabled" && f.payload["reason"] == "permission-revoked"));
    assert!(facts_before.iter().any(|f| f.kind == "panel.opened"));

    // 重建内核：状态完全由 facts.jsonl 投影，不依赖内存。
    let rebuilt = Kernel::new(data_dir, seed_sources(), support::desktop_profile()).unwrap();
    let state2 = rebuilt.state().unwrap();
    assert_eq!(state2.facts.len(), facts_before.len());
    assert_eq!(state2.installed.len(), 1);
    let view2 = &state2.installed[0];
    assert_eq!(view2.manifest.id, "sample");
    assert!(view2.enabled);
    assert!(view2.degraded);
    assert_eq!(
        view2.granted_permissions,
        vec!["write-local-file".to_string()]
    );
}

#[test]
fn host_capabilities_are_injected_and_limit_installs() {
    let tmp = tempdir().unwrap();
    let mut desktop = Kernel::new(
        tmp.path().join("desktop-data"),
        seed_sources(),
        support::desktop_profile(),
    )
    .unwrap();
    desktop.install("agent-workbench").unwrap();
    let state = desktop.state().unwrap();
    assert!(state
        .facts
        .iter()
        .any(|f| f.kind == "host.capabilities.advertised"));
    assert_eq!(state.host.name, "桌面参考宿主");
    assert!(!state.host.capabilities.iter().any(|c| c == "pick-read"));
    assert!(state.host.capabilities.iter().any(|c| c == "js-runtime"));
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "agent-workbench")
        .unwrap();
    assert_eq!(view.status, "disabled");
    assert_eq!(view.missing_permissions.len(), 2);

    // 另一个宿主只给 WASM 能力：notes（需要 js-runtime）装不上，sample-engine 装得上。
    let restricted = HostProfile::new("仅 WASM 宿主", "0.1.0", &["wasm-engine", "crypto-sha256"]);
    let mut other = Kernel::new(tmp.path().join("wasm-data"), seed_sources(), restricted).unwrap();
    let err = other.install("notes").unwrap_err();
    assert!(matches!(err, KernelError::NotAllowed(_)));
    other.install("sample-engine").unwrap();
    let state = other.state().unwrap();
    assert_eq!(state.host.name, "仅 WASM 宿主");
}

#[test]
fn manifest_rejects_bad_package_and_missing_required_host_capability() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    fs::create_dir_all(sources.join("bad")).unwrap();
    fs::write(
        sources.join("bad/plugin.json"),
        r#"{
          "schema": 1, "id": "bad", "name": "坏插件", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": { "pick-read": "required" },
          "data": { "where": "local-vault", "operator": null },
          "permissions": [ { "id": "read-local", "why": "" } ],
          "requires": [], "keeps": []
        }"#,
    )
    .unwrap();

    fs::create_dir_all(sources.join("gateway")).unwrap();
    fs::write(
        sources.join("gateway/plugin.json"),
        r#"{
          "schema": 1, "id": "gateway", "name": "公网入口", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": { "public-entry": "required" },
          "data": { "where": "product-db", "operator": "HivePost" },
          "permissions": [ { "id": "network", "why": "把发布切片送到公网入口" } ],
          "requires": [], "keeps": ["published"]
        }"#,
    )
    .unwrap();

    let mut kernel =
        Kernel::new(tmp.path().join("data"), sources, support::desktop_profile()).unwrap();
    let available = kernel.available_sources();
    let bad = available.iter().find(|a| a.source_id == "bad").unwrap();
    assert!(bad.manifest.is_none());
    assert!(bad.error.as_ref().unwrap().contains("why"));

    let err = kernel.install("gateway").unwrap_err();
    assert!(matches!(err, KernelError::NotAllowed(_)));

    // 不能通过来源 id 作路径穿越。
    let err = kernel.install("../bad").unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
}

#[test]
fn profiles_compose_installed_plugins_and_rebuild_from_facts() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    // 空组合：不 ready，不能加入未安装的插件。
    let empty_id = kernel.create_profile("空组合", None).unwrap();
    assert_eq!(empty_id, "profile-1");
    let err = kernel
        .add_plugin_to_profile(&empty_id, "sample")
        .unwrap_err();
    assert!(matches!(err, KernelError::NotFound(_)));

    // 安装并启用 archive。
    kernel.install("sample").unwrap();
    kernel.grant("sample", "read-local").unwrap();
    kernel.grant("sample", "write-local-file").unwrap();
    kernel.enable("sample").unwrap();

    // 第一个组合：archive 加入后 ready。
    let hivepost_id = kernel
        .create_profile("示例套件", Some("hivepost-demo"))
        .unwrap();
    kernel
        .add_plugin_to_profile(&hivepost_id, "sample")
        .unwrap();
    kernel
        .add_plugin_to_profile(&hivepost_id, "sample")
        .unwrap();

    // 第二个组合：agent-workbench 尚未启用，组合不 ready。
    let lite_id = kernel
        .create_profile("精简示例", Some("lite-combo"))
        .unwrap();
    kernel.install("agent-workbench").unwrap();
    kernel
        .add_plugin_to_profile(&lite_id, "agent-workbench")
        .unwrap();

    let state = kernel.state().unwrap();
    let hivepost = state
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-demo")
        .unwrap();
    assert!(hivepost.ready);
    assert_eq!(hivepost.total_plugins, 1);
    assert_eq!(hivepost.enabled_count, 1);
    assert_eq!(hivepost.plugin_ids, vec!["sample".to_string()]);

    let lite = state
        .profiles
        .iter()
        .find(|p| p.id == "lite-combo")
        .unwrap();
    assert!(!lite.ready);
    assert_eq!(lite.enabled_count, 0);

    // 重复 id 冲突；空名称被拒绝。
    let err = kernel
        .create_profile("重复", Some("hivepost-demo"))
        .unwrap_err();
    assert!(matches!(err, KernelError::Conflict(_)));
    let err = kernel.create_profile("   ", None).unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));

    // 移出后组合不再 ready。
    kernel
        .remove_plugin_from_profile(&hivepost_id, "sample")
        .unwrap();
    let state = kernel.state().unwrap();
    let hivepost = state
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-demo")
        .unwrap();
    assert!(!hivepost.ready);
    assert!(hivepost.plugin_ids.is_empty());

    // 重建后组合状态同样来自 facts.jsonl。
    let rebuilt = Kernel::new(data_dir, seed_sources(), support::desktop_profile()).unwrap();
    let state2 = rebuilt.state().unwrap();
    assert_eq!(state2.profiles.len(), 3);
    assert!(state2
        .profiles
        .iter()
        .any(|p| p.id == "lite-combo" && !p.ready));
    assert!(state2
        .facts
        .iter()
        .any(|f| f.kind == "profile.plugin.added" && f.payload["profileId"] == "lite-combo"));
}

#[test]
fn wasm_engine_plugin_runs_in_sandbox_and_records_fact() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    kernel.install("sample-engine").unwrap();
    assert!(data_dir
        .join("plugins/sample-engine/engine/verifier.wasm")
        .is_file());

    // 未启用不能运行引擎：错误码为 plugin.disabled，并如实附带未授予权限与用途。
    let err = kernel
        .run_engine("sample-engine", "sample.txt", "hello")
        .unwrap_err();
    assert_eq!(err.code(), Some("plugin.disabled"));
    assert!(err.to_string().contains("尚未启用"));
    assert!(err.to_string().contains("read-local"));
    assert!(err.to_string().contains("运行引擎"));

    kernel.grant("sample-engine", "read-local").unwrap();
    kernel.enable("sample-engine").unwrap();

    let result = kernel
        .run_engine("sample-engine", "sample.txt", "hello")
        .unwrap();
    assert_eq!(result.plugin_id, "sample-engine");
    assert_eq!(result.label, "sample.txt");
    assert_eq!(result.bytes, 5);
    assert_eq!(
        result.digest,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert!(result.verified);
    assert!(result.host_logs.iter().any(|line| line.contains("bytes=5")));

    let state = kernel.state().unwrap();
    assert!(state
        .facts
        .iter()
        .any(|f| f.kind == "engine.ran" && f.payload["digest"] == result.digest));
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.used"
            && f.payload["pluginId"] == "sample-engine"
            && f.payload["permission"] == "read-local"
            && f.payload["action"] == "engine.run"
    }));

    // 空输入由引擎判定为未通过校验，但仍算一次事实。
    let empty = kernel.run_engine("sample-engine", "empty.txt", "").unwrap();
    assert!(!empty.verified);
    assert_eq!(empty.bytes, 0);

    // 重建内核后事实仍在。
    let rebuilt = Kernel::new(data_dir, seed_sources(), support::desktop_profile()).unwrap();
    assert_eq!(
        rebuilt
            .state()
            .unwrap()
            .facts
            .iter()
            .filter(|f| f.kind == "engine.ran")
            .count(),
        2
    );
}

#[test]
fn ts_app_plugin_runs_in_restricted_js_runtime_and_records_fact() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    kernel.install("notes").unwrap();
    assert!(data_dir.join("plugins/notes/app/index.js").is_file());

    // 未启用不能运行应用插件：错误码为 plugin.disabled，并如实附带未授予权限与用途。
    let err = kernel.run_app("notes", "hello").unwrap_err();
    assert_eq!(err.code(), Some("plugin.disabled"));
    assert!(err.to_string().contains("尚未启用"));
    assert!(err.to_string().contains("read-local"));
    assert!(err.to_string().contains("运行应用插件"));

    kernel.grant("notes", "read-local").unwrap();
    kernel.enable("notes").unwrap();

    let result = kernel.run_app("notes", "hello").unwrap();
    assert_eq!(result.plugin_id, "notes");
    assert_eq!(result.output["title"], "便签摘要");
    assert_eq!(result.output["preview"], "hello");
    assert_eq!(result.output["chars"], 5);
    assert_eq!(result.output["tag"], "已记录");
    assert_eq!(
        result.output["digest"],
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert!(result
        .host_logs
        .iter()
        .any(|line| line.contains("notes: analyzing 5 chars")));

    // 多行输入：preview 只取首行。
    let multi = kernel.run_app("notes", "第一行\n第二行").unwrap();
    assert_eq!(multi.output["preview"], "第一行");

    let state = kernel.state().unwrap();
    assert_eq!(
        state.facts.iter().filter(|f| f.kind == "app.ran").count(),
        2
    );
    assert_eq!(
        state
            .facts
            .iter()
            .filter(|f| f.kind == "permission.used" && f.payload["action"] == "app.run")
            .count(),
        2
    );

    let rebuilt = Kernel::new(data_dir, seed_sources(), support::desktop_profile()).unwrap();
    assert_eq!(
        rebuilt
            .state()
            .unwrap()
            .facts
            .iter()
            .filter(|f| f.kind == "app.ran")
            .count(),
        2
    );
}

fn patch_disabled(plugin_id: &str, disabled: bool) -> PatchRows {
    let mut rows = PatchRows::new();
    rows.insert(
        plugin_id.to_string(),
        PatchRow {
            disabled: Some(disabled),
            config: None,
        },
    );
    rows
}

#[test]
fn bundle_apply_and_patch_layers_are_fact_sourced_and_last_write_wins() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    let bundles = kernel.available_bundles();
    assert!(bundles
        .iter()
        .any(|b| b.source_id == "hivepost-lite" && b.manifest.is_some()));

    // 应用精简产品包：自动装齐插件、建 Profile、叠加默认补丁（停用 notes）。
    let profile_id = kernel.apply_bundle("hivepost-lite").unwrap();
    assert_eq!(profile_id, "hivepost-lite");

    let state = kernel.state().unwrap();
    assert_eq!(state.installed.len(), 3); // archive, sample-engine, notes
    let profile = state
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-lite")
        .unwrap();
    assert_eq!(profile.name, "示例套件 · 精简");
    assert_eq!(profile.plugin_ids, vec!["sample", "sample-engine", "notes"]);
    assert_eq!(
        profile.effective_plugin_ids,
        vec!["sample", "sample-engine"]
    );
    assert_eq!(profile.disabled_by_patch, vec!["notes"]);
    assert_eq!(profile.patches.len(), 1);
    assert_eq!(profile.patches[0].source, "bundle");
    assert_eq!(profile.patches[0].patch_id, "bundle:hivepost-lite");
    assert_eq!(profile.effective_config["notes"]["tag"], "精简版不带便签");
    assert!(!profile.ready);

    // 同版本产品包重复应用是幂等的。
    let facts_after_first = kernel.state().unwrap().facts.len();
    assert_eq!(
        kernel.apply_bundle("hivepost-lite").unwrap(),
        "hivepost-lite"
    );
    assert_eq!(kernel.state().unwrap().facts.len(), facts_after_first);

    // 启用 archive / sample-engine；notes 仍被补丁停用，所以精简包 ready。
    kernel.grant("sample", "read-local").unwrap();
    kernel.grant("sample", "write-local-file").unwrap();
    kernel.enable("sample").unwrap();
    kernel.grant("sample-engine", "read-local").unwrap();
    kernel.enable("sample-engine").unwrap();
    let profile = kernel
        .state()
        .unwrap()
        .profiles
        .into_iter()
        .find(|p| p.id == "hivepost-lite")
        .unwrap();
    assert!(profile.ready);
    assert_eq!(profile.enabled_count, 2);
    assert_eq!(profile.total_plugins, 2);

    // 用户补丁恢复 notes：生效集回到 3 个，但 notes 没启用 → 不再 ready。
    kernel
        .add_patch(&profile_id, "恢复便签", patch_disabled("notes", false))
        .unwrap();
    let profile = kernel
        .state()
        .unwrap()
        .profiles
        .into_iter()
        .find(|p| p.id == "hivepost-lite")
        .unwrap();
    assert!(profile.disabled_by_patch.is_empty());
    assert_eq!(profile.total_plugins, 3);
    assert_eq!(profile.enabled_count, 2);
    assert!(!profile.ready);
    assert_eq!(profile.patches.len(), 2);

    // 后写覆盖：先停用 archive，再恢复 archive。
    kernel
        .add_patch(&profile_id, "停用示例", patch_disabled("sample", true))
        .unwrap();
    let profile = kernel
        .state()
        .unwrap()
        .profiles
        .into_iter()
        .find(|p| p.id == "hivepost-lite")
        .unwrap();
    assert_eq!(profile.disabled_by_patch, vec!["sample"]);
    assert_eq!(profile.effective_plugin_ids, vec!["sample-engine", "notes"]);

    kernel
        .add_patch(&profile_id, "恢复示例", patch_disabled("sample", false))
        .unwrap();
    let profile = kernel
        .state()
        .unwrap()
        .profiles
        .into_iter()
        .find(|p| p.id == "hivepost-lite")
        .unwrap();
    assert!(profile.disabled_by_patch.is_empty());
    assert_eq!(
        profile.effective_plugin_ids,
        vec!["sample", "sample-engine", "notes"]
    );
    assert_eq!(profile.patches.len(), 4);
    assert_eq!(profile.patches[3].source, "user");

    // 补丁不能指向不在基础组合里的插件。
    let err = kernel
        .add_patch(
            &profile_id,
            "越界补丁",
            patch_disabled("sample-assistant", true),
        )
        .unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));

    // 第二个产品包：应用完整示例包，新 Profile 仍缺 notes 未启用 → 不 ready。
    assert_eq!(
        kernel.apply_bundle("hivepost-demo").unwrap(),
        "hivepost-bundle"
    );
    let state = kernel.state().unwrap();
    let demo_bundle = state
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-bundle")
        .unwrap();
    assert_eq!(
        demo_bundle.plugin_ids,
        vec!["sample", "sample-engine", "notes"]
    );
    assert!(!demo_bundle.ready);

    // 重建内核后产品包/补丁事实仍能投影。
    let rebuilt = Kernel::new(data_dir, seed_sources(), support::desktop_profile()).unwrap();
    let state2 = rebuilt.state().unwrap();
    let profile = state2
        .profiles
        .iter()
        .find(|p| p.id == "hivepost-lite")
        .unwrap();
    assert_eq!(profile.patches.len(), 4);
    assert_eq!(
        profile.effective_plugin_ids,
        vec!["sample", "sample-engine", "notes"]
    );
    assert!(state2
        .facts
        .iter()
        .any(|f| f.kind == "bundle.applied" && f.payload["bundleId"] == "hivepost-lite"));
}

#[test]
fn profile_effective_config_is_injected_into_js_and_wasm_runtimes() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    // 应用 demo 产品包：notes 带 tag=产品包默认，sample-engine 带 tag=bundle-verify。
    assert_eq!(
        kernel.apply_bundle("hivepost-demo").unwrap(),
        "hivepost-bundle"
    );
    kernel.grant("sample", "read-local").unwrap();
    kernel.grant("sample", "write-local-file").unwrap();
    kernel.enable("sample").unwrap();
    kernel.grant("sample-engine", "read-local").unwrap();
    kernel.enable("sample-engine").unwrap();
    kernel.grant("notes", "read-local").unwrap();
    kernel.enable("notes").unwrap();

    // 全局运行：空配置，notes 用默认 tag。
    let global = kernel.run_app("notes", "hello").unwrap();
    assert_eq!(global.output["tag"], "已记录");
    assert_eq!(global.output["tagSource"], "default");
    assert!(global.profile_id.is_none());

    // 按组合运行：host.config 注入 notes 的产品包配置。
    let scoped = kernel
        .run_app_in_profile("hivepost-bundle", "notes", "hello")
        .unwrap();
    assert_eq!(scoped.profile_id.as_deref(), Some("hivepost-bundle"));
    assert_eq!(scoped.output["tag"], "套件默认");
    assert_eq!(scoped.output["tagSource"], "bundle:hivepost-demo");
    assert_eq!(scoped.output["digest"], global.output["digest"]);
    assert!(scoped
        .host_logs
        .iter()
        .any(|line| line.contains("tag=套件默认")));

    // Wasm 引擎同样拿到组合生效配置。
    let engine = kernel
        .run_engine_in_profile("hivepost-bundle", "sample-engine", "combo.txt", "hello")
        .unwrap();
    assert_eq!(engine.profile_id.as_deref(), Some("hivepost-bundle"));
    assert!(engine
        .host_logs
        .iter()
        .any(|line| line.contains("config.tag=bundle-verify")));

    // 补丁停用的插件不能按该组合运行：应用精简包后用 hivepost-lite 跑 notes 应被拒绝。
    kernel.apply_bundle("hivepost-lite").unwrap();
    let err = kernel
        .run_app_in_profile("hivepost-lite", "notes", "hello")
        .unwrap_err();
    assert!(matches!(err, KernelError::NotAllowed(_)));

    let state = kernel.state().unwrap();
    assert!(state.facts.iter().any(|f| {
        f.kind == "app.ran"
            && f.payload["profileId"] == "hivepost-bundle"
            && f.payload["output"]["tag"] == "套件默认"
    }));
}

#[test]
fn runtime_input_requires_read_local_permission() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    fs::create_dir_all(sources.join("no-perm/app")).unwrap();
    fs::write(
        sources.join("no-perm/plugin.json"),
        r#"{
          "schema": 1, "id": "no-perm", "name": "无权限插件", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": { "js-runtime": "required" },
          "data": { "where": "local-vault", "operator": null },
          "permissions": [],
          "requires": [], "keeps": [],
          "main": "app/index.js"
        }"#,
    )
    .unwrap();
    fs::write(
        sources.join("no-perm/app/index.js"),
        "function run(input) { return { echo: input }; }",
    )
    .unwrap();
    let mut kernel =
        Kernel::new(tmp.path().join("data"), sources, support::desktop_profile()).unwrap();
    kernel.install("no-perm").unwrap();
    kernel.enable("no-perm").unwrap();
    let err = kernel.run_app("no-perm", "hello").unwrap_err();
    assert_eq!(err.code(), Some("permission.undeclared"));
    assert!(err.to_string().contains("read-local"));
}

#[test]
fn installed_plugin_tampering_is_rejected() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();
    kernel.install("notes").unwrap();
    kernel.grant("notes", "read-local").unwrap();
    kernel.enable("notes").unwrap();
    kernel.run_app("notes", "hello").unwrap();

    let entry = data_dir.join("plugins/notes/app/index.js");
    let mut js = fs::read_to_string(&entry).unwrap();
    js.push_str("\n// tampered after install\n");
    fs::write(&entry, js).unwrap();

    let err = kernel.run_app("notes", "hello").unwrap_err();
    assert!(matches!(err, KernelError::NotAllowed(_)));
    assert!(err.to_string().contains("被改动"));
}

fn copy_tree(src: &std::path::Path, dst: &std::path::Path) {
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
fn exported_bundle_is_self_contained_and_rejects_tampering() {
    let tmp = tempdir().unwrap();
    let k1 = Kernel::new(
        tmp.path().join("data1"),
        seed_sources(),
        support::desktop_profile(),
    )
    .unwrap();
    let exported = tmp.path().join("exported/hivepost-demo");
    let report = k1.export_bundle("hivepost-demo", &exported).unwrap();
    assert_eq!(report.bundle_id, "hivepost-demo");
    assert_eq!(report.plugins.len(), 3);
    assert_eq!(report.bundle_sha256.len(), 64);
    assert!(exported.join("bundle.lock.json").is_file());
    assert!(exported.join("listing.json").is_file());
    assert!(exported.join("plugins/notes/app/index.js").is_file());
    assert!(exported
        .join("plugins/sample-engine/engine/verifier.wasm")
        .is_file());
    assert!(report
        .plugins
        .iter()
        .all(|p| p.sha256.len() == 64 && p.files >= 1));

    // 新沙箱：插件源目录为空，只靠自包含 Bundle 自带插件完成安装。
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(sandbox.join("plugins")).unwrap();
    copy_tree(&exported, &sandbox.join("bundles/hivepost-demo"));
    let mut k2 = Kernel::new(
        sandbox.join("data"),
        sandbox.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    assert!(k2.available_sources().is_empty());
    let bundles = k2.available_bundles();
    let bundle = bundles
        .iter()
        .find(|b| b.source_id == "hivepost-demo")
        .unwrap();
    assert!(bundle.self_contained);

    assert_eq!(k2.apply_bundle("hivepost-demo").unwrap(), "hivepost-bundle");
    let state = k2.state().unwrap();
    assert_eq!(state.installed.len(), 3);
    assert!(state
        .installed
        .iter()
        .all(|p| p.source.starts_with("bundle:hivepost-demo/")));
    assert!(sandbox
        .join("data/plugins/sample-engine/engine/verifier.wasm")
        .is_file());

    // 篡改自包含插件文件：lock 校验失败，拒绝应用，且不落任何安装。
    let tampered_root = tmp.path().join("tampered");
    fs::create_dir_all(tampered_root.join("plugins")).unwrap();
    let tampered = tampered_root.join("bundles/hivepost-demo");
    copy_tree(&exported, &tampered);
    let notes_js = tampered.join("plugins/notes/app/index.js");
    let mut text = fs::read_to_string(&notes_js).unwrap();
    text.push_str("\n// tampered\n");
    fs::write(&notes_js, text).unwrap();
    let mut k3 = Kernel::new(
        tampered_root.join("data"),
        tampered_root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    let err = k3.apply_bundle("hivepost-demo").unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert!(err.to_string().contains("哈希"));
    assert!(k3.state().unwrap().installed.is_empty());

    // 篡改 bundle.json：bundleSha256 不匹配同样被拒。
    let tampered_meta = tmp.path().join("tampered-meta");
    fs::create_dir_all(tampered_meta.join("plugins")).unwrap();
    let copy_meta = tampered_meta.join("bundles/hivepost-demo");
    copy_tree(&exported, &copy_meta);
    let mut bundle_json = fs::read_to_string(copy_meta.join("bundle.json")).unwrap();
    bundle_json = bundle_json.replace("示例套件（完整）", "被改名产品包");
    fs::write(copy_meta.join("bundle.json"), bundle_json).unwrap();
    let mut k4 = Kernel::new(
        tampered_meta.join("data"),
        tampered_meta.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    let err = k4.apply_bundle("hivepost-demo").unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert!(err.to_string().contains("bundleSha256"));
}

#[test]
fn missing_permission_errors_name_permission_reason_and_recovery() {
    let tmp = tempdir().unwrap();
    let mut kernel = Kernel::new(
        tmp.path().join("data"),
        seed_sources(),
        support::desktop_profile(),
    )
    .unwrap();
    kernel.install("notes").unwrap();

    // 未启用：统一报 plugin.disabled，并如实附带未授予权限与用途。
    let err = kernel.run_app("notes", "hello").unwrap_err();
    assert_eq!(err.code(), Some("plugin.disabled"));
    assert!(err.to_string().contains("尚未启用"));
    assert!(err.to_string().contains("read-local"));

    // ADR 0069：缺权不再阻止启用；插件已启用但功能级降级。
    kernel.enable("notes").unwrap();
    let view = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert!(view.enabled);
    assert_eq!(view.status, "enabled");
    assert!(view.degraded);
    let app_feature = view.features.iter().find(|f| f.id == "app").unwrap();
    assert_eq!(app_feature.missing, vec!["read-local".to_string()]);
    assert_eq!(
        app_feature.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );

    // 缺 read-local 只影响依赖它的「运行应用插件」：报 permission.required，带权限用途。
    let err = kernel.run_app("notes", "hello").unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));
    assert!(err.to_string().contains("read-local"));
    assert!(err.to_string().contains("便签"));

    // 授权后恢复可用；撤销后仍保持启用，只降级对应功能，不写 plugin.disabled。
    kernel.grant("notes", "read-local").unwrap();
    let view = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert!(!view.degraded);
    assert!(view
        .features
        .iter()
        .find(|f| f.id == "app")
        .unwrap()
        .unavailable_reason
        .is_none());
    kernel.run_app("notes", "hello").unwrap();

    kernel.revoke("notes", "read-local").unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert!(view.enabled);
    assert!(view.degraded);
    assert!(!state
        .facts
        .iter()
        .any(|f| f.kind == "plugin.disabled" && f.payload["reason"] == "permission-revoked"));
    let err = kernel.run_app("notes", "hello").unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));

    // 用户主动停用后才是 plugin.disabled。
    kernel.disable("notes", "user").unwrap();
    let err = kernel.run_app("notes", "hello").unwrap_err();
    assert_eq!(err.code(), Some("plugin.disabled"));
    assert!(err.to_string().contains("尚未启用"));
}
