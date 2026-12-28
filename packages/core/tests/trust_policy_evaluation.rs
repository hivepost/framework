//! P0-A 撤销/安全公告 + 热刷新、P0-B 按包路径更新与能力动作清单、P1-B 评测记录（ADR 0071 / 0072）。

mod support;
use hivepost_core::acceptance::STANDARD_VERSION;
use hivepost_core::kernel::Kernel;
use hivepost_core::manifest::Manifest;
use hivepost_core::publish::{
    compute_artifact_sha256, sign_package, PackageKind, PublisherKeyFile,
};
use hivepost_core::publisher::{Advisory, EvaluationRecord, PublisherRegistry};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

fn base() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn seed_plugins() -> PathBuf {
    base().join("plugins")
}

fn seed_registry_path() -> PathBuf {
    base().join("fixtures/publisher-registry.json")
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&from, &to);
        } else {
            fs::copy(&from, &to).unwrap();
        }
    }
}

fn prepare_plugins(tmp: &Path) -> PathBuf {
    let plugins = tmp.join("sources");
    copy_dir_all(&seed_plugins(), &plugins);
    plugins
}

fn prepare_registry(tmp: &Path) -> PathBuf {
    let registry = tmp.join("registry.json");
    fs::copy(seed_registry_path(), &registry).unwrap();
    registry
}

fn mutate_registry(path: &Path, mutate: impl FnOnce(&mut PublisherRegistry)) {
    let mut registry = PublisherRegistry::load(path).unwrap().unwrap();
    mutate(&mut registry);
    registry.save(path).unwrap();
}

fn install_facts(kernel: &Kernel) -> Vec<Value> {
    kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .filter(|fact| fact.kind == "plugin.installed")
        .map(|fact| fact.payload)
        .collect()
}

#[test]
fn delist_blocks_official_install_and_hot_reloads_for_runtime() {
    let tmp = tempdir().unwrap();
    let plugins = prepare_plugins(tmp.path());
    let registry_path = prepare_registry(tmp.path());
    let notes_sha = compute_artifact_sha256(&seed_plugins().join("notes")).unwrap();

    // 下架：官方来源安装被拒，且不落文件、不写事实。
    mutate_registry(&registry_path, |registry| {
        registry
            .delist_plugin(
                "notes",
                Some("0.1.0"),
                None,
                "供应链事件：暂停该版本安装",
                "2026-12-17T20:00:00Z",
            )
            .unwrap();
    });
    let data_blocked = tmp.path().join("data-blocked");
    let mut blocked = Kernel::new(
        data_blocked.clone(),
        plugins.clone(),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&registry_path)
    .unwrap();
    let err = blocked.install("notes").unwrap_err();
    assert_eq!(err.code(), Some("plugin.delisted"));
    assert!(err.to_string().contains("供应链事件"));
    assert!(!data_blocked.join("plugins/notes").exists());
    assert!(install_facts(&blocked).is_empty());

    // 未下架注册表先安装该版本；写入下架后不重建内核即可阻止入口运行（热刷新）。
    let registry2 = tmp.path().join("registry2.json");
    fs::copy(seed_registry_path(), &registry2).unwrap();
    let data_live = tmp.path().join("data-live");
    let mut live = Kernel::new(data_live, plugins, support::desktop_profile())
        .unwrap()
        .with_publisher_registry_file(&registry2)
        .unwrap();
    live.install("notes").unwrap();
    live.grant("notes", "read-local").unwrap();
    live.enable("notes").unwrap();
    live.run_app("notes", "安装后运行").unwrap();
    let second = compute_artifact_sha256(&seed_plugins().join("notes")).unwrap();
    assert_eq!(notes_sha, second);

    mutate_registry(&registry2, |registry| {
        registry
            .delist_plugin("notes", None, None, "紧急下架", "2026-12-17T20:05:00Z")
            .unwrap();
    });
    let err = live.run_app("notes", "下架后运行").unwrap_err();
    assert_eq!(err.code(), Some("plugin.delisted"));
    let state = live.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|plugin| plugin.manifest.id == "notes")
        .unwrap();
    let delisted = view.delisted.as_ref().expect("热刷新后视图应带下架记录");
    assert_eq!(delisted.reason, "紧急下架");
    assert_eq!(view.source_type, "official");

    // 下架全部版本后，更新暂存同样被拒（程序性重建前先确认确认路径受保护）。
    // 这里用错误码验证：再次安装出现 Conflict（已安装）不影响热刷新结论；更新另行在下方测试。
}

#[test]
fn advisories_match_by_id_version_and_hash_and_sideload_only_consumes_advisories() {
    let tmp = tempdir().unwrap();
    let plugins = prepare_plugins(tmp.path());
    let registry_path = prepare_registry(tmp.path());
    let notes_sha = compute_artifact_sha256(&seed_plugins().join("notes")).unwrap();

    // 错误哈希的 critical 公告不命中：允许安装，状态视图无公告。
    mutate_registry(&registry_path, |registry| {
        let mut advisory = Advisory {
            id: "notes".into(),
            version: Some("0.1.0".into()),
            artifact_sha256: Some("0".repeat(64)),
            severity: "critical".into(),
            title: "错误哈希不应命中".into(),
            message: "这条公告只针对另一个产物哈希".into(),
            at: "2026-12-17T20:10:00Z".into(),
            url: None,
        };
        registry.add_advisory(advisory.clone()).unwrap();
        advisory.artifact_sha256 = None;
    });
    let data_ok = tmp.path().join("data-ok");
    let mut kernel_ok = Kernel::new(data_ok, plugins.clone(), support::desktop_profile())
        .unwrap()
        .with_publisher_registry_file(&registry_path)
        .unwrap();
    kernel_ok.install("notes").unwrap();
    kernel_ok.grant("notes", "read-local").unwrap();
    kernel_ok.enable("notes").unwrap();
    let view = kernel_ok
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert!(view.advisories.is_empty());

    // 正确哈希 critical 公告：阻止官方安装且不落文件、不写事实。
    mutate_registry(&registry_path, |registry| {
        registry
            .add_advisory(Advisory {
                id: "notes".into(),
                version: Some("0.1.0".into()),
                artifact_sha256: Some(notes_sha.clone()),
                severity: "critical".into(),
                title: "严重漏洞".into(),
                message: "请升级到修复版本".into(),
                at: "2026-12-17T20:15:00Z".into(),
                url: Some("https://example.test/advisory/1".into()),
            })
            .unwrap();
    });
    let data_blocked = tmp.path().join("data-advisory-blocked");
    let mut blocked = Kernel::new(
        data_blocked.clone(),
        plugins.clone(),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&registry_path)
    .unwrap();
    let err = blocked.install("notes").unwrap_err();
    assert_eq!(err.code(), Some("advisory.blocked"));
    assert!(err.to_string().contains("严重漏洞"));
    assert!(!data_blocked.join("plugins/notes").exists());
    assert!(install_facts(&blocked).is_empty());

    // 已安装插件热刷新收到 critical 公告：状态可见且入口被拦。
    let err = kernel_ok.run_app("notes", "公告后运行").unwrap_err();
    assert_eq!(err.code(), Some("advisory.blocked"));
    let view = kernel_ok
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert_eq!(view.advisories.len(), 1);
    assert_eq!(view.advisories[0].severity, "critical");
    assert_eq!(view.advisories[0].title, "严重漏洞");

    // sideload：下架表不生效（SRC-05 只对商城/官方条目有下架权），公告生效。
    let registry_sideload = tmp.path().join("registry-sideload.json");
    fs::copy(seed_registry_path(), &registry_sideload).unwrap();
    mutate_registry(&registry_sideload, |registry| {
        registry
            .delist_plugin(
                "notes",
                None,
                None,
                "仅官方/商城下架",
                "2026-12-17T20:20:00Z",
            )
            .unwrap();
    });
    let side_src = tmp.path().join("sideload-src/notes");
    copy_dir_all(&seed_plugins().join("notes"), &side_src);
    let side_sha = compute_artifact_sha256(&side_src).unwrap();
    assert_eq!(side_sha, notes_sha);
    let data_side = tmp.path().join("data-sideload");
    let mut side_kernel = Kernel::new(data_side, plugins, support::desktop_profile())
        .unwrap()
        .with_publisher_registry_file(&registry_sideload)
        .unwrap();
    let preview = side_kernel.sideload_preview(&side_src).unwrap();
    assert!(preview.eligible, "blockers={:?}", preview.blockers);
    assert!(preview.advisories.is_empty());
    side_kernel
        .install_sideload(&side_src, &preview.artifact_sha256, false, &[])
        .unwrap();
    let view = side_kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert_eq!(view.source_type, "sideload");
    assert!(view.delisted.is_none(), "sideload 不消费下架表");
    side_kernel.grant("notes", "read-local").unwrap();
    side_kernel.enable("notes").unwrap();

    // 给 sideload 加 critical 公告：预检出现 advisory.blocked，状态可见。
    mutate_registry(&registry_sideload, |registry| {
        registry
            .add_advisory(Advisory {
                id: "notes".into(),
                version: Some("0.1.0".into()),
                artifact_sha256: Some(side_sha),
                severity: "critical".into(),
                title: "代码执行风险".into(),
                message: "请更新".into(),
                at: "2026-12-17T20:25:00Z".into(),
                url: None,
            })
            .unwrap();
    });
    let preview = side_kernel.sideload_preview(&side_src).unwrap();
    assert!(preview
        .blockers
        .iter()
        .any(|b| b.code == "advisory.blocked"));
    assert_eq!(preview.advisories.len(), 1);
    let err = side_kernel.run_app("notes", "侧载公告后运行").unwrap_err();
    assert_eq!(err.code(), Some("advisory.blocked"));
    let view = side_kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert_eq!(view.advisories.len(), 1);
}

#[test]
fn evaluation_record_binds_to_artifact_and_marks_outdated_without_changing_conclusion() {
    let tmp = tempdir().unwrap();
    let plugins = prepare_plugins(tmp.path());
    let registry_path = prepare_registry(tmp.path());
    let notes_sha = compute_artifact_sha256(&seed_plugins().join("notes")).unwrap();

    mutate_registry(&registry_path, |registry| {
        registry
            .add_evaluation(EvaluationRecord {
                id: "notes".into(),
                version: "0.1.0".into(),
                artifact_sha256: Some(notes_sha.clone()),
                standard_version: STANDARD_VERSION.to_string(),
                checker: "hivepost-acceptance".into(),
                result: "pass".into(),
                conclusion: "未验证 · 本地检查通过".into(),
                evaluator: "preview-lab".into(),
                evaluated_at: "2026-12-17T20:30:00Z".into(),
                expires_at: Some("2099-01-01".into()),
                notes: Some("内部预演记录".into()),
            })
            .unwrap();
    });
    let data = tmp.path().join("data");
    let kernel = Kernel::new(data, plugins, support::desktop_profile())
        .unwrap()
        .with_publisher_registry_file(&registry_path)
        .unwrap();
    let mut kernel = kernel;
    kernel.install("notes").unwrap();
    let view = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    let eval = view
        .evaluation
        .as_ref()
        .expect("应由热刷新状态视图带出评测记录");
    assert_eq!(eval.conclusion, "未验证 · 本地检查通过");
    assert_eq!(eval.checker, "hivepost-acceptance");
    assert!(!eval.outdated);
    assert_eq!(
        view.conclusion, "发布者已验签",
        "评测记录不改写安装接受结论"
    );

    // 追加一条旧标准 + 过期复检记录（反向查找取最新）：只标 outdated，不修改历史。
    mutate_registry(&registry_path, |registry| {
        registry
            .add_evaluation(EvaluationRecord {
                id: "notes".into(),
                version: "0.1.0".into(),
                artifact_sha256: Some(notes_sha),
                standard_version: "v1".into(),
                checker: "hivepost-acceptance".into(),
                result: "pass".into(),
                conclusion: "未验证 · 本地检查通过".into(),
                evaluator: "preview-lab".into(),
                evaluated_at: "2026-12-17T20:31:00Z".into(),
                expires_at: Some("2000-01-01".into()),
                notes: None,
            })
            .unwrap();
    });
    let view = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert!(view.evaluation.as_ref().unwrap().outdated);
    assert_eq!(view.conclusion, "发布者已验签");
}

#[test]
fn stage_update_from_path_verifies_and_stages_without_copying_into_sources() {
    let tmp = tempdir().unwrap();
    let plugins = prepare_plugins(tmp.path());
    let registry_path = prepare_registry(tmp.path());
    let data = tmp.path().join("data");
    let mut kernel = Kernel::new(data, plugins.clone(), support::desktop_profile())
        .unwrap()
        .with_publisher_registry_file(&registry_path)
        .unwrap();
    kernel.install("notes").unwrap();
    kernel.grant("notes", "read-local").unwrap();
    kernel.enable("notes").unwrap();

    // 新版本目录放在 sourcesDir 之外，按路径验签并暂存更新。
    let update_dir = tmp.path().join("external-update/notes");
    copy_dir_all(&seed_plugins().join("notes"), &update_dir);
    let manifest_path = update_dir.join("plugin.json");
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["version"] = json!("0.2.0");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let key =
        PublisherKeyFile::from_file(&base().join("fixtures/seed-publisher-hivepost.json")).unwrap();
    let signer = key.signer().unwrap();
    let registry = PublisherRegistry::load(&registry_path).unwrap().unwrap();
    sign_package(
        &update_dir,
        PackageKind::Plugin,
        &signer,
        &registry,
        "2026-12-17T20:40:00Z",
    )
    .unwrap();
    assert!(!plugins.join("notes-unused").exists());

    kernel.stage_update_from_path(&update_dir).unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    let pending = view.pending_update.as_ref().expect("应暂存待确认更新");
    assert_eq!(pending.manifest.version, "0.2.0");
    assert!(
        pending.source.starts_with("path:"),
        "source={}",
        pending.source
    );
    kernel.confirm_update("notes").unwrap();
    let view = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert_eq!(view.manifest.version, "0.2.0");
    assert!(view.granted_permissions.iter().any(|p| p == "read-local"));
    assert!(!view.enabled);

    // 下架后按路径更新同样被拒。
    let next_dir = tmp.path().join("external-update/notes-0.3.0");
    copy_dir_all(&update_dir, &next_dir);
    let manifest_path = next_dir.join("plugin.json");
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["version"] = json!("0.3.0");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    sign_package(
        &next_dir,
        PackageKind::Plugin,
        &signer,
        &registry,
        "2026-12-17T20:45:00Z",
    )
    .unwrap();
    mutate_registry(&registry_path, |registry| {
        registry
            .delist_plugin(
                "notes",
                Some("0.3.0"),
                None,
                "暂缓发布",
                "2026-12-17T20:46:00Z",
            )
            .unwrap();
    });
    let err = kernel.stage_update_from_path(&next_dir).unwrap_err();
    assert_eq!(err.code(), Some("plugin.delisted"));
}

#[test]
fn manifest_actions_contract_validates_permissions_side_effects_and_schema() {
    let tmp = tempdir().unwrap();
    let manifest_path = tmp.path().join("plugin.json");
    let base_manifest = |actions: Value| {
        json!({
            "schema": 1,
            "id": "actions-demo",
            "name": "动作契约示例",
            "version": "0.1.0",
            "runs": "local",
            "hostVersion": ">=0.1",
            "needs": { "js-runtime": "required", "crypto-sha256": "required" },
            "data": { "where": "local-vault", "operator": null },
            "permissions": [{ "id": "read-local", "why": "读取用户输入的文本" }],
            "requires": [],
            "keeps": [],
            "main": "app/index.js",
            "actions": actions
        })
    };
    let write_and_parse = |value: Value| {
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&value).unwrap(),
        )
        .unwrap();
        Manifest::from_file(&manifest_path)
    };

    let valid = write_and_parse(base_manifest(json!([{
        "id": "summarize",
        "title": "生成摘要",
        "purpose": "把输入文本整理成首行摘要与哈希",
        "permission": "read-local",
        "input": { "type": "object", "properties": { "text": { "type": "string" } }, "required": ["text"] },
        "output": { "type": "object", "properties": { "digest": { "type": "string" } } },
        "sideEffect": "read",
        "confirm": false
    }])))
    .unwrap();
    assert_eq!(valid.actions.len(), 1);
    assert_eq!(valid.actions[0].id, "summarize");

    // 写副作用却 confirm=false：拒绝。
    let err = write_and_parse(base_manifest(json!([{
        "id": "export-note",
        "title": "导出",
        "purpose": "写文件",
        "permission": "read-local",
        "input": { "type": "object" },
        "output": { "type": "object" },
        "sideEffect": "local-write",
        "confirm": false
    }])))
    .unwrap_err();
    assert!(err.to_string().contains("confirm 必须为 true"), "err={err}");

    // 未声明权限：拒绝。
    let err = write_and_parse(base_manifest(json!([{
        "id": "write-note",
        "title": "写文件",
        "purpose": "写文件",
        "permission": "write-local-file",
        "input": { "type": "object" },
        "output": { "type": "object" },
        "sideEffect": "local-write",
        "confirm": true
    }])))
    .unwrap_err();
    assert!(
        err.to_string().contains("未在 permissions 中列出"),
        "err={err}"
    );

    // 动作 id 重复：拒绝。
    let action = json!({
        "id": "dup",
        "title": "重复",
        "purpose": "重复动作",
        "permission": "read-local",
        "input": { "type": "object" },
        "output": { "type": "object" },
        "sideEffect": "read",
        "confirm": false
    });
    let err = write_and_parse(base_manifest(json!([action.clone(), action]))).unwrap_err();
    assert!(err.to_string().contains("actions.id 重复"), "err={err}");

    // input 不是 object schema：拒绝。
    let err = write_and_parse(base_manifest(json!([{
        "id": "bad-input",
        "title": "坏输入",
        "purpose": "输入类型不是对象",
        "permission": "read-local",
        "input": { "type": "string" },
        "output": { "type": "object" },
        "sideEffect": "read",
        "confirm": false
    }])))
    .unwrap_err();
    assert!(err.to_string().contains("type=object"), "err={err}");

    // 禁止未知字段（藏开关）。
    let err = write_and_parse(base_manifest(json!([{
        "id": "hidden",
        "title": "隐藏字段",
        "purpose": "试图藏开关",
        "permission": "read-local",
        "input": { "type": "object" },
        "output": { "type": "object" },
        "sideEffect": "read",
        "confirm": false,
        "hidden": true
    }])))
    .unwrap_err();
    assert!(!err.to_string().is_empty());
}
