//! 状态生命周期（初始化 / 版本升级对齐 / 修复重建）：
//! - 首次对齐写 `host.state.aligned`（幂等，重复打开不追加事实）；
//! - 旧数据升级时补齐新增默认插件（验签走已配置信任根），用户数据与旧插件不动；
//! - 数据状态版本高于程序版本时拒绝打开（降级保护）；
//! - `check_state` 列出问题，`repair_state` 只自动清孤儿暂存，不碰用户数据。

mod support;
use hivepost_core::event_log::EventLog;
use hivepost_core::kernel::{HostProfile, Kernel};
use hivepost_core::publisher::PublisherRegistry;
use hivepost_core::state_lifecycle::{STATE_ALIGNED_FACT, STATE_REPAIRED_FACT, STATE_VERSION};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;

fn seed_sources() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

fn seed_registry() -> PublisherRegistry {
    PublisherRegistry::load(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/publisher-registry.json"),
    )
    .unwrap()
    .expect("种子发布者注册表存在")
}

fn facts_of(kernel: &Kernel, kind: &str) -> Vec<Value> {
    kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .filter(|f| f.kind == kind)
        .map(|f| f.payload)
        .collect()
}

#[test]
fn fresh_start_aligns_once_and_reopen_is_noop() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let host = HostProfile::new("测试宿主", "0.1.0", &["js-runtime"]);
    let mut kernel = Kernel::new(data_dir.clone(), seed_sources(), host.clone()).unwrap();

    // 打开后尚未对齐：自检提示 needs-align 并列出步骤，不写对齐事实。
    let before = kernel.check_state();
    assert_eq!(before.status, "needs-align");
    assert_eq!(before.data_version, None);
    assert_eq!(before.state_version, STATE_VERSION);
    assert_eq!(
        before.alignment_steps,
        vec!["record-state-version".to_string()]
    );
    assert!(facts_of(&kernel, STATE_ALIGNED_FACT).is_empty());

    let steps = kernel.align_state().unwrap();
    assert_eq!(steps, vec!["record-state-version".to_string()]);
    let after = kernel.check_state();
    assert_eq!(after.status, "ok");
    assert_eq!(after.data_version, Some(STATE_VERSION));
    assert!(after.alignment_steps.is_empty());
    assert!(after.issues.is_empty());

    let aligned = facts_of(&kernel, STATE_ALIGNED_FACT);
    assert_eq!(aligned.len(), 1);
    assert_eq!(aligned[0]["fromVersion"], 0);
    assert_eq!(aligned[0]["toVersion"], STATE_VERSION);
    assert_eq!(aligned[0]["fresh"], true);
    let fact_count = kernel.state().unwrap().facts.len();
    drop(kernel);

    // 再次打开并尝试对齐：已是最新，不再追加任何事实。
    let mut reopened = Kernel::new(data_dir, seed_sources(), host).unwrap();
    assert!(reopened.align_state().unwrap().is_empty());
    assert_eq!(reopened.state().unwrap().facts.len(), fact_count);
    assert_eq!(facts_of(&reopened, STATE_ALIGNED_FACT).len(), 1);
    assert_eq!(reopened.check_state().status, "ok");
}

#[test]
fn legacy_data_reconciles_new_default_plugins_with_verification() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    // 旧版本数据：已引导过旧默认插件表（只有 layout-editor / fact-log），没有状态版本标记。
    {
        let mut log = EventLog::open(&data_dir).unwrap();
        log.append(
            "host.defaults.bootstrapped",
            "host",
            json!({
                "defaultPlugins": ["layout-editor", "fact-log"],
                "installed": ["layout-editor", "fact-log"],
                "enabled": ["layout-editor", "fact-log"],
                "skipped": []
            }),
        )
        .unwrap();
    }
    // 新版本宿主默认插件新增 notes（带 read-local 权限：安装可验签通过；ADR 0069 起缺权也可启用，降级运行）。
    let host =
        support::desktop_profile().with_default_plugins(&["layout-editor", "fact-log", "notes"]);
    let kernel = Kernel::new(data_dir.clone(), seed_sources(), host.clone())
        .unwrap()
        .with_publisher_registry(seed_registry());
    let pending = kernel.check_state();
    assert_eq!(pending.status, "needs-align");
    assert_eq!(
        pending.alignment_steps,
        vec![
            "reconcile-default-plugins".to_string(),
            "record-state-version".to_string()
        ]
    );

    let mut kernel = kernel;
    let steps = kernel.align_state().unwrap();
    assert_eq!(
        steps,
        vec![
            "reconcile-default-plugins".to_string(),
            "record-state-version".to_string()
        ]
    );
    let reconciled = facts_of(&kernel, "host.defaults.reconciled");
    assert_eq!(reconciled.len(), 1);
    assert_eq!(reconciled[0]["added"], json!(["notes"]));
    assert_eq!(reconciled[0]["installed"], json!(["notes"]));
    assert_eq!(reconciled[0]["enabled"], json!(["notes"]));
    assert!(reconciled[0]["skipped"].as_array().unwrap().is_empty());
    // 升级补齐不代替用户同意：默认插件被启用但没有自动授予任何权限（降级）。
    let aligned_state = kernel.state().unwrap();
    let notes_view = aligned_state
        .installed
        .iter()
        .find(|p| p.manifest.id == "notes")
        .unwrap();
    assert!(notes_view.enabled);
    assert!(notes_view.degraded);
    assert!(notes_view.granted_permissions.is_empty());
    assert!(!aligned_state
        .facts
        .iter()
        .any(|f| { f.kind == "permission.granted" && f.payload["pluginId"] == "notes" }));
    // 新默认插件走信任根验签安装。
    let install_facts = facts_of(&kernel, "plugin.installed");
    let notes_install = install_facts
        .iter()
        .find(|payload| payload["manifest"]["id"] == "notes")
        .expect("notes 安装事实");
    assert_eq!(notes_install["signature"]["conclusion"], "verified");
    // 旧默认插件不会被无故重新安装（合成旧数据里它们并未真正安装）。
    assert!(kernel
        .state()
        .unwrap()
        .installed
        .iter()
        .all(|p| p.manifest.id != "layout-editor" && p.manifest.id != "fact-log"));
    let fact_count = kernel.state().unwrap().facts.len();
    drop(kernel);

    // 再次打开：marker 已是最新，不再重复补齐或追加事实。
    let mut reopened = Kernel::new(data_dir, seed_sources(), host)
        .unwrap()
        .with_publisher_registry(seed_registry());
    assert!(reopened.align_state().unwrap().is_empty());
    assert_eq!(reopened.state().unwrap().facts.len(), fact_count);
    assert_eq!(facts_of(&reopened, "host.defaults.reconciled").len(), 1);
}

#[test]
fn future_state_version_refuses_to_open() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    {
        let mut log = EventLog::open(&data_dir).unwrap();
        log.append(
            STATE_ALIGNED_FACT,
            "host",
            json!({
                "fromVersion": 1,
                "toVersion": STATE_VERSION + 1,
                "fresh": false,
                "steps": ["future-step"]
            }),
        )
        .unwrap();
    }
    let err = Kernel::new(data_dir, seed_sources(), support::desktop_profile())
        .err()
        .expect("降级打开应被拒绝");
    assert_eq!(err.code(), Some("state.newer-than-program"));
    assert!(err.to_string().contains("高于当前程序支持"));
}

#[test]
fn check_and_repair_state_handles_orphans_and_tamper_without_touching_user_data() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();
    kernel.align_state().unwrap();
    kernel.install("notes").unwrap();

    // 孤儿暂存目录（可自动修）、未记录插件目录（需人工）、安装文件被改动（需人工）。
    fs::create_dir_all(data_dir.join("plugins-pending/ghost")).unwrap();
    fs::write(data_dir.join("plugins-pending/ghost/residue.txt"), "x").unwrap();
    fs::create_dir_all(data_dir.join("plugins/ghost-plugin")).unwrap();
    fs::write(data_dir.join("plugins/ghost-plugin/note.txt"), "keep me").unwrap();
    let installed_js = data_dir.join("plugins/notes/app/index.js");
    let mut js = fs::read_to_string(&installed_js).unwrap();
    js.push_str("\n// tampered\n");
    fs::write(&installed_js, js).unwrap();

    let report = kernel.check_state();
    assert_eq!(report.status, "issues");
    let codes: Vec<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&"orphan-pending-dir"));
    assert!(codes.contains(&"orphan-plugin-dir"));
    assert!(codes.contains(&"installed-files-mismatch"));
    let pending_issue = report
        .issues
        .iter()
        .find(|i| i.code == "orphan-pending-dir")
        .unwrap();
    assert!(pending_issue.repairable);
    assert_eq!(pending_issue.target.as_deref(), Some("ghost"));
    assert!(report
        .issues
        .iter()
        .filter(|i| i.code != "orphan-pending-dir")
        .all(|i| !i.repairable));

    // dry-run：只列出可自动修复项，不动文件。
    let dry = kernel.repair_state(false).unwrap();
    assert!(!dry.applied);
    assert_eq!(dry.actions, vec!["清理孤儿暂存目录：ghost".to_string()]);
    assert_eq!(dry.skipped.len(), 2);
    assert!(data_dir.join("plugins-pending/ghost").exists());

    // 执行修复：只清孤儿暂存并写审计事实；用户数据与未记录插件目录不动。
    let applied = kernel.repair_state(true).unwrap();
    assert!(applied.applied);
    assert_eq!(applied.actions.len(), 1);
    assert!(!data_dir.join("plugins-pending/ghost").exists());
    assert_eq!(
        fs::read_to_string(data_dir.join("plugins/ghost-plugin/note.txt")).unwrap(),
        "keep me"
    );
    assert!(fs::read_to_string(&installed_js)
        .unwrap()
        .contains("// tampered"));
    let repaired = facts_of(&kernel, STATE_REPAIRED_FACT);
    assert_eq!(repaired.len(), 1);
    assert_eq!(repaired[0]["actions"].as_array().unwrap().len(), 1);
    assert_eq!(repaired[0]["remaining"].as_array().unwrap().len(), 2);

    // 再次自检：只剩需人工处理的两项；再次修复是幂等的（无新动作、不再追加事实）。
    let after = kernel.check_state();
    assert_eq!(after.issues.len(), 2);
    let again = kernel.repair_state(true).unwrap();
    assert!(again.actions.is_empty());
    assert_eq!(facts_of(&kernel, STATE_REPAIRED_FACT).len(), 1);
}
