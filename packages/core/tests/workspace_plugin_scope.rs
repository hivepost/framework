mod support;

use hivepost_core::kernel::Kernel;
use hivepost_core::manifest::PermissionTier;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

fn write_plugin(sources: &Path, id: &str, manifest: &str, files: &[(&str, &str)]) {
    let root = sources.join(id);
    for (rel, content) in files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }
    fs::write(root.join("plugin.json"), manifest).unwrap();
}

fn probe_manifest(id: &str) -> String {
    format!(
        r#"{{
          "schema": 1, "id": "{id}", "name": "工作区作用域测试插件", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": {{
            "js-runtime": "required",
            "crypto-sha256": "required",
            "pick-write": "required"
          }},
          "data": {{ "where": "local-vault", "operator": null }},
          "permissions": [
            {{ "id": "read-local", "why": "读取输入" }},
            {{ "id": "write-local-file", "why": "写动作提议" }},
            {{ "id": "export-external", "why": "导出" }}
          ],
          "requires": [], "keeps": [],
          "main": "app/index.js"
        }}"#
    )
}

#[test]
fn workspace_scoped_run_strips_host_ops_redacts_facts_and_keeps_once_grants() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "scope-probe",
        &probe_manifest("scope-probe"),
        &[(
            "app/index.js",
            r#"
function run(input) {
  return {
    digest: host.sha256(input),
    propose: typeof host.proposeAction,
    write: typeof host.writeLocalFile,
    exportFn: typeof host.exportExternal
  };
}
"#,
        )],
    );
    write_plugin(
        &sources,
        "scope-proposes",
        &probe_manifest("scope-proposes"),
        &[(
            "app/index.js",
            r#"
function run(input) {
  const payload = String(input || '').replace(/^action:/, '');
  const digest = host.sha256(payload);
  const proposal = host.proposeAction(JSON.stringify({
    kind: 'write-local-file',
    intent: '合成拟写',
    target: 'notes/scope.txt',
    payloadSha256: digest
  }), payload);
  return { proposed: true, proposal: proposal };
}
"#,
        )],
    );

    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(data_dir.clone(), sources, support::desktop_profile()).unwrap();
    for id in ["scope-probe", "scope-proposes"] {
        kernel.install(id).unwrap();
        kernel.enable(id).unwrap();
        kernel.grant(id, "read-local").unwrap();
        kernel.grant(id, "write-local-file").unwrap();
    }
    // 一次性授权：工作区作用域运行不得消耗实例级 once 权限（常规 run_app 会按既有语义消耗）。
    let secret = "SCOPE_SECRET_INPUT_4c1d";
    let normal = kernel.run_app("scope-probe", secret).unwrap();
    assert_eq!(normal.output["propose"], "function");
    assert_eq!(normal.output["write"], "function");
    assert_eq!(normal.output["exportFn"], "undefined");
    kernel
        .grant_with_tier("scope-probe", "export-external", Some(PermissionTier::Once))
        .unwrap();

    let scoped = kernel
        .run_app_workspace_scoped("scope-probe", secret, "syn_user")
        .unwrap();
    let expected_digest = normal.output["digest"].clone();
    assert_eq!(scoped.output["digest"], expected_digest);
    assert_eq!(scoped.output["propose"], "undefined");
    assert_eq!(scoped.output["write"], "undefined");
    assert_eq!(scoped.output["exportFn"], "undefined");

    // 事实：常规 app.ran 落输出；工作区作用域 app.ran 只落元信息，不含输入输出。
    let state = kernel.state().unwrap();
    let scoped_fact = state
        .facts
        .iter()
        .rev()
        .find(|fact| fact.kind == "app.ran")
        .expect("应有 app.ran 事实");
    assert_eq!(scoped_fact.payload["workspaceScoped"], true);
    assert_eq!(scoped_fact.payload["outputRedacted"], true);
    assert!(scoped_fact.payload.get("output").is_none());
    assert!(scoped_fact.payload.get("hostLogs").is_none());
    let scoped_fact_text = serde_json::to_string(scoped_fact).unwrap();
    assert!(!scoped_fact_text.contains(secret));
    let probe_view = state
        .installed
        .iter()
        .find(|plugin| plugin.manifest.id == "scope-probe")
        .unwrap();
    assert_eq!(
        probe_view
            .permission_tiers
            .get("export-external")
            .map(String::as_str),
        Some("once"),
        "工作区作用域运行不得消耗实例级一次性授权"
    );
    assert!(!data_dir.join("host-outbox").exists());
    assert!(!data_dir.join("external-exports").exists());

    // 动作提议：常规运行可提议；工作区作用域运行因不注入 proposeAction 而失败且不写动作闸。
    let normal_proposal = kernel.run_app("scope-proposes", "action:合成载荷").unwrap();
    assert_eq!(normal_proposal.output["proposed"], true);
    let actions_before = kernel.list_actions().unwrap().len();
    assert_eq!(actions_before, 1);
    let scoped_proposal =
        kernel.run_app_workspace_scoped("scope-proposes", "action:合成载荷", "syn_user");
    assert!(scoped_proposal.is_err(), "工作区作用域运行不得提议全局动作");
    let actions_after = kernel.list_actions().unwrap().len();
    assert_eq!(actions_after, actions_before);
    let state_after = kernel.state().unwrap();
    assert_eq!(
        state_after
            .facts
            .iter()
            .filter(|fact| fact.kind == "action.requested")
            .count(),
        1,
        "工作区作用域运行不得追加 action.requested 事实"
    );
}
