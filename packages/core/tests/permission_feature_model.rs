//! 权限模型第二步（ADR 0069）：权限是功能级门控，启用与授权解耦。
//! - 撤销 / 拒绝单项权限不再停用插件；插件保持启用、标记 degraded 与缺失权限；
//! - 缺权只影响依赖该权限的功能（应用 / 引擎入口需要 read-local；远程入口需要全部声明权限）；
//! - 后台任务只收尾依赖被撤销权限的授权与活动 run；其它任务不受影响；
//! - `PluginView.features` 给出 panel / engine / app 的 requires / missing / denied / unavailableReason。

mod support;
use std::fs;
use std::path::Path;

use hivepost_core::jobs::BackgroundRunStatus;
use hivepost_core::kernel::{HostProfile, Kernel};
use hivepost_core::manifest::PermissionTier;
use serde_json::Value;
use tempfile::tempdir;

fn write_plugin(sources: &Path, id: &str, manifest: &str, files: &[(&str, &str)]) {
    let root = sources.join(id);
    fs::create_dir_all(&root).unwrap();
    for (rel, content) in files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }
    fs::write(root.join("plugin.json"), manifest).unwrap();
}

fn feature<'a>(
    view: &'a hivepost_core::kernel::PluginView,
    id: &str,
) -> &'a hivepost_core::kernel::FeatureGateView {
    view.features
        .iter()
        .find(|feature| feature.id == id)
        .unwrap_or_else(|| panic!("缺少功能门控：{id}"))
}

fn app_plugin_manifest(id: &str, name: &str, permissions: &[(&str, &str)]) -> String {
    let perms: Vec<String> = permissions
        .iter()
        .map(|(perm, why)| format!(r#"{{ "id": "{perm}", "why": "{why}" }}"#))
        .collect();
    let needs = if permissions
        .iter()
        .any(|(perm, _)| *perm == "write-local-file")
    {
        r#""js-runtime": "required", "crypto-sha256": "required", "pick-write": "required""#
    } else {
        r#""js-runtime": "required", "crypto-sha256": "required""#
    };
    format!(
        r#"{{
          "schema": 1, "id": "{id}", "name": "{name}", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": {{ {needs} }},
          "data": {{ "where": "local-vault", "operator": null }},
          "permissions": [{}],
          "requires": [], "keeps": [],
          "main": "app/index.js"
        }}"#,
        perms.join(",")
    )
}

#[test]
fn revoking_one_permission_keeps_enabled_and_degrades_only_its_feature() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "feature-demo",
        &app_plugin_manifest(
            "feature-demo",
            "功能级演示",
            &[
                ("read-local", "读取你输入的文本"),
                ("write-local-file", "把摘要写回你选择的本机文件"),
            ],
        ),
        &[(
            "app/index.js",
            r#"
function run(input) {
  return { ok: true, hasWrite: typeof host.writeLocalFile };
}
"#,
        )],
    );
    let mut kernel =
        Kernel::new(tmp.path().join("data"), sources, support::desktop_profile()).unwrap();
    kernel.install("feature-demo").unwrap();

    // 缺权可启用（降级），不再被 blocked-permissions 挡住。
    kernel.enable("feature-demo").unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(view.enabled);
    assert_eq!(view.status, "enabled");
    assert!(view.degraded);
    assert_eq!(
        view.missing_permissions,
        vec!["read-local".to_string(), "write-local-file".to_string()]
    );
    let app = feature(view, "app");
    assert_eq!(app.requires, vec!["read-local".to_string()]);
    assert_eq!(app.missing, vec!["read-local".to_string()]);
    assert_eq!(
        app.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
    // JSON 形状：camelCase 字段稳定，供工作台 / 产品壳直接读取。
    let json = serde_json::to_value(&view.features).unwrap();
    assert_eq!(json[0]["id"], "app");
    assert_eq!(json[0]["unavailableReason"], "missing-permissions");
    assert!(json[0].get("denied").is_some());
    let view_json = serde_json::to_value(view).unwrap();
    assert_eq!(view_json["degraded"], Value::Bool(true));
    assert_eq!(view_json["status"], "enabled");
    assert_eq!(view_json["missingPermissions"][0], "read-local");

    let err = kernel.run_app("feature-demo", "hello").unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));
    assert!(err.to_string().contains("read-local"));
    assert!(err.to_string().contains("读取你输入的文本"));

    // 只授予 read-local：应用入口恢复，写本机文件功能仍缺（宿主不注入对应能力）。
    kernel.grant("feature-demo", "read-local").unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(view.enabled);
    assert!(view.degraded);
    assert_eq!(
        view.missing_permissions,
        vec!["write-local-file".to_string()]
    );
    let app = feature(view, "app");
    assert!(app.unavailable_reason.is_none());
    let result = kernel.run_app("feature-demo", "hello").unwrap();
    assert_eq!(result.output["ok"], true);
    assert_eq!(result.output["hasWrite"], "undefined");

    // 授予 write-local-file 后完整能力恢复。
    kernel.grant("feature-demo", "write-local-file").unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(!view.degraded);
    assert!(feature(view, "app").unavailable_reason.is_none());
    let result = kernel.run_app("feature-demo", "hello").unwrap();
    assert_eq!(result.output["hasWrite"], "function");

    // 撤销 write-local-file：插件保持启用，应用仍可运行，只缺写文件功能。
    kernel.revoke("feature-demo", "write-local-file").unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(view.enabled);
    assert_eq!(view.status, "enabled");
    assert!(view.degraded);
    assert_eq!(
        view.missing_permissions,
        vec!["write-local-file".to_string()]
    );
    assert!(feature(view, "app").unavailable_reason.is_none());
    assert!(!state
        .facts
        .iter()
        .any(|f| f.kind == "plugin.disabled" && f.payload["reason"] == "permission-revoked"));
    let result = kernel.run_app("feature-demo", "hello").unwrap();
    assert_eq!(result.output["hasWrite"], "undefined");

    // 撤销 read-local：只影响依赖它的应用入口（permission.required），插件仍是启用状态。
    kernel.revoke("feature-demo", "read-local").unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(view.enabled);
    assert!(view.degraded);
    let app = feature(view, "app");
    assert_eq!(
        app.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
    assert_eq!(app.missing, vec!["read-local".to_string()]);
    let facts_before = state.facts.len();
    let err = kernel.run_app("feature-demo", "hello").unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));
    assert_eq!(kernel.state().unwrap().facts.len(), facts_before);

    // 用户主动停用才回到 plugin.disabled；功能门控原因变为 plugin-disabled。
    kernel.disable("feature-demo", "user").unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert_eq!(view.status, "disabled");
    assert!(!view.degraded);
    assert_eq!(
        feature(view, "app").unavailable_reason.as_deref(),
        Some("plugin-disabled")
    );
    let err = kernel.run_app("feature-demo", "hello").unwrap_err();
    assert_eq!(err.code(), Some("plugin.disabled"));
    assert!(err.to_string().contains("尚未启用"));
}

#[test]
fn denied_permission_keeps_enabled_and_feature_reports_denied() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "deny-demo",
        &app_plugin_manifest(
            "deny-demo",
            "拒绝演示",
            &[("read-local", "读取你输入的文本")],
        ),
        &[(
            "app/index.js",
            "function run(input) { return { length: input.length }; }\n",
        )],
    );
    let mut kernel =
        Kernel::new(tmp.path().join("data"), sources, support::desktop_profile()).unwrap();
    kernel.install("deny-demo").unwrap();
    kernel.enable("deny-demo").unwrap();

    // 已启用状态下拒绝 read-local：插件保持启用，功能级记录 denied。
    kernel.deny("deny-demo", "read-local").unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(view.enabled);
    assert!(view.degraded);
    assert_eq!(view.denied_permissions, vec!["read-local".to_string()]);
    let app = feature(view, "app");
    assert_eq!(app.denied, vec!["read-local".to_string()]);
    assert_eq!(
        app.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );

    let facts_before = state.facts.len();
    let err = kernel.run_app("deny-demo", "hello").unwrap_err();
    assert_eq!(err.code(), Some("permission.denied"));
    assert!(err.to_string().contains("不能主动再问"));
    assert_eq!(kernel.state().unwrap().facts.len(), facts_before);

    match kernel.request_permission("deny-demo", "read-local", "plugin") {
        Err(e) if e.code() == Some("permission.denied") => {}
        other => panic!("被拒后插件主动再问应返回 permission.denied：{other:?}"),
    }
    assert_eq!(kernel.state().unwrap().facts.len(), facts_before);

    // 用户重新发起并授权后退出降级。
    kernel
        .request_permission("deny-demo", "read-local", "user")
        .unwrap();
    kernel.grant("deny-demo", "read-local").unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(view.denied_permissions.is_empty());
    assert!(!view.degraded);
    assert!(feature(view, "app").unavailable_reason.is_none());
    kernel.run_app("deny-demo", "hello").unwrap();
}

#[test]
fn panel_and_engine_feature_gates_match_runtime_enforcement() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let sources = support::fixture_sources();
    let mut kernel = Kernel::new(data_dir, sources, support::desktop_profile()).unwrap();

    // 本机面板插件 archive：缺权但仍可打开面板（面板走沙箱 iframe，无宿主写能力注入）。
    kernel.install("sample").unwrap();
    kernel.enable("sample").unwrap();
    let state = kernel.state().unwrap();
    let archive = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "sample")
        .unwrap();
    assert!(archive.degraded);
    let panel = feature(archive, "panel");
    assert!(panel.requires.is_empty());
    assert!(panel.unavailable_reason.is_none());
    assert!(kernel.open_panel("sample").unwrap().html.contains("示例"));

    // WASM 引擎插件 sample-engine：入口需要 read-local；缺权时 permission.required，授予后可用。
    kernel.install("sample-engine").unwrap();
    kernel.enable("sample-engine").unwrap();
    let state = kernel.state().unwrap();
    let verify = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "sample-engine")
        .unwrap();
    let engine = feature(verify, "engine");
    assert_eq!(engine.requires, vec!["read-local".to_string()]);
    assert_eq!(engine.missing, vec!["read-local".to_string()]);
    assert_eq!(
        engine.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
    let err = kernel
        .run_engine("sample-engine", "a.txt", "hello")
        .unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));
    assert!(err.to_string().contains("read-local"));

    kernel.grant("sample-engine", "read-local").unwrap();
    let state = kernel.state().unwrap();
    let verify = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "sample-engine")
        .unwrap();
    assert!(!verify.degraded);
    assert!(feature(verify, "engine").unavailable_reason.is_none());
    assert!(
        kernel
            .run_engine("sample-engine", "a.txt", "hello")
            .unwrap()
            .verified
    );
}

#[test]
fn remote_entry_features_require_all_declared_permissions_once() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "remote-demo",
        r#"{
          "schema": 1, "id": "remote-demo", "name": "远程演示", "version": "0.1.0",
          "runs": "remote-entry", "hostVersion": ">=0.1",
          "needs": { "js-runtime": "required", "network": "required" },
          "data": { "where": "remote-vault", "operator": "远程运营者" },
          "remoteEndpoint": "https://remote.example.test/api",
          "permissions": [
            { "id": "read-local", "why": "读取你选择的输入" },
            { "id": "network", "why": "连接远程服务" }
          ],
          "requires": [], "keeps": [],
          "main": "app/index.js"
        }"#,
        &[(
            "app/index.js",
            "function run(input) { return { ok: true, length: input.length }; }\n",
        )],
    );
    let mut kernel =
        Kernel::new(tmp.path().join("data"), sources, support::desktop_profile()).unwrap();
    kernel.install("remote-demo").unwrap();
    kernel.enable("remote-demo").unwrap();

    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(view.enabled);
    assert!(view.degraded);
    let app = feature(view, "app");
    assert_eq!(
        app.requires,
        vec!["read-local".to_string(), "network".to_string()]
    );
    assert_eq!(app.requires.len(), 2);
    assert_eq!(app.missing.len(), 2);
    assert_eq!(
        app.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
    let err = kernel.run_app("remote-demo", "hello").unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));

    // 远程入口没有默认档：两个权限都必须显式授予「仅这一次」。
    kernel
        .grant_with_tier("remote-demo", "read-local", Some(PermissionTier::Once))
        .unwrap();
    let state = kernel.state().unwrap();
    assert_eq!(
        feature(&state.installed[0], "app")
            .unavailable_reason
            .as_deref(),
        Some("missing-permissions")
    );
    kernel
        .grant_with_tier("remote-demo", "network", Some(PermissionTier::Once))
        .unwrap();
    let state = kernel.state().unwrap();
    let view = &state.installed[0];
    assert!(!view.degraded);
    assert!(feature(view, "app").unavailable_reason.is_none());
    assert!(kernel.run_app("remote-demo", "hello").unwrap().output["ok"] == true);
}

#[test]
fn revoking_permission_scopes_background_job_invalidation() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "two-jobs",
        r#"{
          "schema": 1, "id": "two-jobs", "name": "双任务插件", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": { "background-jobs": "required", "network": "required" },
          "data": { "where": "local-vault", "operator": null },
          "permissions": [
            { "id": "read-local", "why": "整理本机资料" },
            { "id": "network", "why": "同步到远端服务" }
          ],
          "requires": [], "keeps": [],
          "backgroundJobs": [
            {
              "id": "index", "title": "整理索引", "purpose": "把资料整理成索引",
              "permission": "read-local", "maxRuntimeMs": 5000, "maxRunsPerHour": 3, "maxOutputBytes": 1024
            },
            {
              "id": "push", "title": "推送远端", "purpose": "把索引同步到远端",
              "permission": "network", "maxRuntimeMs": 5000, "maxRunsPerHour": 3, "maxOutputBytes": 1024
            }
          ]
        }"#,
        &[],
    );
    let host = HostProfile::new("后台任务测试宿主", "0.1.0", &["background-jobs", "network"]);
    let mut kernel = Kernel::new(tmp.path().join("data"), sources, host).unwrap();
    kernel.install("two-jobs").unwrap();
    kernel.grant("two-jobs", "read-local").unwrap();
    kernel.grant("two-jobs", "network").unwrap();
    kernel.enable("two-jobs").unwrap();
    kernel
        .grant_background_job("two-jobs", "index", "founder", None, None)
        .unwrap();
    kernel
        .grant_background_job("two-jobs", "push", "founder", None, None)
        .unwrap();
    let run_index = kernel
        .start_background_job_run("two-jobs", "index")
        .unwrap();
    let run_push = kernel.start_background_job_run("two-jobs", "push").unwrap();

    // 撤销 read-local：只收尾 index 任务（活动 run 失败 + 任务授权撤销），push 不受影响。
    kernel.revoke("two-jobs", "read-local").unwrap();
    let index_view = kernel.background_job_view("two-jobs", "index").unwrap();
    assert!(index_view.active_run_id.is_none());
    let last = index_view.last_run.unwrap();
    assert_eq!(last.run_id, run_index.run_id);
    assert_eq!(last.status, BackgroundRunStatus::Failed);
    assert_eq!(last.error.as_deref(), Some("permission.revoked"));
    let index_auth = index_view.authorization.unwrap();
    assert!(!index_auth.active);
    assert_eq!(
        index_auth.revoked_reason.as_deref(),
        Some("permission-revoked")
    );

    let push_view = kernel.background_job_view("two-jobs", "push").unwrap();
    assert_eq!(
        push_view.active_run_id.as_deref(),
        Some(run_push.run_id.as_str())
    );
    assert!(push_view.authorization.as_ref().unwrap().active);

    let state = kernel.state().unwrap();
    let plugin = &state.installed[0];
    assert!(plugin.enabled);
    assert!(plugin.degraded);
    assert_eq!(plugin.missing_permissions, vec!["read-local".to_string()]);

    // push 仍可正常完成；随后撤销 network 才影响 push。
    kernel
        .finish_background_job_run("two-jobs", "push", &run_push.run_id, 16)
        .unwrap();
    kernel.revoke("two-jobs", "network").unwrap();
    let push_view = kernel.background_job_view("two-jobs", "push").unwrap();
    assert!(!push_view.authorization.as_ref().unwrap().active);
    assert_eq!(
        push_view
            .authorization
            .as_ref()
            .unwrap()
            .revoked_reason
            .as_deref(),
        Some("permission-revoked")
    );
    let state = kernel.state().unwrap();
    let plugin = &state.installed[0];
    assert!(plugin.enabled);
    assert!(plugin.degraded);
}
