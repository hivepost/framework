//! 模型无关能力面（ADR 0073 / P1-C）：清单绑定规则、能力目录可用性、待确认调用状态机、
//! 输入 schema 校验、事实审计（不记输入/输出正文）、策略与权限复核、急停联动。

mod support;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use hivepost_core::action::ActionSource;
use hivepost_core::capability::{
    CapabilityCaller, CapabilityInvocationRequest, CapabilityInvocationStatus,
};
use hivepost_core::digest::content_sha256_hex;
use hivepost_core::kernel::Kernel;
use hivepost_core::manifest::Manifest;
use hivepost_core::publisher::{Advisory, PublisherRegistry};
use serde_json::{json, Value};
use tempfile::tempdir;

fn plugin_actions() -> Value {
    json!([
        {
            "id": "echo",
            "title": "回显文本",
            "purpose": "把输入文本原样回显并给出大写形式",
            "permission": "read-local",
            "input": {
                "type": "object",
                "required": ["text"],
                "additionalProperties": false,
                "properties": {
                    "text": { "type": "string", "minLength": 1, "maxLength": 40 },
                    "shout": { "type": "boolean" }
                }
            },
            "output": { "type": "object" },
            "sideEffect": "read",
            "confirm": false,
            "binding": { "entry": "app" }
        },
        {
            "id": "net-sync",
            "title": "联网同步摘要",
            "purpose": "按动作请求同步摘要（受 network 权限约束）",
            "permission": "network",
            "input": {
                "type": "object",
                "required": ["text"],
                "additionalProperties": false,
                "properties": { "text": { "type": "string", "minLength": 1, "maxLength": 100 } }
            },
            "output": { "type": "object" },
            "sideEffect": "external",
            "confirm": true,
            "binding": { "entry": "app" }
        },
        {
            "id": "declare-only",
            "title": "仅声明动作",
            "purpose": "只声明能力契约，不绑定执行入口",
            "input": { "type": "object" },
            "output": { "type": "object" },
            "sideEffect": "read",
            "confirm": false
        }
    ])
}

fn write_capability_plugin(sources: &Path, id: &str) {
    let root = sources.join(id);
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": id,
        "name": "能力面演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.1",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "读取你输入的文本用于回显与摘要，不读取其他文件。" },
            { "id": "network", "why": "按动作请求联网同步摘要。" }
        ],
        "requires": [],
        "keeps": ["caps"],
        "main": "app/index.js",
        "actions": plugin_actions(),
    });
    fs::write(
        root.join("plugin.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("app/index.js"),
        r#"function run(input) {
  const text = String(input || '');
  let req = null;
  try { req = JSON.parse(text); } catch (e) { req = null; }
  if (req && req.action === 'echo') {
    const t = String((req.input && req.input.text) || '');
    return { echo: t, upper: t.toUpperCase(), action: 'echo' };
  }
  if (req && req.action === 'net-sync') {
    return { synced: true, chars: String((req.input && req.input.text) || '').length };
  }
  return { raw: text };
}
"#,
    )
    .unwrap();
}

fn setup(tmp: &tempfile::TempDir, sources: &Path) -> Kernel {
    Kernel::new(
        tmp.path().join("data"),
        sources.to_path_buf(),
        support::desktop_profile(),
    )
    .unwrap()
}

fn mcp_caller() -> CapabilityCaller {
    CapabilityCaller {
        user_id: "founder".to_string(),
        client: "mcp".to_string(),
        source: ActionSource::Model,
    }
}

fn call(plugin_id: &str, action_id: &str, input: Value) -> CapabilityInvocationRequest {
    CapabilityInvocationRequest {
        plugin_id: plugin_id.to_string(),
        action_id: action_id.to_string(),
        input,
        caller: mcp_caller(),
        reason: Some("测试能力调用".to_string()),
        ttl_ms: None,
    }
}

fn actions_of(kernel: &Kernel, kind: &str) -> Vec<Value> {
    kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .filter(|fact| fact.kind == kind)
        .map(|fact| fact.payload)
        .collect()
}

fn binding_manifest(actions: Value, runs: &str, main: Option<&str>, permissions: Value) -> Value {
    let mut obj = json!({
        "schema": 1,
        "id": "bind-demo",
        "name": "绑定校验演示",
        "version": "0.1.0",
        "runs": runs,
        "hostVersion": ">=0.1",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": permissions,
        "requires": [],
        "keeps": ["bind"],
        "actions": actions,
    });
    if let Some(main) = main {
        obj["main"] = json!(main);
    }
    if runs == "remote-entry" {
        obj["needs"]["network"] = json!("required");
        obj["data"] = json!({ "where": "remote-vault", "operator": "测试运营者" });
        obj["remoteEndpoint"] = json!("https://remote.example.test/api");
        if let Some(list) = obj["permissions"].as_array_mut() {
            list.push(json!({ "id": "network", "why": "远程入口需要联网到运营者服务。" }));
        }
    }
    obj
}

fn action_with_binding(binding: Value) -> Value {
    json!([{
        "id": "echo",
        "title": "回显",
        "purpose": "回显文本",
        "permission": "read-local",
        "input": { "type": "object" },
        "output": { "type": "object" },
        "sideEffect": "read",
        "confirm": false,
        "binding": binding
    }])
}

#[test]
fn manifest_binding_rules_reject_invalid_bindings() {
    let read_local = json!([{ "id": "read-local", "why": "读取输入文本。" }]);

    // 合法：本机 JS 应用绑定。
    let ok = binding_manifest(
        action_with_binding(json!({ "entry": "app" })),
        "local",
        Some("app/index.js"),
        read_local.clone(),
    );
    assert!(Manifest::from_json_str(&ok.to_string()).is_ok());

    // 未声明 main。
    let no_main = binding_manifest(
        action_with_binding(json!({ "entry": "app" })),
        "local",
        None,
        read_local.clone(),
    );
    let err = Manifest::from_json_str(&no_main.to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("绑定 app 入口要求清单声明 main"), "{err}");

    // 绑定入口只支持 app。
    let engine = binding_manifest(
        action_with_binding(json!({ "entry": "engine" })),
        "local",
        Some("app/index.js"),
        read_local.clone(),
    );
    let err = Manifest::from_json_str(&engine.to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("目前只支持 app"), "{err}");

    // 绑定 app 入口要求声明 read-local 权限。
    let no_perm = binding_manifest(
        action_with_binding(json!({ "entry": "app" })),
        "local",
        Some("app/index.js"),
        json!([{ "id": "network", "why": "联网。" }]),
    );
    let err = Manifest::from_json_str(&no_perm.to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("read-local"), "{err}");

    // 远程入口不能声明 binding。
    let remote = binding_manifest(
        action_with_binding(json!({ "entry": "app" })),
        "remote-entry",
        Some("app/index.js"),
        read_local.clone(),
    );
    let err = Manifest::from_json_str(&remote.to_string())
        .unwrap_err()
        .to_string();
    assert!(err.contains("只有本机插件"), "{err}");

    // 未知字段（deny_unknown_fields）。
    let unknown = binding_manifest(
        action_with_binding(json!({ "entry": "app", "handler": "hidden" })),
        "local",
        Some("app/index.js"),
        read_local,
    );
    assert!(Manifest::from_json_str(&unknown.to_string()).is_err());
}

#[test]
fn catalog_lists_declared_actions_with_availability_and_permission_gates() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_capability_plugin(&sources, "cap-demo");
    let mut kernel = setup(&tmp, &sources);
    kernel.install("cap-demo").unwrap();

    let catalog = kernel.capability_catalog().unwrap();
    assert_eq!(catalog.actions.len(), 3);
    let echo = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "echo")
        .unwrap();
    assert!(echo.executable);
    assert!(!echo.available);
    assert_eq!(echo.unavailable_reason.as_deref(), Some("plugin-disabled"));
    assert_eq!(echo.binding_entry.as_deref(), Some("app"));
    assert_eq!(echo.requires_permissions, vec!["read-local".to_string()]);
    assert!(echo.requires_confirmation);
    let only = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "declare-only")
        .unwrap();
    assert!(!only.executable);
    assert!(!only.available);
    assert_eq!(only.unavailable_reason.as_deref(), Some("no-binding"));
    assert!(only.binding_entry.is_none());

    // 未授权也可启用（ADR 0069），但动作按功能级缺权限展示。
    kernel.enable("cap-demo").unwrap();
    let catalog = kernel.capability_catalog().unwrap();
    let echo = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "echo")
        .unwrap();
    assert!(!echo.available);
    assert_eq!(
        echo.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
    assert_eq!(echo.missing_permissions, vec!["read-local".to_string()]);
    let net = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "net-sync")
        .unwrap();
    assert_eq!(
        net.requires_permissions,
        vec!["read-local".to_string(), "network".to_string()]
    );
    assert_eq!(
        net.missing_permissions,
        vec!["read-local".to_string(), "network".to_string()]
    );

    kernel.grant("cap-demo", "read-local").unwrap();
    let catalog = kernel.capability_catalog().unwrap();
    let echo = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "echo")
        .unwrap();
    assert!(echo.available);
    assert!(echo.unavailable_reason.is_none());
    let net = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "net-sync")
        .unwrap();
    assert!(!net.available);
    assert_eq!(net.missing_permissions, vec!["network".to_string()]);

    kernel.grant("cap-demo", "network").unwrap();
    let catalog = kernel.capability_catalog().unwrap();
    assert!(
        catalog
            .actions
            .iter()
            .find(|a| a.action_id == "net-sync")
            .unwrap()
            .available
    );

    // 撤销单项权限：插件保持启用，只降级对应动作。
    kernel.revoke("cap-demo", "read-local").unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "cap-demo")
        .unwrap();
    assert!(view.enabled);
    let catalog = kernel.capability_catalog().unwrap();
    let echo = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "echo")
        .unwrap();
    assert!(!echo.available);
    assert_eq!(
        echo.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
}

#[test]
fn request_approve_execute_records_metadata_not_content() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_capability_plugin(&sources, "cap-demo");
    let mut kernel = setup(&tmp, &sources);
    kernel.install("cap-demo").unwrap();
    kernel.grant("cap-demo", "read-local").unwrap();
    kernel.enable("cap-demo").unwrap();

    let input = json!({ "text": "hello capability", "shout": true });
    let pending = kernel
        .request_capability(call("cap-demo", "echo", input.clone()))
        .unwrap();
    assert_eq!(
        pending.status,
        CapabilityInvocationStatus::PendingConfirmation
    );
    assert!(pending.requires_confirmation);
    assert!(pending.source_untrusted);
    assert_eq!(pending.caller.source, ActionSource::Model);
    assert_eq!(pending.permission.as_deref(), Some("read-local"));
    assert_eq!(pending.side_effect, "read");
    let expected_bytes = serde_json::to_vec(&input).unwrap();
    assert_eq!(pending.input_sha256, content_sha256_hex(&expected_bytes));
    assert_eq!(pending.input_bytes, expected_bytes.len() as u64);
    assert!(pending.expires_at_ms > pending.requested_at_ms);

    // 待确认只写元信息与本地载荷，不写输入正文进事实。
    let requested = actions_of(&kernel, "capability.requested");
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["caller"]["source"], "model");
    assert_eq!(requested[0]["inputSha256"], pending.input_sha256);
    assert!(requested[0].get("input").is_none());
    let data_dir = tmp.path().join("data");
    let payload_path = data_dir
        .join("capability-payloads")
        .join(format!("{}.payload", pending.invocation_id));
    assert!(payload_path.is_file());
    assert!(fs::read_to_string(&payload_path)
        .unwrap()
        .contains("hello capability"));

    // 未批准不能执行。
    let err = kernel
        .execute_capability_invocation(&pending.invocation_id, "founder")
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.state"));

    let approved = kernel
        .decide_capability_invocation(&pending.invocation_id, true, "founder", Some("确认回显"))
        .unwrap();
    assert_eq!(approved.status, CapabilityInvocationStatus::Approved);
    assert_eq!(approved.decided_by.as_deref(), Some("founder"));
    assert_eq!(approved.decision_reason.as_deref(), Some("确认回显"));

    let result = kernel
        .execute_capability_invocation(&pending.invocation_id, "founder")
        .unwrap();
    let output = result.output.clone().unwrap();
    assert_eq!(
        output,
        json!({ "echo": "hello capability", "upper": "HELLO CAPABILITY", "action": "echo" })
    );
    let output_bytes = serde_json::to_vec(&output).unwrap();
    assert_eq!(
        result.output_sha256.as_deref(),
        Some(content_sha256_hex(&output_bytes).as_str())
    );
    assert_eq!(result.output_bytes, Some(output_bytes.len() as u64));
    assert_eq!(
        result.invocation.status,
        CapabilityInvocationStatus::Executed
    );
    assert_eq!(result.invocation.output_sha256, result.output_sha256);

    // 输入载荷清理，输出结果落本地文件；事实只记摘要不记正文。
    assert!(!payload_path.exists());
    let output_path = data_dir
        .join("capability-outputs")
        .join(format!("{}.json", pending.invocation_id));
    assert!(output_path.is_file());
    let output_fact = actions_of(&kernel, "capability.executed");
    assert_eq!(output_fact.len(), 1);
    assert_eq!(
        output_fact[0]["outputSha256"],
        result.output_sha256.clone().unwrap()
    );
    assert_eq!(output_fact[0]["outputBytes"], output_bytes.len() as u64);
    let state = kernel.state().unwrap();
    let facts_json = serde_json::to_string(&state.facts).unwrap();
    assert!(
        !facts_json.contains("hello capability"),
        "事实日志不得含输入正文"
    );
    assert!(
        !facts_json.contains("HELLO CAPABILITY"),
        "事实日志不得含输出正文"
    );
    let app_ran = state
        .facts
        .iter()
        .find(|f| f.kind == "app.ran" && f.payload["pluginId"] == "cap-demo")
        .expect("能力调用应有 app.ran 事实");
    assert_eq!(app_ran.payload["capabilityRun"], true);
    assert!(
        app_ran.payload.get("output").is_none(),
        "能力调用的 app.ran 不得记输出"
    );
    assert!(app_ran.payload.get("hostLogs").is_none());

    // 批准后执行是单次的；详情可读输出、已清理输入。
    let err = kernel
        .execute_capability_invocation(&pending.invocation_id, "founder")
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.state"));
    let detail = kernel
        .capability_invocation_detail(&pending.invocation_id)
        .unwrap();
    assert_eq!(
        detail.invocation.status,
        CapabilityInvocationStatus::Executed
    );
    assert!(detail.input.is_none());
    assert_eq!(detail.output, Some(output.clone()));
    assert_eq!(
        kernel
            .read_capability_output(&pending.invocation_id)
            .unwrap(),
        Some(output)
    );
}

#[test]
fn invalid_input_and_unavailable_actions_are_rejected() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_capability_plugin(&sources, "cap-demo");
    let mut kernel = setup(&tmp, &sources);
    kernel.install("cap-demo").unwrap();
    kernel.grant("cap-demo", "read-local").unwrap();
    kernel.enable("cap-demo").unwrap();

    // 缺必填字段 / 超长 / 未声明字段 / 非对象。
    let err = kernel
        .request_capability(call("cap-demo", "echo", json!({})))
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.input-invalid"));
    assert!(err.to_string().contains("缺少必填字段 text"), "{err}");
    let err = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "x".repeat(41) })))
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.input-invalid"));
    assert!(err.to_string().contains("maxLength"), "{err}");
    let err = kernel
        .request_capability(call(
            "cap-demo",
            "echo",
            json!({ "text": "ok", "extra": 1 }),
        ))
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.input-invalid"));
    assert!(err.to_string().contains("未声明字段 extra"), "{err}");
    let err = kernel
        .request_capability(call("cap-demo", "echo", json!("just-a-string")))
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.input-invalid"));
    assert!(err.to_string().contains("期望类型 object"), "{err}");
    // 输入超过 64 KiB 上限。
    let err = kernel
        .request_capability(call(
            "cap-demo",
            "echo",
            json!({ "text": "x".repeat(70 * 1024) }),
        ))
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.input-too-large"));

    // 未声明动作 / 仅声明未绑定。
    let err = kernel
        .request_capability(call("cap-demo", "no-such", json!({})))
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.not-found"));
    let err = kernel
        .request_capability(call("cap-demo", "declare-only", json!({})))
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.not-executable"));
    let err = kernel
        .request_capability(call("missing-plugin", "echo", json!({ "text": "x" })))
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.not-found"));

    // 缺权限：如实报 permission.required 并带权限用途。
    kernel.revoke("cap-demo", "read-local").unwrap();
    let err = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "ok" })))
        .unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));
    assert!(err.to_string().contains("read-local"), "{err}");
    kernel.grant("cap-demo", "read-local").unwrap();

    // 插件停用：plugin.disabled。
    kernel.disable("cap-demo", "user").unwrap();
    let err = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "ok" })))
        .unwrap_err();
    assert_eq!(err.code(), Some("plugin.disabled"));
    kernel.enable("cap-demo").unwrap();

    // 急停冻结期间拒绝新请求。
    kernel.freeze_actions("founder", "测试急停").unwrap();
    let err = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "ok" })))
        .unwrap_err();
    assert_eq!(err.code(), Some("action.gate-frozen"));
    kernel.resume_actions("founder").unwrap();
    let ok = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "ok" })))
        .unwrap();
    assert_eq!(ok.status, CapabilityInvocationStatus::PendingConfirmation);
}

#[test]
fn deny_expiry_freeze_and_recheck_flows() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_capability_plugin(&sources, "cap-demo");
    let mut kernel = setup(&tmp, &sources);
    kernel.install("cap-demo").unwrap();
    kernel.grant("cap-demo", "read-local").unwrap();
    kernel
        .grant_with_tier(
            "cap-demo",
            "network",
            Some(hivepost_core::manifest::PermissionTier::Once),
        )
        .unwrap();
    kernel.enable("cap-demo").unwrap();
    let data_dir = tmp.path().join("data");

    // 拒绝：清理载荷、不可再批准或执行。
    let denied = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "no" })))
        .unwrap();
    let decided = kernel
        .decide_capability_invocation(&denied.invocation_id, false, "founder", Some("不需要"))
        .unwrap();
    assert_eq!(decided.status, CapabilityInvocationStatus::Denied);
    assert_eq!(decided.decision_reason.as_deref(), Some("不需要"));
    assert!(!data_dir
        .join("capability-payloads")
        .join(format!("{}.payload", denied.invocation_id))
        .exists());
    let err = kernel
        .decide_capability_invocation(&denied.invocation_id, true, "founder", None)
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.state"));
    let err = kernel
        .execute_capability_invocation(&denied.invocation_id, "founder")
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.state"));

    // 过期：批准时报 capability.expired 并记 denied(expired)。
    let mut expired_req = call("cap-demo", "echo", json!({ "text": "late" }));
    expired_req.ttl_ms = Some(1);
    let expired = kernel.request_capability(expired_req).unwrap();
    thread::sleep(Duration::from_millis(15));
    let err = kernel
        .decide_capability_invocation(&expired.invocation_id, true, "founder", None)
        .unwrap_err();
    assert_eq!(err.code(), Some("capability.expired"));
    let expired_view = kernel
        .capability_invocation(&expired.invocation_id)
        .unwrap();
    assert_eq!(expired_view.status, CapabilityInvocationStatus::Denied);
    assert_eq!(expired_view.decision_reason.as_deref(), Some("expired"));

    // 急停：待确认与已批准未执行的调用全部作废（gate-frozen），载荷销毁。
    let pending = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "pending" })))
        .unwrap();
    let approved = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "approved" })))
        .unwrap();
    kernel
        .decide_capability_invocation(&approved.invocation_id, true, "founder", None)
        .unwrap();
    kernel.freeze_actions("founder", "测试急停").unwrap();
    for id in [&pending.invocation_id, &approved.invocation_id] {
        let view = kernel.capability_invocation(id).unwrap();
        assert_eq!(view.status, CapabilityInvocationStatus::Denied);
        assert_eq!(view.decision_reason.as_deref(), Some("gate-frozen"));
        assert!(!data_dir
            .join("capability-payloads")
            .join(format!("{id}.payload"))
            .exists());
    }
    kernel.resume_actions("founder").unwrap();

    // 批准后权限被撤销：执行复核拒绝并记 capability.failed。
    let revoked = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "revoked" })))
        .unwrap();
    kernel
        .decide_capability_invocation(&revoked.invocation_id, true, "founder", None)
        .unwrap();
    kernel.revoke("cap-demo", "read-local").unwrap();
    let err = kernel
        .execute_capability_invocation(&revoked.invocation_id, "founder")
        .unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));
    let revoked_view = kernel
        .capability_invocation(&revoked.invocation_id)
        .unwrap();
    assert_eq!(revoked_view.status, CapabilityInvocationStatus::Failed);
    assert_eq!(revoked_view.failure.as_deref(), Some("permission.required"));
    assert!(!data_dir
        .join("capability-payloads")
        .join(format!("{}.payload", revoked.invocation_id))
        .exists());
    kernel.grant("cap-demo", "read-local").unwrap();

    // 批准后插件被停用：执行复核拒绝。
    let disabled = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "disabled" })))
        .unwrap();
    kernel
        .decide_capability_invocation(&disabled.invocation_id, true, "founder", None)
        .unwrap();
    kernel.disable("cap-demo", "user").unwrap();
    let err = kernel
        .execute_capability_invocation(&disabled.invocation_id, "founder")
        .unwrap_err();
    assert_eq!(err.code(), Some("plugin.disabled"));
    let disabled_view = kernel
        .capability_invocation(&disabled.invocation_id)
        .unwrap();
    assert_eq!(disabled_view.status, CapabilityInvocationStatus::Failed);
    assert_eq!(disabled_view.failure.as_deref(), Some("plugin.disabled"));
    kernel.enable("cap-demo").unwrap();

    // 「仅这一次」权限：成功执行后消耗，下一次调用需要重新授权。
    let once = kernel
        .request_capability(call("cap-demo", "net-sync", json!({ "text": "sync me" })))
        .unwrap();
    kernel
        .decide_capability_invocation(&once.invocation_id, true, "founder", None)
        .unwrap();
    let result = kernel
        .execute_capability_invocation(&once.invocation_id, "founder")
        .unwrap();
    assert_eq!(
        result.output.unwrap(),
        json!({ "synced": true, "chars": 7 })
    );
    let err = kernel
        .request_capability(call("cap-demo", "net-sync", json!({ "text": "again" })))
        .unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));
    assert!(err.to_string().contains("network"), "{err}");
}

#[test]
fn registry_delist_and_advisory_block_catalog_and_request() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_capability_plugin(&sources, "cap-demo");
    let mut kernel = setup(&tmp, &sources);
    kernel.install("cap-demo").unwrap();
    kernel.grant("cap-demo", "read-local").unwrap();
    kernel.enable("cap-demo").unwrap();

    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/publisher-registry.json");
    let reg_delist = tmp.path().join("registry-delist.json");
    fs::copy(&fixture, &reg_delist).unwrap();
    let mut registry = PublisherRegistry::load(&reg_delist).unwrap().unwrap();
    registry
        .delist_plugin(
            "cap-demo",
            Some("0.1.0"),
            None,
            "测试下架",
            "2026-12-17T22:40:00Z",
        )
        .unwrap();
    registry.save(&reg_delist).unwrap();
    let mut kernel = kernel.with_publisher_registry_file(&reg_delist).unwrap();

    let catalog = kernel.capability_catalog().unwrap();
    let echo = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "echo")
        .unwrap();
    assert!(!echo.available);
    assert_eq!(echo.unavailable_reason.as_deref(), Some("plugin-delisted"));
    let err = kernel
        .request_capability(call("cap-demo", "echo", json!({ "text": "blocked" })))
        .unwrap_err();
    assert_eq!(err.code(), Some("plugin.delisted"));

    // critical 安全公告同样阻断并标记。
    let reg_advisory = tmp.path().join("registry-advisory.json");
    fs::copy(&fixture, &reg_advisory).unwrap();
    let mut registry = PublisherRegistry::load(&reg_advisory).unwrap().unwrap();
    registry
        .add_advisory(Advisory {
            id: "cap-demo".to_string(),
            version: Some("0.1.0".to_string()),
            artifact_sha256: None,
            severity: "critical".to_string(),
            title: "严重公告".to_string(),
            message: "禁止使用该版本".to_string(),
            at: "2026-12-17T22:41:00Z".to_string(),
            url: None,
        })
        .unwrap();
    registry.save(&reg_advisory).unwrap();
    let mut kernel2 = kernel.with_publisher_registry_file(&reg_advisory).unwrap();
    let catalog = kernel2.capability_catalog().unwrap();
    let echo = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "echo")
        .unwrap();
    assert_eq!(echo.unavailable_reason.as_deref(), Some("advisory-blocked"));
    let err = kernel2
        .request_capability(call("cap-demo", "echo", json!({ "text": "blocked" })))
        .unwrap_err();
    assert_eq!(err.code(), Some("advisory.blocked"));
    kernel = kernel2;

    // warn 公告只展示不阻断。
    let reg_warn = tmp.path().join("registry-warn.json");
    fs::copy(&fixture, &reg_warn).unwrap();
    let mut registry = PublisherRegistry::load(&reg_warn).unwrap().unwrap();
    registry
        .add_advisory(Advisory {
            id: "cap-demo".to_string(),
            version: Some("0.1.0".to_string()),
            artifact_sha256: None,
            severity: "warn".to_string(),
            title: "警告公告".to_string(),
            message: "仅提示，不阻断调用".to_string(),
            at: "2026-12-17T22:42:00Z".to_string(),
            url: None,
        })
        .unwrap();
    registry.save(&reg_warn).unwrap();
    let mut kernel3 = kernel.with_publisher_registry_file(&reg_warn).unwrap();
    let catalog = kernel3.capability_catalog().unwrap();
    let echo = catalog
        .actions
        .iter()
        .find(|a| a.action_id == "echo")
        .unwrap();
    assert!(echo.available, "warn 公告不应阻断能力动作");
    let pending = kernel3
        .request_capability(call("cap-demo", "echo", json!({ "text": "allowed" })))
        .unwrap();
    assert_eq!(
        pending.status,
        CapabilityInvocationStatus::PendingConfirmation
    );
    let state = kernel3.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "cap-demo")
        .unwrap();
    assert!(view.advisories.iter().any(|a| a.title == "警告公告"));
}
