mod support;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use hivepost_core::action::{ActionRequest, ActionSource, ActionStatus, ActorContext};
use hivepost_core::kernel::Kernel;
use hivepost_core::manifest::PermissionTier;
use hivepost_core::KernelError;
use tempfile::tempdir;

fn write_plugin(sources: &Path, id: &str, manifest: &str) {
    let root = sources.join(id);
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("plugin.json"), manifest).unwrap();
}

fn gate_plugin(sources: &Path, id: &str, permissions: &[(&str, &str)]) {
    let permissions_json = permissions
        .iter()
        .map(|(id, why)| format!(r#"{{"id":"{id}","why":"{why}"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let manifest = format!(
        r#"{{
          "schema": 1, "id": "{id}", "name": "动作闸演示插件", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": {{ "js-runtime": "required" }},
          "data": {{ "where": "local-vault", "operator": null }},
          "permissions": [{permissions_json}],
          "requires": [], "keeps": []
        }}"#
    );
    write_plugin(sources, id, &manifest);
}

fn actor(
    user: &str,
    run: &str,
    plugin: &str,
    source: ActionSource,
    chain: &[&str],
) -> ActorContext {
    ActorContext {
        user_id: user.to_string(),
        agent_run_id: run.to_string(),
        plugin_id: plugin.to_string(),
        source,
        delegation_chain: chain.iter().map(|item| item.to_string()).collect(),
    }
}

fn request(
    plugin: &str,
    kind: &str,
    intent: &str,
    target: &str,
    ttl_ms: Option<u64>,
) -> ActionRequest {
    ActionRequest {
        actor: actor(
            "founder",
            "run-1",
            plugin,
            ActionSource::Model,
            &["founder", "run-1"],
        ),
        plugin_id: plugin.to_string(),
        kind: kind.to_string(),
        intent: intent.to_string(),
        target: target.to_string(),
        payload_sha256: None,
        ttl_ms,
    }
}

fn kinds_of(kernel: &Kernel, kind: &str) -> Vec<serde_json::Value> {
    kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .filter(|fact| fact.kind == kind)
        .map(|fact| fact.payload)
        .collect()
}

fn setup_kernel(tmp: &tempfile::TempDir, sources: &Path) -> Kernel {
    Kernel::new(
        tmp.path().join("data"),
        sources.to_path_buf(),
        support::desktop_profile(),
    )
    .unwrap()
}

#[test]
fn action_requires_confirmation_is_single_use_and_audit_facts_carry_actor_chain() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    gate_plugin(
        &sources,
        "gate-demo",
        &[
            ("read-local", "读取输入内容"),
            ("write-local-file", "把结果写到本机目录"),
            ("network", "把结果发到远端服务"),
        ],
    );
    let mut kernel = setup_kernel(&tmp, &sources);
    kernel.install("gate-demo").unwrap();
    kernel.grant("gate-demo", "read-local").unwrap();
    kernel.grant("gate-demo", "write-local-file").unwrap();
    kernel
        .grant_with_tier("gate-demo", "network", Some(PermissionTier::Once))
        .unwrap();
    kernel.enable("gate-demo").unwrap();

    let digest = "a".repeat(64);
    let mut req = request(
        "gate-demo",
        "write-local-file",
        "把会议纪要写入下载目录",
        "notes/meeting.md",
        None,
    );
    req.payload_sha256 = Some(digest.clone());
    let pending = kernel.request_action(req).unwrap();
    assert_eq!(pending.status, ActionStatus::PendingConfirmation);
    assert!(pending.requires_confirmation);
    assert!(pending.source_untrusted, "模型输出属于不可信输入");
    assert_eq!(pending.permission, "write-local-file");
    assert_eq!(pending.consequence, "写入本机文件：notes/meeting.md");
    assert_eq!(pending.payload_sha256.as_deref(), Some(digest.as_str()));
    assert!(pending.expires_at_ms >= pending.requested_at_ms + 120_000);
    assert!(pending.action_id.starts_with("act-"));

    let requested = kinds_of(&kernel, "action.requested");
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["actor"]["source"], "model");
    assert_eq!(requested[0]["actor"]["delegationChain"][0], "founder");
    assert_eq!(requested[0]["actor"]["delegationChain"][1], "run-1");
    assert_eq!(requested[0]["payloadSha256"], digest);
    assert!(requested[0].get("content").is_none(), "载荷正文不得进事实");
    let req_fact = kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .find(|fact| fact.kind == "action.requested")
        .unwrap();
    assert_eq!(req_fact.actor, "agent:run-1");

    // 未批准前不能执行。
    let err = kernel
        .complete_action(&pending.action_id, true, None)
        .unwrap_err();
    assert_eq!(err.code(), Some("action.state"));

    let approved = kernel
        .decide_action(&pending.action_id, true, "founder", Some("确认写入"))
        .unwrap();
    assert_eq!(approved.status, ActionStatus::Approved);
    assert_eq!(approved.decided_by.as_deref(), Some("founder"));
    assert_eq!(approved.decision_reason.as_deref(), Some("确认写入"));

    let executed = kernel
        .complete_action(&pending.action_id, true, None)
        .unwrap();
    assert_eq!(executed.status, ActionStatus::Executed);

    // 批准是单次的：不能执行第二次。
    let err = kernel
        .complete_action(&pending.action_id, true, None)
        .unwrap_err();
    assert_eq!(err.code(), Some("action.state"));

    let reversed = kernel
        .reverse_action(&pending.action_id, "founder", "用户撤销写入")
        .unwrap();
    assert_eq!(reversed.status, ActionStatus::Reversed);
    assert_eq!(reversed.reversal_reason.as_deref(), Some("用户撤销写入"));
    let err = kernel
        .reverse_action(&pending.action_id, "founder", "重复撤销")
        .unwrap_err();
    assert_eq!(err.code(), Some("action.state"));

    // 「仅这一次」权限在动作成功执行后消耗，下一次要重新确认/授权。
    let net = kernel
        .request_action(request(
            "gate-demo",
            "network",
            "把摘要发到远端",
            "https://api.example.test/v1",
            None,
        ))
        .unwrap();
    assert_eq!(net.status, ActionStatus::PendingConfirmation);
    assert_eq!(net.tier, "once");
    kernel
        .decide_action(&net.action_id, true, "founder", None)
        .unwrap();
    let net_done = kernel.complete_action(&net.action_id, true, None).unwrap();
    assert_eq!(net_done.status, ActionStatus::Executed);
    let consumed = kinds_of(&kernel, "permission.consumed");
    assert!(consumed.iter().any(|payload| {
        payload["permission"] == "network"
            && payload["action"] == "action.execute"
            && payload["actionId"] == net.action_id.as_str()
    }));
    let err = kernel
        .request_action(request(
            "gate-demo",
            "network",
            "再发一次",
            "https://api.example.test/v2",
            None,
        ))
        .unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));

    let all = kernel.list_actions().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].status, ActionStatus::Reversed);
    assert_eq!(all[1].status, ActionStatus::Executed);
    let status = kernel.action_gate_status().unwrap();
    assert!(!status.frozen);
    assert_eq!(status.total, 2);
    assert_eq!(status.reversed, 1);
    assert_eq!(status.executed, 1);
}

#[test]
fn denied_and_invalid_requests_do_not_bypass_gate() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    gate_plugin(
        &sources,
        "gate-demo",
        &[
            ("read-local", "读取输入"),
            ("write-local-file", "写本机文件"),
        ],
    );
    let mut kernel = setup_kernel(&tmp, &sources);
    kernel.install("gate-demo").unwrap();

    // 未启用插件不能提议动作。
    let err = kernel
        .request_action(request("gate-demo", "read-local", "读输入", "input", None))
        .unwrap_err();
    assert_eq!(err.code(), Some("action.plugin-disabled"));

    kernel.grant("gate-demo", "read-local").unwrap();
    kernel.grant("gate-demo", "write-local-file").unwrap();
    kernel.enable("gate-demo").unwrap();

    // 未声明的动作类型（不在六条范围里）与未声明权限都不能放行。
    let err = kernel
        .request_action(request(
            "gate-demo",
            "send-email",
            "发邮件",
            "someone@example.test",
            None,
        ))
        .unwrap_err();
    assert!(err.to_string().contains("未知动作类型"));

    // 校验：空意图、换行注入、坏摘要、坏 TTL、委派链不一致、pluginId 不一致、联网地址非法。
    let mut bad = request("gate-demo", "read-local", "  ", "input", None);
    assert!(kernel.request_action(bad.clone()).is_err());
    bad = request("gate-demo", "read-local", "读取\n伪造后果", "input", None);
    assert!(kernel
        .request_action(bad)
        .unwrap_err()
        .to_string()
        .contains("控制字符"));
    let mut bad_digest = request("gate-demo", "read-local", "读输入", "input", None);
    bad_digest.payload_sha256 = Some("xyz".into());
    assert!(kernel.request_action(bad_digest).is_err());
    assert!(kernel
        .request_action(request(
            "gate-demo",
            "read-local",
            "读输入",
            "input",
            Some(0)
        ))
        .is_err());
    let mut bad_actor = request("gate-demo", "read-local", "读输入", "input", None);
    bad_actor.actor.delegation_chain = vec!["founder".into(), "other-run".into()];
    assert!(kernel
        .request_action(bad_actor)
        .unwrap_err()
        .to_string()
        .contains("delegationChain"));
    let mut bad_plugin = request("gate-demo", "read-local", "读输入", "input", None);
    bad_plugin.actor.plugin_id = "other".into();
    assert!(kernel.request_action(bad_plugin).is_err());
    let err = kernel
        .request_action(request(
            "gate-demo",
            "network",
            "联网",
            "https://api.example.test/v1",
            None,
        ))
        .unwrap_err();
    assert!(err.to_string().contains("未声明权限"));

    // 用户拒绝这一次动作：违反意图的请求不会进入执行态，且事实记录原因。
    let pending = kernel
        .request_action(request(
            "gate-demo",
            "write-local-file",
            "写一份备份",
            "backup.txt",
            None,
        ))
        .unwrap();
    let denied = kernel
        .decide_action(&pending.action_id, false, "founder", Some("不需要这份备份"))
        .unwrap();
    assert_eq!(denied.status, ActionStatus::Denied);
    assert_eq!(denied.decision_reason.as_deref(), Some("不需要这份备份"));
    let err = kernel
        .complete_action(&pending.action_id, true, None)
        .unwrap_err();
    assert_eq!(err.code(), Some("action.state"));
    let denied_facts = kinds_of(&kernel, "action.denied");
    assert_eq!(denied_facts.len(), 1);
    assert_eq!(denied_facts[0]["reason"], "不需要这份备份");
    assert_eq!(denied_facts[0]["by"], "founder");
}

#[test]
fn freeze_cancels_active_actions_and_blocks_new_requests() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    gate_plugin(
        &sources,
        "gate-demo",
        &[("read-local", "读取输入"), ("network", "把数据发到远端")],
    );
    let mut kernel = setup_kernel(&tmp, &sources);
    kernel.install("gate-demo").unwrap();
    kernel.grant("gate-demo", "read-local").unwrap();
    kernel
        .grant_with_tier("gate-demo", "network", Some(PermissionTier::Once))
        .unwrap();
    kernel.enable("gate-demo").unwrap();

    let pending = kernel
        .request_action(request(
            "gate-demo",
            "read-local",
            "读第一条",
            "memory/1",
            None,
        ))
        .unwrap();
    let approved = kernel
        .request_action(request(
            "gate-demo",
            "read-local",
            "读第二条",
            "memory/2",
            None,
        ))
        .unwrap();
    kernel
        .decide_action(&approved.action_id, true, "founder", None)
        .unwrap();

    let frozen = kernel.freeze_actions("founder", "怀疑代理失控").unwrap();
    assert!(frozen.frozen);
    assert_eq!(frozen.pending_confirmation, 0);
    assert_eq!(frozen.approved, 0);
    assert_eq!(frozen.denied, 2);
    for item in kernel.list_actions().unwrap() {
        assert_eq!(item.status, ActionStatus::Denied);
        assert_eq!(item.decision_reason.as_deref(), Some("gate-frozen"));
    }
    let frozen_payload = kinds_of(&kernel, "action.gate.frozen");
    assert_eq!(frozen_payload.len(), 1);
    assert_eq!(frozen_payload[0]["reason"], "怀疑代理失控");
    assert_eq!(frozen_payload[0]["cancelled"].as_array().unwrap().len(), 2);

    // 急停后不能批准/执行旧动作，也不能提议新动作。
    let err = kernel
        .decide_action(&pending.action_id, true, "founder", None)
        .unwrap_err();
    assert_eq!(err.code(), Some("action.gate-frozen"));
    let err = kernel
        .complete_action(&approved.action_id, true, None)
        .unwrap_err();
    assert_eq!(err.code(), Some("action.gate-frozen"));
    let err = kernel
        .request_action(request(
            "gate-demo",
            "read-local",
            "急停中提议",
            "memory/3",
            None,
        ))
        .unwrap_err();
    assert_eq!(err.code(), Some("action.gate-frozen"));

    let resumed = kernel.resume_actions("founder").unwrap();
    assert!(!resumed.frozen);
    let fresh = kernel
        .request_action(request(
            "gate-demo",
            "read-local",
            "恢复后读一条",
            "memory/3",
            None,
        ))
        .unwrap();
    assert_eq!(fresh.status, ActionStatus::PendingConfirmation);
}

#[test]
fn expired_requests_and_revoked_permissions_cannot_execute() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    gate_plugin(
        &sources,
        "gate-demo",
        &[
            ("read-local", "读取输入"),
            ("write-local-file", "写本机文件"),
        ],
    );
    let mut kernel = setup_kernel(&tmp, &sources);
    kernel.install("gate-demo").unwrap();
    kernel.grant("gate-demo", "read-local").unwrap();
    kernel.grant("gate-demo", "write-local-file").unwrap();
    kernel.enable("gate-demo").unwrap();

    // 请求过期：批准被拒并留下 expired 拒绝事实。
    let stale = kernel
        .request_action(request(
            "gate-demo",
            "read-local",
            "很快过期",
            "memory/stale",
            Some(20),
        ))
        .unwrap();
    // 留足系统时钟粒度与调度抖动余量（Windows 计时器粒度可达 ~15.6ms）。
    thread::sleep(Duration::from_millis(80));
    let err = kernel
        .decide_action(&stale.action_id, true, "founder", None)
        .unwrap_err();
    assert_eq!(err.code(), Some("action.expired"));
    let view = kernel
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|item| item.action_id == stale.action_id)
        .unwrap();
    assert_eq!(view.status, ActionStatus::Denied);
    assert_eq!(view.decision_reason.as_deref(), Some("expired"));

    // 批准后过期：执行被拒并留下 failed(expired)。
    let approved = kernel
        .request_action(request(
            "gate-demo",
            "read-local",
            "批准后过期",
            "memory/expiring",
            Some(60),
        ))
        .unwrap();
    kernel
        .decide_action(&approved.action_id, true, "founder", None)
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    let err = kernel
        .complete_action(&approved.action_id, true, None)
        .unwrap_err();
    assert_eq!(err.code(), Some("action.expired"));

    // 批准后权限被撤销：执行前复核失败，动作落 failed(permission.revoked)，不消耗额度。
    let revoked = kernel
        .request_action(request(
            "gate-demo",
            "write-local-file",
            "写文件",
            "out/note.txt",
            None,
        ))
        .unwrap();
    kernel
        .decide_action(&revoked.action_id, true, "founder", None)
        .unwrap();
    kernel.revoke("gate-demo", "write-local-file").unwrap();
    let failed = kernel
        .complete_action(&revoked.action_id, true, None)
        .unwrap();
    assert_eq!(failed.status, ActionStatus::Failed);
    assert_eq!(failed.failure.as_deref(), Some("permission.revoked"));
    assert!(kinds_of(&kernel, "action.executed").is_empty());
    assert!(kinds_of(&kernel, "permission.consumed").is_empty());
    assert!(matches!(
        kernel
            .complete_action(&revoked.action_id, true, None)
            .unwrap_err(),
        KernelError::Coded {
            code: "action.state",
            ..
        }
    ));
}
