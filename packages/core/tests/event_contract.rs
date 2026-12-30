//! 事件订阅契约（扩展契约 v2）：清单 events[] 校验、事件目录可用性/权限门控、
//! 只读事件投递（不写内核事实、输出只记摘要）与跨进程只读投影构造。

mod support;

use hivepost_core::digest::content_sha256_hex;
use hivepost_core::kernel::Kernel;
use serde_json::json;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

fn write_event_plugin(sources: &Path, id: &str) {
    let root = sources.join(id);
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": id,
        "name": "事件演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.1",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "事件订阅动作：只读取宿主投递的事件信封并生成摘要。" }
        ],
        "requires": [],
        "keeps": ["event-demo"],
        "main": "app/index.js",
        "actions": [
            {
                "id": "on-task",
                "title": "任务回执",
                "purpose": "读取任务事件信封并返回摘要",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "required": ["kind", "atMs", "payload"],
                    "additionalProperties": false,
                    "properties": {
                        "kind": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "atMs": { "type": "integer", "minimum": 0 },
                        "payload": { "type": "object" }
                    }
                },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false,
                "binding": { "entry": "app" }
            },
            {
                "id": "bad-input",
                "title": "坏输入动作",
                "purpose": "输入 schema 不接收事件信封，用于验证投递失败记录",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "required": ["expectedField"],
                    "additionalProperties": false,
                    "properties": { "expectedField": { "type": "string" } }
                },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false,
                "binding": { "entry": "app" }
            }
        ],
        "events": [
            {
                "id": "task-ok",
                "event": "task.succeeded",
                "action": "on-task",
                "title": "任务成功回执",
                "purpose": "任务成功事件生成回执"
            },
            {
                "id": "task-bad",
                "event": "task.succeeded",
                "action": "bad-input",
                "title": "坏输入订阅",
                "purpose": "验证输入 schema 不通过时的失败投递"
            }
        ]
    });
    fs::write(
        root.join("plugin.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("app/index.js"),
        r#"function run(input) {
  var req = {};
  try { req = JSON.parse(String(input || '{}')); } catch (e) { req = {}; }
  if (req && req.action === 'on-task') {
    var ev = (req && req.input) || {};
    var payload = ev.payload && typeof ev.payload === 'object' ? ev.payload : {};
    var taskId = payload.taskId ? String(payload.taskId) : '';
    return {
      handled: String(ev.kind || ''),
      taskId: taskId,
      atMs: Number(ev.atMs || 0),
      digest: host.sha256(String(ev.kind || '') + '|' + taskId)
    };
  }
  return { raw: String(input || '') };
}
"#,
    )
    .unwrap();
}

#[test]
fn event_catalog_gates_permissions_and_dispatch_is_read_only() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_event_plugin(&sources, "event-demo");
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        sources.clone(),
        support::desktop_profile(),
    )
    .unwrap();
    kernel.install("event-demo").unwrap();

    // 未启用：订阅不可用，原因为 plugin-disabled。
    let catalog = kernel.event_catalog().unwrap();
    assert_eq!(catalog.subscriptions.len(), 2);
    assert!(catalog.subscriptions.iter().all(
        |item| !item.available && item.unavailable_reason.as_deref() == Some("plugin-disabled")
    ));

    kernel.enable("event-demo").unwrap();
    let catalog = kernel.event_catalog().unwrap();
    let ok = catalog
        .subscriptions
        .iter()
        .find(|item| item.subscription_id == "task-ok")
        .unwrap();
    assert!(ok.executable);
    assert!(!ok.available);
    assert_eq!(
        ok.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
    assert_eq!(ok.requires_permissions, vec!["read-local".to_string()]);
    assert_eq!(ok.missing_permissions, vec!["read-local".to_string()]);
    assert_eq!(ok.event, "task.succeeded");
    assert_eq!(ok.action_id, "on-task");

    // 未授权：不投递（fail-closed）。
    assert!(kernel
        .dispatch_event("task.succeeded", &json!({ "taskId": "x" }), 100)
        .unwrap()
        .is_empty());

    kernel.grant("event-demo", "read-local").unwrap();
    let catalog = kernel.event_catalog().unwrap();
    assert!(catalog.subscriptions.iter().all(|item| item.available));
    let facts_before = kernel.state().unwrap().facts.len();

    let outcomes = kernel
        .dispatch_event(
            "task.succeeded",
            &json!({ "taskId": "notifications.compact", "durationMs": 12 }),
            1_000,
        )
        .unwrap();
    assert_eq!(outcomes.len(), 2);
    let bad = outcomes
        .iter()
        .find(|item| item.subscription_id == "task-bad")
        .unwrap();
    assert_eq!(bad.status, "failed");
    assert_eq!(bad.error_code.as_deref(), Some("event.input-invalid"));
    let ok = outcomes
        .iter()
        .find(|item| item.subscription_id == "task-ok")
        .unwrap();
    assert_eq!(ok.status, "ok");
    assert_eq!(ok.event, "task.succeeded");
    assert_eq!(ok.action_id, "on-task");
    let expected = serde_json::to_vec(&json!({
        "handled": "task.succeeded",
        "taskId": "notifications.compact",
        "atMs": 1_000,
        "digest": content_sha256_hex(b"task.succeeded|notifications.compact")
    }))
    .unwrap();
    let expected_sha = content_sha256_hex(&expected);
    assert_eq!(ok.output_sha256.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(ok.output_bytes, Some(expected.len() as u64));

    // 只读事件投递不追加任何内核事实（app.ran / permission.used 均不落）。
    assert_eq!(
        kernel.state().unwrap().facts.len(),
        facts_before,
        "事件投递不应写入内核事实"
    );
    assert!(kernel
        .dispatch_event("task.failed", &json!({ "taskId": "x" }), 2_000)
        .unwrap()
        .is_empty());

    // 停用后不再投递；重新启用后恢复。
    kernel.disable("event-demo", "test").unwrap();
    assert!(kernel
        .dispatch_event("task.succeeded", &json!({ "taskId": "x" }), 3_000)
        .unwrap()
        .is_empty());
    kernel.enable("event-demo").unwrap();

    // 跨进程只读投影：打开不追加宿主能力声明，投递同样不写任何事实。
    let facts_path = data_dir.join("facts.jsonl");
    let facts_bytes = fs::read(&facts_path).unwrap();
    let mut reader = Kernel::open_read_only(
        data_dir.clone(),
        sources.clone(),
        support::desktop_profile(),
    )
    .unwrap();
    let out = reader
        .dispatch_event("task.succeeded", &json!({ "taskId": "y" }), 4_000)
        .unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(
        fs::read(&facts_path).unwrap(),
        facts_bytes,
        "只读投影打开与事件投递不得改写事实日志"
    );
    // 未授权订阅在只读投影里同样按目录状态判断：撤销 read-local 后不投递。
    let mut live = kernel;
    live.revoke("event-demo", "read-local").unwrap();
    let mut reader2 = Kernel::open_read_only(
        data_dir.clone(),
        sources.clone(),
        support::desktop_profile(),
    )
    .unwrap();
    let out = reader2
        .dispatch_event("task.succeeded", &json!({ "taskId": "z" }), 5_000)
        .unwrap();
    assert!(out.is_empty());
}
