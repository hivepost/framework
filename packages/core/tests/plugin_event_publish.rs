//! 插件自定义事件发布契约（扩展契约 v2）：清单 `publishEvents[]`、来源命名空间
//! `plugin.<插件 id>.<事件 id>`、发布者启用/策略/权限/载荷校验、宿主注入点 `host.publishEvent`、
//! 白名单扩展后的只读订阅投递与目录可用性。

mod support;

use hivepost_core::digest::content_sha256_hex;
use hivepost_core::kernel::Kernel;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

fn write_publisher(sources: &Path) {
    let root = sources.join("event-publisher");
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": "event-publisher",
        "name": "事件发布演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.1",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "运行本机应用动作并经宿主注入点发布已声明的自定义事件。" }
        ],
        "requires": [],
        "keeps": ["event-publisher"],
        "main": "app/index.js",
        "actions": [
            {
                "id": "emit",
                "title": "发布事件",
                "purpose": "发布清单声明的插件自定义事件",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "properties": {
                        "eventId": { "type": "string" },
                        "payload": { "type": "object" },
                        "rawPayload": { "type": "string" }
                    },
                    "additionalProperties": false
                },
                "output": { "type": "object" },
                "sideEffect": "local-write",
                "confirm": true,
                "binding": { "entry": "app" }
            }
        ],
        "publishEvents": [
            {
                "id": "order-created",
                "title": "订单已创建",
                "purpose": "发布订单摘要元信息",
                "permission": "read-local"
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
  var args = (req && req.input) || {};
  var eventId = String(args.eventId || 'order-created');
  var payload = args.payload && typeof args.payload === 'object' ? args.payload : {};
  var raw = typeof args.rawPayload === 'string' ? args.rawPayload : JSON.stringify(payload);
  host.publishEvent(eventId, raw);
  return { published: eventId };
}
"#,
    )
    .unwrap();
}

fn write_subscriber(sources: &Path) {
    let root = sources.join("event-subscriber");
    fs::create_dir_all(root.join("app")).unwrap();
    let manifest = json!({
        "schema": 1,
        "id": "event-subscriber",
        "name": "事件订阅演示插件",
        "version": "0.1.0",
        "runs": "local",
        "hostVersion": ">=0.1",
        "needs": { "js-runtime": "required", "crypto-sha256": "required" },
        "data": { "where": "local-vault", "operator": null },
        "permissions": [
            { "id": "read-local", "why": "只读取宿主投递的自定义事件信封并生成摘要。" }
        ],
        "requires": [],
        "keeps": ["event-subscriber"],
        "main": "app/index.js",
        "actions": [
            {
                "id": "on-order",
                "title": "订单回执",
                "purpose": "读取订单事件信封并返回摘要",
                "permission": "read-local",
                "input": {
                    "type": "object",
                    "required": ["kind", "atMs", "payload"],
                    "additionalProperties": false,
                    "properties": {
                        "kind": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "atMs": { "type": "integer", "minimum": 0 },
                        "payload": { "type": "object" }
                    }
                },
                "output": { "type": "object" },
                "sideEffect": "read",
                "confirm": false,
                "binding": { "entry": "app" }
            }
        ],
        "events": [
            {
                "id": "order-sub",
                "event": "plugin.event-publisher.order-created",
                "action": "on-order",
                "title": "订单已创建回执",
                "purpose": "插件自定义事件发布时生成回执摘要"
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
  var ev = (req && req.input) || {};
  var payload = ev.payload && typeof ev.payload === 'object' ? ev.payload : {};
  var orderId = payload.orderId ? String(payload.orderId) : '';
  return {
    handled: String(ev.kind || ''),
    orderId: orderId,
    atMs: Number(ev.atMs || 0),
    digest: host.sha256(String(ev.kind || '') + '|' + orderId)
  };
}
"#,
    )
    .unwrap();
}

#[test]
fn plugin_custom_events_publish_and_dispatch_closed_loop() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_publisher(&sources);
    write_subscriber(&sources);
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        sources.clone(),
        support::desktop_profile(),
    )
    .unwrap();
    kernel.install("event-publisher").unwrap();
    kernel.install("event-subscriber").unwrap();

    // 未启用：自定义事件与订阅都不可用。
    let catalog = kernel.event_catalog().unwrap();
    assert_eq!(catalog.published_events.len(), 1);
    let published = &catalog.published_events[0];
    assert_eq!(published.plugin_id, "event-publisher");
    assert_eq!(published.event_id, "order-created");
    assert_eq!(published.event, "plugin.event-publisher.order-created");
    assert_eq!(published.title, "订单已创建");
    assert!(!published.available);
    assert_eq!(
        published.unavailable_reason.as_deref(),
        Some("plugin-disabled")
    );
    assert_eq!(
        published.requires_permissions,
        vec!["read-local".to_string()]
    );
    let subscription = &catalog.subscriptions[0];
    assert_eq!(subscription.event, "plugin.event-publisher.order-created");
    assert_eq!(subscription.event_source, "plugin");
    assert_eq!(
        subscription.publisher_plugin_id.as_deref(),
        Some("event-publisher")
    );
    assert_eq!(
        subscription.unavailable_reason.as_deref(),
        Some("plugin-disabled")
    );

    // 启用但未授权：发布目录提示缺少权限，发布校验 fail-closed。
    kernel.enable("event-publisher").unwrap();
    let catalog = kernel.event_catalog().unwrap();
    assert_eq!(
        catalog.published_events[0].unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
    let err = kernel
        .plan_plugin_event_publish(
            "event-publisher",
            "order-created",
            &json!({ "orderId": "o-1" }),
        )
        .unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));

    kernel.grant("event-publisher", "read-local").unwrap();
    let plan = kernel
        .plan_plugin_event_publish(
            "event-publisher",
            "order-created",
            &json!({ "orderId": "o-1", "total": 42 }),
        )
        .unwrap();
    assert_eq!(plan.event, "plugin.event-publisher.order-created");
    assert_eq!(plan.title, "订单已创建");
    assert_eq!(plan.payload["orderId"], "o-1");
    assert!(plan.payload_bytes > 0);
    assert_eq!(plan.payload_sha256.len(), 64);

    // 未声明事件、未知插件、非对象/超限载荷均被拒。
    for (plugin_id, event_id, payload, code) in [
        (
            "event-publisher",
            "order-refunded",
            json!({}),
            "event.undeclared",
        ),
        (
            "missing-plugin",
            "order-created",
            json!({}),
            "event.plugin-not-found",
        ),
        (
            "event-publisher",
            "order-created",
            json!([]),
            "event.payload",
        ),
        (
            "event-publisher",
            "order-created",
            json!({ "blob": "x".repeat(9000) }),
            "event.payload",
        ),
    ] {
        let err = kernel
            .plan_plugin_event_publish(plugin_id, event_id, &payload)
            .unwrap_err();
        assert_eq!(err.code(), Some(code), "{err}");
    }

    // 订阅方启用并授权后可读投递。
    kernel.enable("event-subscriber").unwrap();
    kernel.grant("event-subscriber", "read-local").unwrap();
    let catalog = kernel.event_catalog().unwrap();
    assert!(catalog.published_events[0].available);
    assert!(catalog.subscriptions[0].available);
    assert_eq!(catalog.subscriptions[0].unavailable_reason.as_deref(), None);

    let facts_before = kernel.state().unwrap().facts.len();
    let outcomes = kernel
        .dispatch_event(
            "plugin.event-publisher.order-created",
            &json!({ "orderId": "o-9" }),
            1_000,
        )
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    let outcome = &outcomes[0];
    assert_eq!(outcome.status, "ok");
    assert_eq!(outcome.subscription_id, "order-sub");
    assert_eq!(outcome.action_id, "on-order");
    let expected = serde_json::to_vec(&json!({
        "handled": "plugin.event-publisher.order-created",
        "orderId": "o-9",
        "atMs": 1_000,
        "digest": content_sha256_hex(b"plugin.event-publisher.order-created|o-9")
    }))
    .unwrap();
    assert_eq!(
        outcome.output_sha256.as_deref(),
        Some(content_sha256_hex(&expected).as_str())
    );
    assert_eq!(
        kernel.state().unwrap().facts.len(),
        facts_before,
        "自定义事件只读投递不得写入内核事实"
    );

    // 插件自身经宿主注入点发布：返回已校验事件，载荷正文不进入序列化输出。
    let envelope = json!({
        "action": "emit",
        "input": { "eventId": "order-created", "payload": { "orderId": "o-1", "total": 42 } }
    })
    .to_string();
    let run = kernel.run_app("event-publisher", &envelope).unwrap();
    assert_eq!(run.published_events.len(), 1);
    let emitted = &run.published_events[0];
    assert_eq!(emitted.plugin_id, "event-publisher");
    assert_eq!(emitted.event_id, "order-created");
    assert_eq!(emitted.event, "plugin.event-publisher.order-created");
    assert_eq!(emitted.payload, json!({ "orderId": "o-1", "total": 42 }));
    assert_eq!(
        emitted.payload_bytes,
        serde_json::to_vec(&emitted.payload).unwrap().len() as u64
    );
    let serialized: Value = serde_json::to_value(&run).unwrap();
    assert!(serialized["publishedEvents"][0].get("payload").is_none());
    assert_eq!(
        serialized["publishedEvents"][0]["payloadSha256"],
        json!(emitted.payload_sha256)
    );
    let delivered = kernel
        .dispatch_event(&emitted.event, &emitted.payload, 2_000)
        .unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].status, "ok");

    // 宿主注入点同样执行声明/载荷校验：未声明事件、非法 JSON、非对象、超限均失败。
    for input in [
        json!({ "eventId": "other", "payload": { "x": 1 } }),
        json!({ "eventId": "order-created", "rawPayload": "{bad" }),
        json!({ "eventId": "order-created", "rawPayload": "[]" }),
        json!({ "eventId": "order-created", "payload": { "blob": "x".repeat(9000) } }),
    ] {
        let envelope = json!({ "action": "emit", "input": input }).to_string();
        let err = kernel.run_app("event-publisher", &envelope).unwrap_err();
        assert!(
            matches!(err.code(), Some("event.undeclared") | Some("event.payload")),
            "unexpected error: {err}"
        );
    }

    // 停用发布方后目录与投递 fail-closed。
    kernel.disable("event-publisher", "test").unwrap();
    let catalog = kernel.event_catalog().unwrap();
    assert_eq!(
        catalog.published_events[0].unavailable_reason.as_deref(),
        Some("plugin-disabled")
    );
    assert_eq!(
        catalog.subscriptions[0].unavailable_reason.as_deref(),
        Some("event-publisher-disabled")
    );
    let err = kernel
        .plan_plugin_event_publish("event-publisher", "order-created", &json!({}))
        .unwrap_err();
    assert_eq!(err.code(), Some("plugin.disabled"));
    assert!(kernel
        .dispatch_event(
            "plugin.event-publisher.order-created",
            &json!({ "orderId": "o-2" }),
            3_000
        )
        .unwrap()
        .is_empty());

    // 撤销发布方权限：计划校验拒绝。
    kernel.enable("event-publisher").unwrap();
    kernel.revoke("event-publisher", "read-local").unwrap();
    let err = kernel
        .plan_plugin_event_publish("event-publisher", "order-created", &json!({}))
        .unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));
}

#[test]
fn undeclared_plugin_event_subscription_is_catalogued_unavailable() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_subscriber(&sources);
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(data_dir, sources, support::desktop_profile()).unwrap();
    kernel.install("event-subscriber").unwrap();
    kernel.enable("event-subscriber").unwrap();
    kernel.grant("event-subscriber", "read-local").unwrap();

    let catalog = kernel.event_catalog().unwrap();
    assert!(catalog.published_events.is_empty());
    let subscription = &catalog.subscriptions[0];
    assert_eq!(subscription.event_source, "plugin");
    assert_eq!(
        subscription.publisher_plugin_id.as_deref(),
        Some("event-publisher")
    );
    assert!(!subscription.available);
    assert_eq!(
        subscription.unavailable_reason.as_deref(),
        Some("unknown-event")
    );
    assert!(kernel
        .dispatch_event("plugin.event-publisher.order-created", &json!({}), 1_000)
        .unwrap()
        .is_empty());
}
