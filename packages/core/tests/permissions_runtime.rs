mod support;
use hivepost_core::kernel::Kernel;
use hivepost_core::manifest::PermissionTier;
use hivepost_core::KernelError;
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

#[test]
fn six_scope_host_injections_enforce_permissions_and_record_used() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "all-scopes",
        r#"{
          "schema": 1, "id": "all-scopes", "name": "全范围插件", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": {
            "js-runtime": "required",
            "crypto-sha256": "required",
            "pick-write": "required",
            "network": "required"
          },
          "data": { "where": "product-db", "operator": "测试运营者" },
          "permissions": [
            { "id": "read-local", "why": "读取你输入的内容" },
            { "id": "write-local-file", "why": "把备份写回本机位置" },
            { "id": "write-public-ledger", "why": "写入跨产品公账" },
            { "id": "export-external", "why": "导出到本机以外的位置" },
            { "id": "network", "why": "把结果发送到远端服务" },
            { "id": "device-hardware", "why": "调用摄像头做采集" }
          ],
          "requires": [], "keeps": [],
          "main": "app/index.js"
        }"#,
        &[(
            "app/index.js",
            r#"
function run(input) {
  host.writeLocalFile('out/note.txt', 'local:' + input);
  host.appendPublicLedger('ledger:' + host.sha256(input));
  host.exportExternal('sink.txt', 'external:' + input);
  host.networkRequest('https://api.example.test/v1', 'payload:' + input);
  host.useHardware('camera');
  return { ok: true, input: input };
}
"#,
        )],
    );

    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(data_dir.clone(), sources, support::desktop_profile()).unwrap();
    kernel.install("all-scopes").unwrap();
    // ADR 0069：缺权不再阻止启用（降级运行）；未授权时应用功能被 read-local 门控。
    kernel.enable("all-scopes").unwrap();
    let view = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "all-scopes")
        .unwrap();
    assert!(view.enabled);
    assert!(view.degraded);
    let app_feature = view.features.iter().find(|f| f.id == "app").unwrap();
    assert_eq!(
        app_feature.unavailable_reason.as_deref(),
        Some("missing-permissions")
    );
    let err = kernel.run_app("all-scopes", "hello").unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));

    kernel.grant("all-scopes", "read-local").unwrap();
    kernel.grant("all-scopes", "write-local-file").unwrap();
    kernel.grant("all-scopes", "write-public-ledger").unwrap();
    kernel.grant("all-scopes", "device-hardware").unwrap();
    kernel.grant("all-scopes", "export-external").unwrap();
    kernel.grant("all-scopes", "network").unwrap();

    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "all-scopes")
        .unwrap();
    assert_eq!(view.permission_tiers["read-local"], "permanent");
    assert_eq!(view.permission_tiers["export-external"], "once");
    assert_eq!(view.permission_tiers["network"], "once");
    assert!(!view.degraded);
    kernel.enable("all-scopes").unwrap();

    let result = kernel.run_app("all-scopes", "hello").unwrap();
    assert_eq!(result.output["ok"], true);

    assert_eq!(
        fs::read_to_string(data_dir.join("host-outbox/all-scopes/out/note.txt")).unwrap(),
        "local:hello"
    );
    let ledger = fs::read_to_string(data_dir.join("public-ledger/ledger.jsonl")).unwrap();
    assert!(
        ledger.contains("ledger:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    assert!(ledger.contains("测试运营者"));
    assert_eq!(
        fs::read_to_string(data_dir.join("external-exports/all-scopes/sink.txt")).unwrap(),
        "external:hello"
    );

    let state = kernel.state().unwrap();
    for scope in [
        "read-local",
        "write-local-file",
        "write-public-ledger",
        "export-external",
        "network",
        "device-hardware",
    ] {
        assert!(
            state
                .facts
                .iter()
                .any(|f| f.kind == "permission.used" && f.payload["permission"] == scope),
            "missing permission.used for {scope}"
        );
    }
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.used"
            && f.payload["permission"] == "network"
            && f.payload["target"] == "https://api.example.test/v1"
            && f.payload["tier"] == "once"
    }));
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.used"
            && f.payload["permission"] == "write-local-file"
            && f.payload["file"] == "host-outbox/all-scopes/out/note.txt"
    }));
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.used"
            && f.payload["permission"] == "device-hardware"
            && f.payload["target"] == "camera"
    }));
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.consumed"
            && f.payload["permission"] == "network"
            && f.payload["action"] == "app.run"
    }));
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.consumed" && f.payload["permission"] == "export-external"
    }));

    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "all-scopes")
        .unwrap();
    assert!(view.enabled);
    assert_eq!(
        view.missing_permissions,
        vec!["export-external".to_string(), "network".to_string()]
    );

    // 一次性授权已消耗：宿主不再注入对应注入点，插件再调用会失败。
    let err = kernel.run_app("all-scopes", "again").unwrap_err();
    assert!(matches!(err, KernelError::NotAllowed(_)));
}

#[test]
fn once_tier_is_consumed_per_operation_not_per_host_call() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "twice-net",
        r#"{
          "schema": 1, "id": "twice-net", "name": "两次联网插件", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": { "js-runtime": "required", "network": "required" },
          "data": { "where": "local-vault", "operator": null },
          "permissions": [
            { "id": "read-local", "why": "读取输入" },
            { "id": "network", "why": "把数据发到远端" }
          ],
          "requires": [], "keeps": [],
          "main": "app/index.js"
        }"#,
        &[(
            "app/index.js",
            r#"
function run(input) {
  const a = host.networkRequest('https://one.example.test/a', input);
  const b = host.networkRequest('https://two.example.test/b', input);
  return { a: a, b: b };
}
"#,
        )],
    );
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(data_dir, sources, support::desktop_profile()).unwrap();
    kernel.install("twice-net").unwrap();
    kernel.grant("twice-net", "read-local").unwrap();
    kernel
        .grant_with_tier("twice-net", "network", Some(PermissionTier::Once))
        .unwrap();
    kernel.enable("twice-net").unwrap();

    kernel.run_app("twice-net", "hello").unwrap();
    let state = kernel.state().unwrap();
    let net_used = state
        .facts
        .iter()
        .filter(|f| f.kind == "permission.used" && f.payload["permission"] == "network")
        .count();
    assert_eq!(net_used, 2, "一次操作内两次底层调用都应记录");
    let consumed = state
        .facts
        .iter()
        .filter(|f| f.kind == "permission.consumed" && f.payload["permission"] == "network")
        .count();
    assert_eq!(consumed, 1, "仅这一次按用户发起的操作消耗一次");
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "twice-net")
        .unwrap();
    assert_eq!(view.missing_permissions, vec!["network".to_string()]);
    assert_eq!(view.permission_tiers["read-local"], "permanent");
    assert!(!view.permission_tiers.contains_key("network"));
}

#[test]
fn denial_blocks_plugin_reask_and_tier_rules() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "perm-lite",
        r#"{
          "schema": 1, "id": "perm-lite", "name": "权限演示", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": { "js-runtime": "required" },
          "data": { "where": "local-vault", "operator": null },
          "permissions": [
            { "id": "read-local", "why": "读取输入" },
            { "id": "network", "why": "联网" },
            { "id": "write-public-ledger", "why": "写公账" }
          ],
          "requires": [], "keeps": [],
          "main": "app/index.js"
        }"#,
        &[("app/index.js", "function run() { return { ok: true }; }")],
    );
    write_plugin(
        &sources,
        "remote-demo",
        r#"{
          "schema": 1, "id": "remote-demo", "name": "远程演示", "version": "0.1.0",
          "runs": "remote-entry", "hostVersion": ">=0.1",
          "needs": { "js-runtime": "required", "network": "required" },
          "data": { "where": "remote-vault", "operator": "远程运营者" },
          "permissions": [
            { "id": "read-local", "why": "读取输入" },
            { "id": "network", "why": "连接远程服务" }
          ],
          "requires": [], "keeps": [],
          "remoteEndpoint": "https://remote.example.test/api",
          "main": "app/index.js"
        }"#,
        &[("app/index.js", "function run() { return { ok: true }; }")],
    );
    let mut kernel =
        Kernel::new(tmp.path().join("data"), sources, support::desktop_profile()).unwrap();
    kernel.install("perm-lite").unwrap();

    let prompt = kernel
        .request_permission("perm-lite", "network", "plugin")
        .unwrap();
    assert!(!prompt.granted);
    assert!(!prompt.no_default_tier);
    assert_eq!(prompt.recommended_tier.as_deref(), Some("once"));
    assert_eq!(prompt.why, "联网");

    kernel.deny("perm-lite", "network").unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "perm-lite")
        .unwrap();
    assert_eq!(view.denied_permissions, vec!["network".to_string()]);
    let facts_before = state.facts.len();
    let err = kernel
        .request_permission("perm-lite", "network", "plugin")
        .unwrap_err();
    assert_eq!(err.code(), Some("permission.denied"));
    assert!(err.to_string().contains("不能主动再问"));
    assert_eq!(kernel.state().unwrap().facts.len(), facts_before);

    // 用户重新发起可以再弹窗；授予后解除拒绝状态。
    let user_prompt = kernel
        .request_permission("perm-lite", "network", "user")
        .unwrap();
    assert!(!user_prompt.granted);
    kernel
        .grant_with_tier("perm-lite", "network", Some(PermissionTier::Once))
        .unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "perm-lite")
        .unwrap();
    assert!(view.denied_permissions.is_empty());
    assert_eq!(view.permission_tiers["network"], "once");

    // 写不清运营者不给写公账权限。
    let err = kernel
        .grant_with_tier(
            "perm-lite",
            "write-public-ledger",
            Some(PermissionTier::Permanent),
        )
        .unwrap_err();
    assert!(matches!(err, KernelError::NotAllowed(_)));
    assert!(err.to_string().contains("operator"));

    // 本机插件不显式选择时按推荐档位走。
    kernel.revoke("perm-lite", "network").unwrap();
    kernel.grant("perm-lite", "network").unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "perm-lite")
        .unwrap();
    assert_eq!(view.permission_tiers["network"], "once");

    // 远程入口没有默认档：不传档位 / 服务端永久档都拒绝，只能显式仅这一次。
    kernel.install("remote-demo").unwrap();
    let err = kernel.grant("remote-demo", "network").unwrap_err();
    assert!(err.to_string().contains("没有默认档"));
    let err = kernel
        .grant_with_tier("remote-demo", "network", Some(PermissionTier::Permanent))
        .unwrap_err();
    assert!(err.to_string().contains("没有默认档"));
    kernel
        .grant_with_tier("remote-demo", "network", Some(PermissionTier::Once))
        .unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "remote-demo")
        .unwrap();
    assert_eq!(view.permission_tiers["network"], "once");
}

#[test]
fn remote_entry_runtime_constraints_and_offline_behaviour() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    write_plugin(
        &sources,
        "remote-app",
        r#"{
          "schema": 1, "id": "remote-app", "name": "远程应用", "version": "0.1.0",
          "runs": "remote-entry", "hostVersion": ">=0.1",
          "needs": { "js-runtime": "required", "network": "required" },
          "data": { "where": "remote-vault", "operator": "远程运营者" },
          "permissions": [
            { "id": "read-local", "why": "读取你选择的输入" },
            { "id": "network", "why": "连接远程服务" }
          ],
          "requires": [], "keeps": [],
          "panel": "ui/index.html",
          "remoteEndpoint": "https://remote.example.test/api",
          "main": "app/index.js"
        }"#,
        &[
            (
                "app/index.js",
                r#"
function run(input) {
  const ack = host.networkRequest('https://remote.example.test/api', input);
  return { echo: input, ack: ack };
}
"#,
            ),
            (
                "ui/index.html",
                "<!doctype html><html><head><title>remote</title></head><body>remote panel</body></html>",
            ),
        ],
    );

    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        sources.clone(),
        support::desktop_profile(),
    )
    .unwrap();
    kernel.install("remote-app").unwrap();
    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "remote-app")
        .unwrap();
    assert_eq!(view.manifest.data.where_, "remote-vault");
    assert_eq!(view.manifest.data.operator.as_deref(), Some("远程运营者"));
    assert_eq!(
        view.manifest.remote_endpoint.as_deref(),
        Some("https://remote.example.test/api")
    );
    assert_eq!(view.data_dir.as_deref(), Some("remote-vault/remote-app"));

    kernel
        .grant_with_tier("remote-app", "read-local", Some(PermissionTier::Once))
        .unwrap();
    kernel
        .grant_with_tier("remote-app", "network", Some(PermissionTier::Once))
        .unwrap();
    kernel.enable("remote-app").unwrap();

    let run = kernel.run_app("remote-app", "hi").unwrap();
    assert_eq!(run.output["echo"], "hi");
    assert!(data_dir.join("remote-vault/remote-app").is_dir());
    assert!(!data_dir.join("vault/plugin-data/remote-app").exists());

    let state = kernel.state().unwrap();
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.used"
            && f.payload["permission"] == "network"
            && f.payload["action"] == "app.run"
            && f.payload["target"] == "https://remote.example.test/api"
            && f.payload["tier"] == "once"
    }));
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.used"
            && f.payload["permission"] == "network"
            && f.payload["op"] == "host.networkRequest"
    }));
    let consumed: Vec<_> = state
        .facts
        .iter()
        .filter(|f| f.kind == "permission.consumed" && f.payload["action"] == "app.run")
        .map(|f| f.payload["permission"].as_str().unwrap().to_string())
        .collect();
    assert!(consumed.contains(&"read-local".to_string()));
    assert!(consumed.contains(&"network".to_string()));
    let view = state
        .installed
        .iter()
        .find(|p| p.manifest.id == "remote-app")
        .unwrap();
    assert!(view.missing_permissions.contains(&"read-local".to_string()));
    assert!(view.missing_permissions.contains(&"network".to_string()));

    // 远程入口没有默认档：下一次操作必须重新确认（仅这一次）。
    let err = kernel.run_app("remote-app", "again").unwrap_err();
    assert_eq!(err.code(), Some("permission.required"));

    // 重新确认后可打开面板；面板保持 CSP 隔离；操作结束即消耗一次授权。
    kernel
        .grant_with_tier("remote-app", "read-local", Some(PermissionTier::Once))
        .unwrap();
    kernel
        .grant_with_tier("remote-app", "network", Some(PermissionTier::Once))
        .unwrap();
    let panel = kernel.open_panel("remote-app").unwrap();
    assert!(panel.html.contains("Content-Security-Policy"));
    assert!(panel.html.contains("connect-src 'none'"));
    let state = kernel.state().unwrap();
    assert!(state.facts.iter().any(|f| {
        f.kind == "panel.opened"
            && f.payload["pluginId"] == "remote-app"
            && f.payload["dataWhere"] == "remote-vault"
            && f.payload["dataOperator"] == "远程运营者"
            && f.payload["remoteEndpoint"] == "https://remote.example.test/api"
            && f.payload["runs"] == "remote-entry"
    }));
    assert!(state.facts.iter().any(|f| {
        f.kind == "permission.used"
            && f.payload["permission"] == "network"
            && f.payload["action"] == "panel.open"
            && f.payload["target"] == "https://remote.example.test/api"
    }));

    // 拒绝后插件不能主动再问：运行时直接返回 permission.denied。
    kernel
        .grant_with_tier("remote-app", "read-local", Some(PermissionTier::Once))
        .unwrap();
    kernel.deny("remote-app", "network").unwrap();
    let err = kernel.run_app("remote-app", "denied").unwrap_err();
    assert_eq!(err.code(), Some("permission.denied"));
    assert!(err.to_string().contains("不能主动再问"));

    // 断网：远程入口如实不可用（app 与面板都拒绝）。
    let mut offline = Kernel::new(
        tmp.path().join("offline-data"),
        sources,
        support::desktop_profile().with_network_available(false),
    )
    .unwrap();
    offline.install("remote-app").unwrap();
    offline
        .grant_with_tier("remote-app", "read-local", Some(PermissionTier::Once))
        .unwrap();
    offline
        .grant_with_tier("remote-app", "network", Some(PermissionTier::Once))
        .unwrap();
    offline.enable("remote-app").unwrap();
    let state = offline.state().unwrap();
    assert!(!state.host.network_available);
    let err = offline.run_app("remote-app", "offline").unwrap_err();
    assert_eq!(err.code(), Some("remote.offline"));
    let err = offline.open_panel("remote-app").unwrap_err();
    assert_eq!(err.code(), Some("remote.offline"));
}
