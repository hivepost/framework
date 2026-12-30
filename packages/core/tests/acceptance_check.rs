use hivepost_core::acceptance::{check_repo, Status};
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;

fn seed_dirs() -> (PathBuf, PathBuf) {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    (base.join("plugins"), base.join("bundles"))
}

#[test]
fn seed_assets_pass_l0() {
    let (plugins, bundles) = seed_dirs();
    let report = check_repo(&plugins, &bundles, env!("CARGO_PKG_VERSION"));

    let plugin_reports: Vec<_> = report
        .assets
        .iter()
        .filter(|a| a.kind == "plugin")
        .collect();
    let bundle_reports: Vec<_> = report
        .assets
        .iter()
        .filter(|a| a.kind == "bundle")
        .collect();
    assert_eq!(plugin_reports.len(), 9);
    assert_eq!(bundle_reports.len(), 0);
    assert!(!report.has_block_failures());

    for plugin in &plugin_reports {
        assert!(!plugin.has_failure(), "{} 不应有 L0 阻断失败", plugin.id);
        assert!(plugin.risk.is_some());
        assert!(plugin
            .findings
            .iter()
            .any(|f| f.rule == "PLG-11" && f.status == Status::Pass));
        assert!(plugin
            .findings
            .iter()
            .any(|f| f.rule == "PLG-15" && f.status == Status::Pass));
    }

    let high: Vec<&str> = plugin_reports
        .iter()
        .filter(|p| p.risk.as_deref() == Some("高"))
        .map(|p| p.id.as_str())
        .collect();
    assert_eq!(high, vec!["layout-editor", "public-notice", "user-admin"]);
}

#[test]
fn bundle_without_optional_plugins_fails_bnd_03() {
    let tmp = tempdir().unwrap();
    let plugins = tmp.path().join("plugins");
    let bundles = tmp.path().join("bundles");
    fs::create_dir_all(plugins.join("demo")).unwrap();
    fs::create_dir_all(bundles.join("demo-bundle")).unwrap();
    fs::write(
        plugins.join("demo/plugin.json"),
        r#"{
      "schema": 1, "id": "demo", "name": "Demo", "version": "0.1.0",
      "runs": "local", "hostVersion": ">=0.1", "needs": {},
      "data": { "where": "local-vault", "operator": null },
      "permissions": [], "requires": [], "keeps": []
    }"#,
    )
    .unwrap();
    fs::write(
        bundles.join("demo-bundle/bundle.json"),
        r#"{
      "schema": 1, "id": "demo-bundle", "name": "Demo Bundle", "version": "0.1.0",
      "hostVersion": ">=0.1",
      "profile": { "id": "demo-profile", "name": "Demo Profile" },
      "plugins": ["demo"], "patch": {}
    }"#,
    )
    .unwrap();
    let report = check_repo(&plugins, &bundles, "0.1.0");
    let bundle = report.assets.iter().find(|a| a.kind == "bundle").unwrap();
    assert!(bundle
        .findings
        .iter()
        .any(|f| f.rule == "BND-03" && f.status == Status::Fail));
}

#[test]
fn listing_metadata_is_required_for_plg_11_and_bnd_06() {
    let tmp = tempdir().unwrap();
    let plugins = tmp.path().join("plugins");
    let bundles = tmp.path().join("bundles");
    fs::create_dir_all(plugins.join("demo")).unwrap();
    fs::create_dir_all(bundles.join("demo-bundle")).unwrap();
    fs::write(
        plugins.join("demo/plugin.json"),
        r#"{
      "schema": 1, "id": "demo", "name": "Demo", "version": "0.1.0",
      "runs": "local", "hostVersion": ">=0.1", "needs": {},
      "data": { "where": "local-vault", "operator": null },
      "permissions": [], "requires": [], "keeps": []
    }"#,
    )
    .unwrap();
    fs::write(
        bundles.join("demo-bundle/bundle.json"),
        r#"{
      "schema": 1, "id": "demo-bundle", "name": "Demo Bundle", "version": "0.1.0",
      "hostVersion": ">=0.1",
      "profile": { "id": "demo-profile", "name": "Demo Profile" },
      "plugins": ["demo"], "optionalPlugins": [], "patch": {}
    }"#,
    )
    .unwrap();

    // 缺 listing.json：插件 PLG-11 与套件 BND-06 均阻断。
    let report = check_repo(&plugins, &bundles, "0.1.0");
    let plugin = report.plugin("demo").unwrap();
    assert!(plugin
        .findings
        .iter()
        .any(|f| f.rule == "PLG-11" && f.status == Status::Fail));
    let bundle = report.assets.iter().find(|a| a.kind == "bundle").unwrap();
    assert!(bundle
        .findings
        .iter()
        .any(|f| f.rule == "BND-06" && f.status == Status::Fail));

    // 补齐同发布者元数据 → PLG-11 / BND-06 通过。
    let listing = |id: &str, publisher: &str| {
        format!(
            r#"{{
          "schema": 1, "id": "{id}",
          "publisher": {{ "id": "{publisher}", "name": "{publisher} 发布者" }},
          "namespace": "{publisher}"
        }}"#
        )
    };
    fs::write(
        plugins.join("demo/listing.json"),
        listing("demo", "hivepost"),
    )
    .unwrap();
    fs::write(
        bundles.join("demo-bundle/listing.json"),
        listing("demo-bundle", "hivepost"),
    )
    .unwrap();
    let report = check_repo(&plugins, &bundles, "0.1.0");
    assert!(report
        .plugin("demo")
        .unwrap()
        .findings
        .iter()
        .any(|f| f.rule == "PLG-11" && f.status == Status::Pass));
    let bundle = report.assets.iter().find(|a| a.kind == "bundle").unwrap();
    assert!(bundle
        .findings
        .iter()
        .any(|f| f.rule == "BND-06" && f.status == Status::Pass));

    // 套件发布者与插件发布者不同 → 警告（不得替第三方插件改清单 / 权限）。
    fs::write(
        bundles.join("demo-bundle/listing.json"),
        listing("demo-bundle", "other-pub"),
    )
    .unwrap();
    let report = check_repo(&plugins, &bundles, "0.1.0");
    let bundle = report.assets.iter().find(|a| a.kind == "bundle").unwrap();
    assert!(bundle
        .findings
        .iter()
        .any(|f| f.rule == "BND-06" && f.status == Status::Warn));
}

#[test]
fn checker_catches_unknown_manifest_field() {
    let tmp = tempdir().unwrap();
    let plugins = tmp.path().join("plugins");
    let bundles = tmp.path().join("bundles");
    fs::create_dir_all(plugins.join("bad-plugin")).unwrap();
    fs::create_dir_all(&bundles).unwrap();
    fs::write(
        plugins.join("bad-plugin/plugin.json"),
        r#"{
      "schema": 1, "id": "bad-plugin", "name": "Bad", "version": "0.1.0",
      "runs": "local", "hostVersion": ">=0.1", "needs": {},
      "data": { "where": "local-vault", "operator": null },
      "permissions": [], "requires": [], "keeps": [],
      "selfUpdate": true
    }"#,
    )
    .unwrap();
    let report = check_repo(&plugins, &bundles, "0.1.0");
    let bad = report.plugin("bad-plugin").unwrap();
    assert!(bad.has_failure());
    assert!(bad.findings.iter().any(|f| f.rule == "PLG-01"
        && f.status == Status::Fail
        && f.message.contains("selfUpdate")));
}
