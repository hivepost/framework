//! 内核验签点（ADR 0066 切片③）：
//! - 配置信任根后，`install` / `apply_bundle` 先验签，失败拒绝且不落文件、不写事实；
//! - 安装记录如实写入 `signature`（verified / unverified）与 `standardVersion`；
//! - 未配置信任根时按未验证放行（sideload / 开发形态），事实不假装已验签；
//! - 引用型套件逐个复核被引用插件；自包含套件由套件摘要覆盖内嵌插件字节。

mod support;
use hivepost_core::acceptance::STANDARD_VERSION;
use hivepost_core::kernel::Kernel;
use hivepost_core::publish::{
    compute_artifact_sha256, sign_package, PackageKind, PublisherKeyFile,
};
use hivepost_core::publisher::PublisherRegistry;
use serde_json::Value;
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

fn seed_registry() -> PublisherRegistry {
    PublisherRegistry::load(&seed_registry_path())
        .unwrap()
        .expect("种子发布者注册表存在")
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

fn install_facts(kernel: &Kernel) -> Vec<Value> {
    kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .filter(|f| f.kind == "plugin.installed")
        .map(|f| f.payload)
        .collect()
}

#[test]
fn signed_seed_plugin_installs_and_records_verification() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(data_dir.clone(), seed_plugins(), support::desktop_profile())
        .unwrap()
        .with_publisher_registry_file(&seed_registry_path())
        .unwrap();

    assert!(kernel.publisher_registry().is_some());
    kernel.install("notes").unwrap();

    let facts = install_facts(&kernel);
    assert_eq!(facts.len(), 1);
    let sig = &facts[0]["signature"];
    assert_eq!(sig["conclusion"], "verified");
    assert_eq!(sig["via"], "source");
    assert_eq!(sig["publisherId"], "hivepost");
    assert_eq!(sig["namespace"], "hivepost");
    assert_eq!(
        sig["artifactSha256"],
        compute_artifact_sha256(&seed_plugins().join("notes"))
            .unwrap()
            .as_str()
    );
    assert_eq!(facts[0]["standardVersion"], STANDARD_VERSION);
    assert!(data_dir.join("plugins/notes/plugin.json").is_file());
}

#[test]
fn tampered_or_unsigned_plugin_is_rejected_before_any_write() {
    let tmp = tempdir().unwrap();
    let plugins_dir = tmp.path().join("root/plugins");
    copy_dir_all(&seed_plugins().join("notes"), &plugins_dir.join("notes"));

    // 篡改包内容：验签失败，且不安装、不落文件、不写 plugin.installed。
    let mut ui = fs::read_to_string(plugins_dir.join("notes/app/index.js")).unwrap();
    ui.push_str("\n<!-- tampered -->");
    fs::write(plugins_dir.join("notes/app/index.js"), ui).unwrap();

    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        plugins_dir.clone(),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    let err = kernel.install("notes").unwrap_err();
    assert_eq!(err.code(), Some("signature.invalid"));
    assert!(!data_dir.join("plugins/notes").exists());
    assert!(install_facts(&kernel).is_empty());

    // 缺少签名文件：signature.missing。
    let clean_dir = tmp.path().join("root2/plugins");
    copy_dir_all(&seed_plugins().join("notes"), &clean_dir.join("notes"));
    fs::remove_file(clean_dir.join("notes/publisher.sig.json")).unwrap();
    let mut kernel2 = Kernel::new(
        tmp.path().join("data2"),
        clean_dir,
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    let err = kernel2.install("notes").unwrap_err();
    assert_eq!(err.code(), Some("signature.missing"));
    assert!(install_facts(&kernel2).is_empty());

    // 信任根文件缺失：构造阶段直接报错，不静默退化为不验签。
    let loaded = Kernel::new(
        tmp.path().join("data3"),
        plugins_dir.clone(),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&tmp.path().join("missing-registry.json"));
    let err = match loaded {
        Ok(_) => panic!("缺失注册表不应静默构造成功"),
        Err(e) => e,
    };
    assert_eq!(err.code(), Some("publisher.registry-missing"));
}

#[test]
fn without_trust_root_install_is_allowed_but_labeled_unverified() {
    let tmp = tempdir().unwrap();
    let plugins_dir = tmp.path().join("root/plugins");
    copy_dir_all(&seed_plugins().join("notes"), &plugins_dir.join("notes"));
    // 即便内容是篡改过的，未配置信任根时仍按 sideload 放行——但必须如实标未验证。
    let mut ui = fs::read_to_string(plugins_dir.join("notes/app/index.js")).unwrap();
    ui.push_str("\n<!-- sideload -->");
    fs::write(plugins_dir.join("notes/app/index.js"), ui).unwrap();

    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(data_dir, plugins_dir, support::desktop_profile()).unwrap();
    assert!(kernel.publisher_registry().is_none());
    kernel.install("notes").unwrap();

    let facts = install_facts(&kernel);
    assert_eq!(facts[0]["signature"]["conclusion"], "unverified");
    assert_eq!(facts[0]["signature"]["reason"], "trust-root-not-configured");
    assert_eq!(facts[0]["standardVersion"], STANDARD_VERSION);
}

fn write_signed_demo_bundle(root: &Path) {
    let bundle_dir = root.join("bundles/sig-demo");
    fs::create_dir_all(&bundle_dir).unwrap();
    fs::write(
        bundle_dir.join("bundle.json"),
        r#"{
      "schema": 1, "id": "sig-demo", "name": "验签套件", "version": "0.1.0",
      "hostVersion": ">=0.1",
      "profile": { "id": "sig-demo", "name": "验签组合" },
      "plugins": ["notes"], "optionalPlugins": [], "patch": {}
    }"#,
    )
    .unwrap();
    fs::write(
        bundle_dir.join("listing.json"),
        r#"{
      "schema": 1, "id": "sig-demo",
      "publisher": { "id": "hivepost", "name": "HivePost" },
      "namespace": "hivepost"
    }"#,
    )
    .unwrap();
    let key =
        PublisherKeyFile::from_file(&base().join("fixtures/seed-publisher-hivepost.json")).unwrap();
    let signer = key.signer().unwrap();
    sign_package(
        &bundle_dir,
        PackageKind::Bundle,
        &signer,
        &seed_registry(),
        "2026-12-17T14:00:00Z",
    )
    .unwrap();
}

#[test]
fn reference_bundle_requires_valid_bundle_and_plugin_signatures() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    copy_dir_all(&seed_plugins(), &root.join("plugins"));
    write_signed_demo_bundle(&root);

    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    kernel.apply_bundle("sig-demo").unwrap();

    let state = kernel.state().unwrap();
    let applied = state
        .facts
        .iter()
        .find(|f| f.kind == "bundle.applied")
        .unwrap();
    assert_eq!(applied.payload["signature"]["conclusion"], "verified");
    assert_eq!(applied.payload["signature"]["via"], "bundle");
    assert_eq!(applied.payload["signature"]["id"], "sig-demo");
    assert_eq!(applied.payload["standardVersion"], STANDARD_VERSION);

    let plugin_fact = state
        .facts
        .iter()
        .find(|f| f.kind == "plugin.installed")
        .unwrap();
    assert_eq!(plugin_fact.payload["signature"]["via"], "source");
    assert_eq!(plugin_fact.payload["signature"]["conclusion"], "verified");

    // 篡改被引用插件：套件本身签名有效，但被引用插件独立复核失败 → 拒绝应用。
    let mut ui = fs::read_to_string(root.join("plugins/notes/app/index.js")).unwrap();
    ui.push_str("\n<!-- tampered -->");
    fs::write(root.join("plugins/notes/app/index.js"), ui).unwrap();
    let mut kernel2 = Kernel::new(
        tmp.path().join("data2"),
        root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    let err = kernel2.apply_bundle("sig-demo").unwrap_err();
    assert_eq!(err.code(), Some("signature.invalid"));
    assert!(kernel2
        .state()
        .unwrap()
        .facts
        .iter()
        .all(|f| f.kind != "bundle.applied" && f.kind != "plugin.installed"));

    // 恢复插件、篡改套件本身：套件签名失败 → 拒绝应用。
    copy_dir_all(&seed_plugins().join("notes"), &root.join("plugins/notes"));
    let bundle_json = root.join("bundles/sig-demo/bundle.json");
    let raw = fs::read_to_string(&bundle_json).unwrap();
    fs::write(&bundle_json, raw.replace("验签套件", "被篡改的套件")).unwrap();
    let mut kernel3 = Kernel::new(
        tmp.path().join("data3"),
        root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    let err = kernel3.apply_bundle("sig-demo").unwrap_err();
    assert_eq!(err.code(), Some("signature.invalid"));
    assert!(kernel3
        .state()
        .unwrap()
        .facts
        .iter()
        .all(|f| f.kind != "bundle.applied" && f.kind != "plugin.installed"));
}

#[test]
fn self_contained_bundle_inherits_bundle_verification_for_embedded_plugins() {
    let tmp = tempdir().unwrap();
    let src_root = tmp.path().join("src");
    copy_dir_all(&seed_plugins(), &src_root.join("plugins"));
    write_signed_demo_bundle(&src_root);
    // 用无信任根的内核导出套件（导出产物尚未带 listing / 签名），补上 listing 并由发布者重签。
    let exporter = Kernel::new(
        tmp.path().join("export-data"),
        src_root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    let exported = tmp.path().join("exported");
    exporter.export_bundle("sig-demo", &exported).unwrap();
    // 导出即自带 listing.json，发布者补签名即可被信任根验签。
    assert!(exported.join("listing.json").is_file());
    let key =
        PublisherKeyFile::from_file(&base().join("fixtures/seed-publisher-hivepost.json")).unwrap();
    let signer = key.signer().unwrap();
    sign_package(
        &exported,
        PackageKind::Bundle,
        &signer,
        &seed_registry(),
        "2026-12-17T14:00:00Z",
    )
    .unwrap();

    // 放到独立宿主树：只有套件，没有独立的插件源。
    let root = tmp.path().join("host");
    fs::create_dir_all(root.join("plugins")).unwrap();
    copy_dir_all(&exported, &root.join("bundles/sig-demo"));

    let mut kernel = Kernel::new(
        tmp.path().join("data"),
        root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    kernel.apply_bundle("sig-demo").unwrap();

    let state = kernel.state().unwrap();
    let plugin_fact = state
        .facts
        .iter()
        .find(|f| f.kind == "plugin.installed")
        .unwrap();
    let sig = &plugin_fact.payload["signature"];
    assert_eq!(sig["conclusion"], "verified");
    assert_eq!(sig["via"], "bundle");
    assert_eq!(sig["bundleId"], "sig-demo");
    assert_eq!(sig["publisherId"], "hivepost");
    assert!(sig["bundleArtifactSha256"].as_str().unwrap().len() == 64);

    // 篡改内嵌插件字节 → 套件摘要变化 → 验签失败，不应用。
    fs::write(root.join("bundles/sig-demo/plugins/notes/tamper.txt"), "x").unwrap();
    let mut kernel2 = Kernel::new(
        tmp.path().join("data2"),
        root.join("plugins"),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    let err = kernel2.apply_bundle("sig-demo").unwrap_err();
    assert_eq!(err.code(), Some("signature.invalid"));
    assert!(kernel2
        .state()
        .unwrap()
        .facts
        .iter()
        .all(|f| f.kind != "bundle.applied" && f.kind != "plugin.installed"));
}
