use hivepost_core::publish::{
    compute_artifact_sha256, compute_listing_sha256, sign_package, verify_package, PackageKind,
    PublisherKeyFile, SIGNATURE_FILE,
};
use hivepost_core::publisher::{key_rotation_proof_value, PublisherRegistry, PublisherSigner};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

const T0: &str = "2026-12-17T12:00:00Z";
const T1: &str = "2026-12-17T13:00:00Z";

fn write_demo_plugin(dir: &Path, publisher: &str, namespace: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{
      "schema": 1, "id": "demo", "name": "Demo", "version": "0.1.0",
      "runs": "local", "hostVersion": ">=0.1", "needs": {},
      "data": { "where": "local-vault", "operator": null },
      "permissions": [], "requires": [], "keeps": []
    }"#,
    )
    .unwrap();
    fs::write(
        dir.join("listing.json"),
        format!(
            r#"{{
      "schema": 1, "id": "demo",
      "publisher": {{ "id": "{publisher}", "name": "Demo Publisher" }},
      "namespace": "{namespace}"
    }}"#
        ),
    )
    .unwrap();
    fs::write(dir.join("readme.txt"), "demo plugin payload\n").unwrap();
}

fn registry_with_key() -> (PublisherRegistry, PublisherSigner) {
    let mut registry = PublisherRegistry::new();
    let signer = PublisherSigner::generate();
    registry
        .register_publisher(
            "testpub",
            "Test Publisher",
            "testpub",
            signer.public_key_spki(),
            T0,
        )
        .unwrap();
    (registry, signer)
}

#[test]
fn digest_is_deterministic_and_excludes_signature_file() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("demo");
    write_demo_plugin(&dir, "testpub", "testpub");

    let before = compute_artifact_sha256(&dir).unwrap();
    assert_eq!(before.len(), 64);
    assert_eq!(compute_artifact_sha256(&dir).unwrap(), before);

    // 签名文件本身不参与摘要：写入后摘要不变。
    fs::write(dir.join(SIGNATURE_FILE), "{}").unwrap();
    assert_eq!(compute_artifact_sha256(&dir).unwrap(), before);

    // 包内任一文件变化都应改变摘要。
    fs::write(dir.join("readme.txt"), "changed\n").unwrap();
    assert_ne!(compute_artifact_sha256(&dir).unwrap(), before);
}

#[test]
fn sign_and_verify_plugin_roundtrip_and_tamper_rejections() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("demo");
    write_demo_plugin(&dir, "testpub", "testpub");
    let (mut registry, signer) = registry_with_key();

    let err = verify_package(&dir, PackageKind::Plugin, &registry).unwrap_err();
    assert_eq!(err.code(), Some("signature.missing"));

    let sig = sign_package(&dir, PackageKind::Plugin, &signer, &registry, T0).unwrap();
    assert_eq!(sig.key_fingerprint, signer.fingerprint());
    assert!(dir.join(SIGNATURE_FILE).is_file());

    let verified = verify_package(&dir, PackageKind::Plugin, &registry).unwrap();
    assert_eq!(verified.kind, "plugin");
    assert_eq!(verified.publisher_id, "testpub");
    assert_eq!(verified.namespace, "testpub");
    assert_eq!(verified.id, "demo");
    assert_eq!(verified.version, "0.1.0");
    assert_eq!(verified.key_fingerprint, signer.fingerprint());
    assert_eq!(
        verified.artifact_sha256,
        compute_artifact_sha256(&dir).unwrap()
    );
    assert_eq!(
        verified.listing_sha256,
        compute_listing_sha256(&dir).unwrap()
    );
    assert_eq!(verified.signed_at, T0);

    // 篡改包内容 → 签名失效。
    fs::write(dir.join("readme.txt"), "tampered\n").unwrap();
    let err = verify_package(&dir, PackageKind::Plugin, &registry).unwrap_err();
    assert_eq!(err.code(), Some("signature.invalid"));

    // 重新签名后再篡改 listing → 签名失效。
    sign_package(&dir, PackageKind::Plugin, &signer, &registry, T1).unwrap();
    let listing = fs::read_to_string(dir.join("listing.json")).unwrap();
    fs::write(
        dir.join("listing.json"),
        listing.replace("Demo Publisher", "Other Publisher"),
    )
    .unwrap();
    let err = verify_package(&dir, PackageKind::Plugin, &registry).unwrap_err();
    assert_eq!(err.code(), Some("signature.invalid"));

    // 恢复 listing 并签名；控制权变更后旧签名 / 旧密钥均不再被接受。
    fs::write(dir.join("listing.json"), &listing).unwrap();
    sign_package(&dir, PackageKind::Plugin, &signer, &registry, T1).unwrap();
    let new_signer = PublisherSigner::generate();
    registry
        .control_change("testpub", new_signer.public_key_spki(), "密钥丢失找回", T1)
        .unwrap();
    let err = verify_package(&dir, PackageKind::Plugin, &registry).unwrap_err();
    assert_eq!(err.code(), Some("signature.key-retired"));
    let err = sign_package(&dir, PackageKind::Plugin, &signer, &registry, T1).unwrap_err();
    assert_eq!(err.code(), Some("signature.key-retired"));

    sign_package(&dir, PackageKind::Plugin, &new_signer, &registry, T1).unwrap();
    let verified = verify_package(&dir, PackageKind::Plugin, &registry).unwrap();
    assert_eq!(verified.key_fingerprint, new_signer.fingerprint());
}

#[test]
fn bundle_kind_signs_and_verifies() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("demo-bundle");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("bundle.json"),
        r#"{
      "schema": 1, "id": "demo-bundle", "name": "Demo Bundle", "version": "0.1.0",
      "hostVersion": ">=0.1",
      "profile": { "id": "demo-profile", "name": "Demo Profile" },
      "plugins": ["demo"], "optionalPlugins": [], "patch": {}
    }"#,
    )
    .unwrap();
    fs::write(
        dir.join("listing.json"),
        r#"{
      "schema": 1, "id": "demo-bundle",
      "publisher": { "id": "testpub", "name": "Demo Publisher" },
      "namespace": "testpub"
    }"#,
    )
    .unwrap();
    fs::write(
        dir.join("layout.json"),
        r#"{"schema":1,"id":"demo-layout","name":"Demo","form":"desktop","root":{"type":"heading","props":{"text":"Demo"}}}"#,
    )
    .unwrap();
    let (registry, signer) = registry_with_key();

    sign_package(&dir, PackageKind::Bundle, &signer, &registry, T0).unwrap();
    let verified = verify_package(&dir, PackageKind::Bundle, &registry).unwrap();
    assert_eq!(verified.kind, "bundle");
    assert_eq!(verified.id, "demo-bundle");

    // 套件签名与插件身份绑定：用插件 kind 验签会被 listing/清单 id 检查或签名校验拒绝。
    let err = verify_package(&dir, PackageKind::Plugin, &registry).unwrap_err();
    assert!(err.code().is_some());

    fs::write(dir.join("layout.json"), r#"{"schema":1}"#).unwrap();
    let err = verify_package(&dir, PackageKind::Bundle, &registry).unwrap_err();
    assert_eq!(err.code(), Some("signature.invalid"));
}

#[test]
fn seed_assets_are_signed_and_verify_against_seed_registry() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let registry = PublisherRegistry::load(&base.join("fixtures/publisher-registry.json"))
        .unwrap()
        .expect("种子发布者注册表存在");
    let mut count = 0;
    let mut dirs: Vec<PathBuf> = fs::read_dir(base.join("plugins"))
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let verified = verify_package(&dir, PackageKind::Plugin, &registry)
            .unwrap_or_else(|e| panic!("{} 验签失败：{e}", dir.display()));
        assert_eq!(verified.kind, "plugin");
        assert_eq!(verified.publisher_id, "hivepost");
        assert_eq!(verified.namespace, "hivepost");
        assert_eq!(verified.version, "0.1.0");
        count += 1;
    }
    assert_eq!(count, 9, "9 个官方插件都应带有效签名");

    // 种子密钥文件与注册表活动公钥一致（仅开发/种子用，非生产密钥）。
    let key =
        PublisherKeyFile::from_file(&base.join("fixtures/seed-publisher-hivepost.json")).unwrap();
    let signer = key.signer().unwrap();
    assert!(registry
        .active_key("hivepost", signer.fingerprint())
        .is_some());
}

#[test]
fn revoked_and_unknown_keys_report_distinct_codes() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("demo");
    write_demo_plugin(&dir, "testpub", "testpub");
    let (mut registry, signer) = registry_with_key();
    sign_package(&dir, PackageKind::Plugin, &signer, &registry, T0).unwrap();

    // 轮换后撤销旧钥：旧包验签与旧钥再签都报 signature.revoked（而非笼统的 not-active）。
    let new_signer = PublisherSigner::generate();
    let proof_value = key_rotation_proof_value(
        "testpub",
        signer.fingerprint(),
        new_signer.fingerprint(),
        T1,
    );
    let proof = signer.sign(&proof_value).unwrap();
    registry
        .rotate_key(
            "testpub",
            signer.fingerprint(),
            new_signer.public_key_spki(),
            &proof,
            T1,
        )
        .unwrap();
    registry
        .revoke_key("testpub", signer.fingerprint(), "旧钥泄露", T1)
        .unwrap();
    let err = verify_package(&dir, PackageKind::Plugin, &registry).unwrap_err();
    assert_eq!(err.code(), Some("signature.revoked"));
    let err = sign_package(&dir, PackageKind::Plugin, &signer, &registry, T1).unwrap_err();
    assert_eq!(err.code(), Some("signature.revoked"));

    // 注册记录里从未出现过的公钥：signature.unknown-key。
    let stranger = PublisherSigner::generate();
    let stranger_dir = tmp.path().join("demo2");
    write_demo_plugin(&stranger_dir, "testpub", "testpub");
    // 用陌生钥直接写签名（绕过 sign_package 的活动公钥校验）。
    let artifact = compute_artifact_sha256(&stranger_dir).unwrap();
    let listing = compute_listing_sha256(&stranger_dir).unwrap();
    let payload = hivepost_core::publish::publish_payload(
        PackageKind::Plugin,
        "testpub",
        "testpub",
        "demo",
        "0.1.0",
        &artifact,
        &listing,
    );
    let sig = serde_json::json!({
        "schema": 1,
        "alg": "ed25519",
        "keyFingerprint": stranger.fingerprint(),
        "signedAt": T1,
        "signature": stranger.sign(&payload).unwrap(),
    });
    fs::write(
        stranger_dir.join(SIGNATURE_FILE),
        serde_json::to_string_pretty(&sig).unwrap(),
    )
    .unwrap();
    let err = verify_package(&stranger_dir, PackageKind::Plugin, &registry).unwrap_err();
    assert_eq!(err.code(), Some("signature.unknown-key"));
}
