//! 更新入口与信任重置（`PLG-13` / `GEN-06` 内核支撑）：
//! - `update` 先验签、版本必须递增、暂存待确认；当前版本继续可用；
//! - `confirm_update` 应用更新：保留数据与（未扩张时的）授权，新权限需重新授予；
//! - 控制权变更 / 发布者变更触发信任重置（清空授权）；密钥轮换只通知不重置；
//! - 篡改更新包 / 篡改暂存文件 / 降级版本均被拒绝。

mod support;
use hivepost_core::kernel::Kernel;
use hivepost_core::publish::{sign_package, PackageKind};
use hivepost_core::publisher::{key_rotation_proof_value, PublisherRegistry, PublisherSigner};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

const T0: &str = "2026-12-17T12:00:00Z";
const T1: &str = "2026-12-17T13:00:00Z";

fn write_plugin(
    dir: &Path,
    version: &str,
    publisher: &str,
    namespace: &str,
    permissions: &[(&str, &str)],
) {
    if dir.exists() {
        fs::remove_dir_all(dir).unwrap();
    }
    fs::create_dir_all(dir).unwrap();
    let perms: Vec<String> = permissions
        .iter()
        .map(|(id, why)| format!(r#"{{ "id": "{id}", "why": "{why}" }}"#))
        .collect();
    fs::write(
        dir.join("plugin.json"),
        format!(
            r#"{{
      "schema": 1, "id": "demo", "name": "Demo", "version": "{version}",
      "runs": "local", "hostVersion": ">=0.1",
      "needs": {{}},
      "data": {{ "where": "local-vault", "operator": null }},
      "permissions": [{}],
      "requires": [], "keeps": ["records"]
    }}"#,
            perms.join(", ")
        ),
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
    fs::write(dir.join("payload.js"), format!("// version {version}\n")).unwrap();
}

fn registry_with(publisher: &str, signer: &PublisherSigner) -> PublisherRegistry {
    let mut registry = PublisherRegistry::new();
    registry
        .register_publisher(
            publisher,
            "Demo Publisher",
            publisher,
            signer.public_key_spki(),
            T0,
        )
        .unwrap();
    registry
}

fn sign_plugin(dir: &Path, signer: &PublisherSigner, registry: &PublisherRegistry) -> String {
    sign_package(dir, PackageKind::Plugin, signer, registry, T0)
        .unwrap_or_else(|e| panic!("签名失败 {}: {e}", dir.display()))
        .signature
}

fn plugin_view(kernel: &Kernel, id: &str) -> Value {
    let state = serde_json::to_value(kernel.state().unwrap()).unwrap();
    state["installed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["manifest"]["id"] == id)
        .cloned()
        .unwrap_or_else(|| panic!("找不到插件 {id}"))
}

fn facts_of(kernel: &Kernel, kind: &str) -> Vec<Value> {
    kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .filter(|f| f.kind == kind)
        .map(|f| f.payload)
        .collect()
}

struct Fixture {
    _tmp: tempfile::TempDir,
    data_dir: PathBuf,
    sources_dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let data_dir = root.join("data");
        let sources_dir = root.join("plugins");
        fs::create_dir_all(&sources_dir).unwrap();
        Self {
            _tmp: tmp,
            data_dir,
            sources_dir,
        }
    }

    fn plugin_dir(&self) -> PathBuf {
        self.sources_dir.join("demo")
    }

    fn kernel(&self, registry: Option<PublisherRegistry>) -> Kernel {
        let kernel = Kernel::new(
            self.data_dir.clone(),
            self.sources_dir.clone(),
            support::desktop_profile(),
        )
        .unwrap();
        match registry {
            Some(registry) => kernel.with_publisher_registry(registry),
            None => kernel,
        }
    }

    fn data_file(&self) -> PathBuf {
        self.data_dir.join("vault/plugin-data/demo/records.json")
    }

    fn seed_data(&self) {
        let kept = self.data_file();
        fs::create_dir_all(kept.parent().unwrap()).unwrap();
        fs::write(&kept, r#"{"records":1}"#).unwrap();
    }
}

#[test]
fn staged_update_requires_confirm_and_preserves_data_and_grants() {
    let fx = Fixture::new();
    let signer = PublisherSigner::generate();
    let registry = registry_with("testpub", &signer);

    write_plugin(
        &fx.plugin_dir(),
        "0.1.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);

    let mut kernel = fx.kernel(Some(registry.clone()));
    kernel.install("demo").unwrap();
    kernel.grant("demo", "read-local").unwrap();
    kernel.enable("demo").unwrap();
    fx.seed_data();

    // 新版本先暂存：当前版本继续可用、仍是启用状态。
    write_plugin(
        &fx.plugin_dir(),
        "0.2.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    kernel.update("demo").unwrap();

    let pending_view = plugin_view(&kernel, "demo");
    assert_eq!(pending_view["manifest"]["version"], "0.1.0");
    assert_eq!(pending_view["enabled"], true);
    assert_eq!(
        pending_view["pendingUpdate"]["manifest"]["version"],
        "0.2.0"
    );
    assert_eq!(
        pending_view["pendingUpdate"]["permissionsAdded"],
        serde_json::json!([])
    );
    assert!(pending_view["pendingUpdate"].get("trust").is_none());
    assert_eq!(
        fs::read_to_string(fx.data_dir.join("plugins/demo/payload.js")).unwrap(),
        "// version 0.1.0\n"
    );
    assert_eq!(facts_of(&kernel, "plugin.update.staged").len(), 1);

    // 确认更新：旧版本停用、目录替换、授权保留、数据保留。
    kernel.confirm_update("demo").unwrap();
    let updated_view = plugin_view(&kernel, "demo");
    assert_eq!(updated_view["manifest"]["version"], "0.2.0");
    assert_eq!(updated_view["enabled"], false);
    assert_eq!(
        updated_view["grantedPermissions"],
        serde_json::json!(["read-local"])
    );
    assert!(updated_view.get("pendingUpdate").is_none());
    assert_eq!(
        fs::read_to_string(fx.data_dir.join("plugins/demo/payload.js")).unwrap(),
        "// version 0.2.0\n"
    );
    assert_eq!(
        fs::read_to_string(fx.data_file()).unwrap(),
        r#"{"records":1}"#
    );
    let updated_facts = facts_of(&kernel, "plugin.updated");
    assert_eq!(updated_facts.len(), 1);
    assert_eq!(updated_facts[0]["fromVersion"], "0.1.0");
    assert_eq!(updated_facts[0]["toVersion"], "0.2.0");
    assert_eq!(updated_facts[0]["trustReset"], false);
    assert_eq!(updated_facts[0]["signature"]["conclusion"], "verified");
    assert_eq!(updated_facts[0]["signature"]["publisherControlEpoch"], 1);
    assert_eq!(
        updated_facts[0]["standardVersion"],
        hivepost_core::acceptance::STANDARD_VERSION
    );
    // 权限未变化：无需重新授权即可启用。
    kernel.enable("demo").unwrap();

    // 丢弃暂存更新：当前版本与文件不变。
    write_plugin(
        &fx.plugin_dir(),
        "0.3.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    kernel.update("demo").unwrap();
    assert_eq!(
        plugin_view(&kernel, "demo")["pendingUpdate"]["manifest"]["version"],
        "0.3.0"
    );
    kernel.discard_update("demo").unwrap();
    let after_discard = plugin_view(&kernel, "demo");
    assert_eq!(after_discard["manifest"]["version"], "0.2.0");
    assert!(after_discard.get("pendingUpdate").is_none());
    assert!(!fx.data_dir.join("plugins-pending/demo").exists());
    assert_eq!(facts_of(&kernel, "plugin.update.discarded").len(), 1);
}

#[test]
fn update_with_new_permission_requires_re_grant_and_drops_removed_grants() {
    let fx = Fixture::new();
    let signer = PublisherSigner::generate();
    let registry = registry_with("testpub", &signer);

    write_plugin(
        &fx.plugin_dir(),
        "0.1.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    let mut kernel = fx.kernel(Some(registry.clone()));
    kernel.install("demo").unwrap();
    kernel.grant("demo", "read-local").unwrap();
    kernel.enable("demo").unwrap();

    // 0.2.0 扩张权限：新增 write-local-file。
    write_plugin(
        &fx.plugin_dir(),
        "0.2.0",
        "testpub",
        "testpub",
        &[
            ("read-local", "只读便签"),
            ("write-local-file", "写回本机位置"),
        ],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    kernel.update("demo").unwrap();
    assert_eq!(
        plugin_view(&kernel, "demo")["pendingUpdate"]["permissionsAdded"],
        serde_json::json!(["write-local-file"])
    );
    kernel.confirm_update("demo").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(
        view["grantedPermissions"],
        serde_json::json!(["read-local"])
    );
    assert_eq!(
        view["missingPermissions"],
        serde_json::json!(["write-local-file"])
    );
    assert_eq!(view["enabled"], false);
    // ADR 0069：缺权可启用但功能级降级；新增权限不自动授予。
    kernel.enable("demo").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["enabled"], true);
    assert_eq!(view["degraded"], true);
    assert_eq!(
        view["missingPermissions"],
        serde_json::json!(["write-local-file"])
    );
    kernel.grant("demo", "write-local-file").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["degraded"], false);
    assert_eq!(view["missingPermissions"], serde_json::json!([]));

    // 0.3.0 移除权限：未再声明的权限授权被清理。
    write_plugin(
        &fx.plugin_dir(),
        "0.3.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    kernel.update("demo").unwrap();
    assert_eq!(
        plugin_view(&kernel, "demo")["pendingUpdate"]["permissionsRemoved"],
        serde_json::json!(["write-local-file"])
    );
    kernel.confirm_update("demo").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(
        view["grantedPermissions"],
        serde_json::json!(["read-local"])
    );
    assert_eq!(view["missingPermissions"], serde_json::json!([]));
}

#[test]
fn control_change_forces_trust_reset_and_re_consent() {
    let fx = Fixture::new();
    let old_signer = PublisherSigner::generate();
    let mut registry = registry_with("testpub", &old_signer);

    write_plugin(
        &fx.plugin_dir(),
        "0.1.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &old_signer, &registry);
    let mut kernel = fx.kernel(Some(registry.clone()));
    kernel.install("demo").unwrap();
    kernel.grant("demo", "read-local").unwrap();
    kernel.enable("demo").unwrap();
    fx.seed_data();

    // 控制权变更（如密钥丢失找回）：注册表 controlEpoch+1，旧钥退役，新钥签名 0.2.0。
    let new_signer = PublisherSigner::generate();
    registry
        .control_change("testpub", new_signer.public_key_spki(), "密钥丢失找回", T1)
        .unwrap();
    write_plugin(
        &fx.plugin_dir(),
        "0.2.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &new_signer, &registry);

    let mut kernel = fx.kernel(Some(registry.clone()));
    kernel.update("demo").unwrap();
    let pending = plugin_view(&kernel, "demo")["pendingUpdate"].clone();
    assert_eq!(pending["trust"]["reset"], true);
    assert_eq!(pending["trust"]["reason"], "control-changed");
    assert_eq!(pending["trust"]["previousPublisherId"], "testpub");
    assert_eq!(pending["trust"]["previousControlEpoch"], 1);
    assert_eq!(pending["trust"]["publisherControlEpoch"], 2);
    assert_eq!(
        pending["trust"]["previousKeyFingerprint"],
        old_signer.fingerprint()
    );
    assert_eq!(pending["trust"]["keyFingerprint"], new_signer.fingerprint());
    // 确认前旧版本仍可用。
    assert_eq!(plugin_view(&kernel, "demo")["manifest"]["version"], "0.1.0");
    assert_eq!(plugin_view(&kernel, "demo")["enabled"], true);

    kernel.confirm_update("demo").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["manifest"]["version"], "0.2.0");
    assert_eq!(view["enabled"], false);
    assert_eq!(view["grantedPermissions"], serde_json::json!([]));
    assert_eq!(
        view["missingPermissions"],
        serde_json::json!(["read-local"])
    );
    // 信任重置清空授权；可启用但处于降级，重新授权前不算已同意。
    kernel.enable("demo").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["enabled"], true);
    assert_eq!(view["degraded"], true);
    assert_eq!(view["grantedPermissions"], serde_json::json!([]));
    // 数据保留，重新同意后可用。
    assert_eq!(
        fs::read_to_string(fx.data_file()).unwrap(),
        r#"{"records":1}"#
    );
    let updated = facts_of(&kernel, "plugin.updated");
    assert_eq!(updated[0]["trustReset"], true);
    assert_eq!(updated[0]["trust"]["reason"], "control-changed");
    kernel.grant("demo", "read-local").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["degraded"], false);
    assert_eq!(
        view["grantedPermissions"],
        serde_json::json!(["read-local"])
    );
}

#[test]
fn key_rotation_is_notice_only_and_keeps_grants() {
    let fx = Fixture::new();
    let old_signer = PublisherSigner::generate();
    let mut registry = registry_with("testpub", &old_signer);

    write_plugin(
        &fx.plugin_dir(),
        "0.1.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &old_signer, &registry);
    let mut kernel = fx.kernel(Some(registry.clone()));
    kernel.install("demo").unwrap();
    kernel.grant("demo", "read-local").unwrap();
    kernel.enable("demo").unwrap();

    // 正常密钥轮换：旧钥签新钥证明，controlEpoch 不变。
    let new_signer = PublisherSigner::generate();
    let proof_value = key_rotation_proof_value(
        "testpub",
        old_signer.fingerprint(),
        new_signer.fingerprint(),
        T1,
    );
    let proof = old_signer.sign(&proof_value).unwrap();
    registry
        .rotate_key(
            "testpub",
            old_signer.fingerprint(),
            new_signer.public_key_spki(),
            &proof,
            T1,
        )
        .unwrap();
    write_plugin(
        &fx.plugin_dir(),
        "0.2.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &new_signer, &registry);

    let mut kernel = fx.kernel(Some(registry.clone()));
    kernel.update("demo").unwrap();
    let pending = plugin_view(&kernel, "demo")["pendingUpdate"].clone();
    assert_eq!(pending["trust"]["reset"], false);
    assert_eq!(pending["trust"]["reason"], "key-rotated");
    assert_eq!(pending["trust"]["publisherControlEpoch"], 1);
    assert_eq!(
        pending["trust"]["previousKeyFingerprint"],
        old_signer.fingerprint()
    );
    assert_eq!(pending["trust"]["keyFingerprint"], new_signer.fingerprint());

    kernel.confirm_update("demo").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["manifest"]["version"], "0.2.0");
    // 轮换不重置信任：授权仍在，可直接启用。
    assert_eq!(
        view["grantedPermissions"],
        serde_json::json!(["read-local"])
    );
    kernel.enable("demo").unwrap();
}

#[test]
fn publisher_change_also_resets_trust() {
    let fx = Fixture::new();
    let signer_a = PublisherSigner::generate();
    let signer_b = PublisherSigner::generate();
    let mut registry = registry_with("testpub", &signer_a);
    registry
        .register_publisher(
            "otherpub",
            "Other Publisher",
            "otherpub",
            signer_b.public_key_spki(),
            T0,
        )
        .unwrap();

    write_plugin(
        &fx.plugin_dir(),
        "0.1.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer_a, &registry);
    let mut kernel = fx.kernel(Some(registry.clone()));
    kernel.install("demo").unwrap();
    kernel.grant("demo", "read-local").unwrap();
    kernel.enable("demo").unwrap();

    write_plugin(
        &fx.plugin_dir(),
        "0.2.0",
        "otherpub",
        "otherpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer_b, &registry);
    kernel.update("demo").unwrap();
    let pending = plugin_view(&kernel, "demo")["pendingUpdate"].clone();
    assert_eq!(pending["trust"]["reset"], true);
    assert_eq!(pending["trust"]["reason"], "publisher-changed");
    assert_eq!(pending["trust"]["previousPublisherId"], "testpub");
    assert_eq!(pending["trust"]["publisherId"], "otherpub");

    kernel.confirm_update("demo").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["grantedPermissions"], serde_json::json!([]));
    assert_eq!(
        view["missingPermissions"],
        serde_json::json!(["read-local"])
    );
    assert_eq!(view["enabled"], false);
    kernel.enable("demo").unwrap();
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["enabled"], true);
    assert_eq!(view["degraded"], true);
    kernel.grant("demo", "read-local").unwrap();
    assert_eq!(plugin_view(&kernel, "demo")["degraded"], false);
}

#[test]
fn tampered_downgrade_and_staged_tamper_are_rejected() {
    let fx = Fixture::new();
    let signer = PublisherSigner::generate();
    let registry = registry_with("testpub", &signer);

    write_plugin(
        &fx.plugin_dir(),
        "0.1.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    let mut kernel = fx.kernel(Some(registry.clone()));
    kernel.install("demo").unwrap();
    kernel.grant("demo", "read-local").unwrap();
    kernel.enable("demo").unwrap();

    // 篡改更新包内容 → 验签失败，当前版本与事实不受影响。
    write_plugin(
        &fx.plugin_dir(),
        "0.2.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    fs::write(fx.plugin_dir().join("payload.js"), "// tampered\n").unwrap();
    let err = kernel.update("demo").unwrap_err();
    assert_eq!(err.code(), Some("signature.invalid"));
    assert!(facts_of(&kernel, "plugin.update.staged").is_empty());
    assert_eq!(plugin_view(&kernel, "demo")["manifest"]["version"], "0.1.0");
    assert_eq!(plugin_view(&kernel, "demo")["enabled"], true);
    assert!(!fx.data_dir.join("plugins-pending/demo").exists());

    // 同版本不升版本 → 拒绝更新（版本不可变）。
    write_plugin(
        &fx.plugin_dir(),
        "0.1.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    let err = kernel.update("demo").unwrap_err();
    assert!(
        err.to_string().contains("更新版本必须高于已安装版本"),
        "err={err}"
    );

    // 正常暂存后篡改暂存文件 → 确认时复核摘要失败。
    write_plugin(
        &fx.plugin_dir(),
        "0.2.0",
        "testpub",
        "testpub",
        &[("read-local", "只读便签")],
    );
    sign_plugin(&fx.plugin_dir(), &signer, &registry);
    kernel.update("demo").unwrap();
    fs::write(
        fx.data_dir.join("plugins-pending/demo/payload.js"),
        "// staged tamper\n",
    )
    .unwrap();
    let err = kernel.confirm_update("demo").unwrap_err();
    assert_eq!(err.code(), Some("update.staged-tampered"));
    let view = plugin_view(&kernel, "demo");
    assert_eq!(view["manifest"]["version"], "0.1.0");
    assert_eq!(view["enabled"], true);
    assert_eq!(view["pendingUpdate"]["manifest"]["version"], "0.2.0");
    assert!(facts_of(&kernel, "plugin.updated").is_empty());
    // 丢弃后清理暂存目录。
    kernel.discard_update("demo").unwrap();
    assert!(!fx.data_dir.join("plugins-pending/demo").exists());
    assert!(plugin_view(&kernel, "demo").get("pendingUpdate").is_none());
}
