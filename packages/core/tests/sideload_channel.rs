//! sideload 显式未验证通道（`SRC-01` / `SRC-02` / `SRC-03` / `SRC-04` / `SRC-08`，ADR 0070）：
//! - 预检只读：来源 / 产物哈希 / 权限 / 高风险能力 / 阻断项，不落文件、不写事实；
//! - `SRC-08`：`runs=remote-entry` 与远端数据位置不得侧载直装；
//! - 显式发起：安装必须携带确认页产物哈希，内容变化（哈希不符）即拒绝；
//! - 高风险能力：必须开发者模式逐项确认；
//! - 接受结论固定「未验证 · 本地检查通过」，默认关闭自动更新；配置信任根时仍强制验签。

mod support;
use hivepost_core::acceptance::STANDARD_VERSION;
use hivepost_core::kernel::Kernel;
use hivepost_core::publish::compute_artifact_sha256;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

fn base() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn seed_registry_path() -> PathBuf {
    base().join("fixtures/publisher-registry.json")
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

fn rewrite_manifest(dir: &Path, mutate: impl FnOnce(&mut Value)) {
    let path = dir.join("plugin.json");
    let mut manifest: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    mutate(&mut manifest);
    fs::write(&path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
}

/// 从种子 notes 复制一份独立的侧载目录；去掉种子签名/分发元数据（无关未配置信任根的场景）。
fn make_local_plugin(tmp: &Path, id: &str) -> PathBuf {
    let dir = tmp.join("sideload-src").join(id);
    copy_dir_all(&base().join("plugins/notes"), &dir);
    rewrite_manifest(&dir, |manifest| {
        manifest["id"] = json!(id);
        manifest["name"] = json!(format!("侧载测试插件 {id}"));
    });
    let _ = fs::remove_file(dir.join("publisher.sig.json"));
    let _ = fs::remove_file(dir.join("listing.json"));
    dir
}

fn install_facts(kernel: &Kernel) -> Vec<Value> {
    kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .filter(|fact| fact.kind == "plugin.installed")
        .map(|fact| fact.payload)
        .collect()
}

#[test]
fn preview_is_read_only_and_install_labels_unverified_local_check_passed() {
    let tmp = tempdir().unwrap();
    let dir = make_local_plugin(tmp.path(), "sideload-notes");
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        base().join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();

    let preview = kernel.sideload_preview(&dir).unwrap();
    assert_eq!(preview.id, "sideload-notes");
    assert_eq!(preview.runs, "local");
    assert_eq!(preview.signature_status, "unverified");
    assert_eq!(
        preview.signature_reason.as_deref(),
        Some("trust-root-not-configured")
    );
    assert_eq!(preview.publisher, None);
    assert_eq!(preview.conclusion, "未验证 · 本地检查通过");
    assert!(preview.local_check_passed);
    assert!(preview.eligible);
    assert!(preview.blockers.is_empty());
    assert!(preview.high_risk.is_empty());
    assert!(!preview.auto_update);
    assert_eq!(
        preview.artifact_sha256,
        compute_artifact_sha256(&dir).unwrap()
    );
    // 预检只读：不落文件、不写 plugin.installed。
    assert!(!data_dir.join("plugins/sideload-notes").exists());
    assert!(install_facts(&kernel).is_empty());

    kernel
        .install_sideload(&dir, &preview.artifact_sha256, false, &[])
        .unwrap();
    assert!(data_dir
        .join("plugins/sideload-notes/plugin.json")
        .is_file());
    assert!(install_facts(&kernel).len() == 1);

    let state = kernel.state().unwrap();
    let view = state
        .installed
        .iter()
        .find(|plugin| plugin.manifest.id == "sideload-notes")
        .unwrap();
    assert_eq!(view.source_type, "sideload");
    assert_eq!(view.publisher, None);
    assert_eq!(view.signature_status, "unverified");
    assert_eq!(view.conclusion, "未验证 · 本地检查通过");
    assert_eq!(
        view.artifact_sha256.as_deref(),
        Some(preview.artifact_sha256.as_str())
    );
    assert_eq!(view.standard_version.as_deref(), Some(STANDARD_VERSION));
    assert!(!view.auto_update);
    // 安装 ≠ 启用（BND-04）：侧载安装后仍是停用状态。
    assert!(!view.enabled);
    assert_eq!(view.status, "disabled");

    let fact = &install_facts(&kernel)[0];
    assert_eq!(fact["sourceType"], "sideload");
    assert_eq!(fact["conclusion"], "未验证 · 本地检查通过");
    assert_eq!(fact["autoUpdate"], false);
    assert_eq!(fact["origin"]["type"], "sideload");
    assert_eq!(
        fact["origin"]["artifactSha256"],
        preview.artifact_sha256.as_str()
    );
    assert_eq!(fact["origin"]["conclusion"], "未验证 · 本地检查通过");
    assert_eq!(fact["origin"]["signatureStatus"], "unverified");
    assert_eq!(fact["origin"]["autoUpdate"], false);
    assert_eq!(fact["origin"]["developerMode"], false);
    assert_eq!(fact["standardVersion"], STANDARD_VERSION);

    // 已安装同 id：预检提示已安装且不可再装，安装拒绝并保留原记录。
    let again = kernel.sideload_preview(&dir).unwrap();
    assert!(again.already_installed);
    assert!(again.same_as_installed);
    assert!(!again.eligible);
    let err = kernel
        .install_sideload(&dir, &again.artifact_sha256, false, &[])
        .unwrap_err();
    assert_eq!(err.code(), Some("sideload.already-installed"));
    assert_eq!(install_facts(&kernel).len(), 1);
}

#[test]
fn remote_entry_and_remote_data_are_refused_by_sideload() {
    let tmp = tempdir().unwrap();
    let dir = make_local_plugin(tmp.path(), "remote-notes");
    rewrite_manifest(&dir, |manifest| {
        manifest["runs"] = json!("remote-entry");
        manifest["needs"]["network"] = json!("required");
        manifest["permissions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "network", "why": "远程入口需要联网到运营者服务"}));
        manifest["data"] = json!({"where": "remote-vault", "operator": "测试运营者"});
        manifest["remoteEndpoint"] = json!("https://remote.example.test/api");
    });
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        base().join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();

    let preview = kernel.sideload_preview(&dir).unwrap();
    assert!(!preview.eligible);
    assert!(!preview.local_check_passed);
    assert_eq!(preview.conclusion, "未验证 · 本地检查未通过");
    assert_eq!(
        preview.remote_endpoint.as_deref(),
        Some("https://remote.example.test/api")
    );
    assert!(preview
        .blockers
        .iter()
        .any(|blocker| blocker.code == "sideload.remote-entry-forbidden"));
    assert!(preview
        .blockers
        .iter()
        .any(|blocker| blocker.code == "sideload.remote-data-forbidden"));

    // 即便确认页哈希正确，安装仍按 SRC-08 拒绝，且不落文件、不写事实。
    let err = kernel
        .install_sideload(&dir, &preview.artifact_sha256, true, &[])
        .unwrap_err();
    assert_eq!(err.code(), Some("sideload.remote-entry-forbidden"));
    assert!(err.to_string().contains("SRC-08"));
    assert!(!data_dir.join("plugins/remote-notes").exists());
    assert!(install_facts(&kernel).is_empty());
}

#[test]
fn install_requires_matching_confirmation_hash() {
    let tmp = tempdir().unwrap();
    let dir = make_local_plugin(tmp.path(), "hash-notes");
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        base().join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    let preview = kernel.sideload_preview(&dir).unwrap();

    // 缺少确认页哈希：拒绝。
    let err = kernel.install_sideload(&dir, "", false, &[]).unwrap_err();
    assert_eq!(err.code(), Some("sideload.artifact-mismatch"));

    // 预检后内容发生变化：旧哈希不再匹配，拒绝（SRC-02 预检页与安装对象一致）。
    let app = dir.join("app/index.js");
    let mut code = fs::read_to_string(&app).unwrap();
    code.push_str("\n// changed after preview\n");
    fs::write(&app, code).unwrap();
    let err = kernel
        .install_sideload(&dir, &preview.artifact_sha256, false, &[])
        .unwrap_err();
    assert_eq!(err.code(), Some("sideload.artifact-mismatch"));
    assert!(err.to_string().contains("不一致"));
    assert!(!data_dir.join("plugins/hash-notes").exists());
    assert!(install_facts(&kernel).is_empty());
}

#[test]
fn high_risk_capabilities_require_developer_mode_and_per_item_confirmation() {
    let tmp = tempdir().unwrap();
    let dir = make_local_plugin(tmp.path(), "risky-notes");
    rewrite_manifest(&dir, |manifest| {
        manifest["permissions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "network", "why": "把用户选择的便签同步到自建服务"}));
        manifest["permissions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "export-external", "why": "把摘要复制到外部应用"}));
    });
    let data_dir = tmp.path().join("data");
    let mut kernel = Kernel::new(
        data_dir.clone(),
        base().join("plugins"),
        support::desktop_profile(),
    )
    .unwrap();
    let preview = kernel.sideload_preview(&dir).unwrap();
    assert!(preview.eligible);
    let risk_ids: Vec<&str> = preview
        .high_risk
        .iter()
        .map(|risk| risk.id.as_str())
        .collect();
    assert_eq!(risk_ids, vec!["network", "export-external"]);
    // 风险同时标在权限清单上，便于确认页逐项展示。
    assert!(preview
        .permissions
        .iter()
        .filter(|perm| perm.id == "network" || perm.id == "export-external")
        .all(|perm| perm.high_risk));
    assert!(preview
        .permissions
        .iter()
        .filter(|perm| perm.id != "network" && perm.id != "export-external")
        .all(|perm| !perm.high_risk));

    // 未进入开发者模式：拒绝。
    let err = kernel
        .install_sideload(
            &dir,
            &preview.artifact_sha256,
            false,
            &["network".into(), "export-external".into()],
        )
        .unwrap_err();
    assert_eq!(err.code(), Some("sideload.high-risk-permission"));
    assert!(err.to_string().contains("开发者模式"));
    assert!(!data_dir.join("plugins/risky-notes").exists());

    // 开发者模式但缺项确认：拒绝，并列出未确认项。
    let err = kernel
        .install_sideload(&dir, &preview.artifact_sha256, true, &["network".into()])
        .unwrap_err();
    assert_eq!(err.code(), Some("sideload.high-risk-permission"));
    assert!(err.to_string().contains("export-external"));
    assert!(!data_dir.join("plugins/risky-notes").exists());
    assert!(install_facts(&kernel).is_empty());

    // 开发者模式 + 逐项确认：安装成功，事实记录确认明细。
    kernel
        .install_sideload(
            &dir,
            &preview.artifact_sha256,
            true,
            &["network".into(), "export-external".into()],
        )
        .unwrap();
    let fact = &install_facts(&kernel)[0];
    assert_eq!(fact["developerMode"], true);
    assert_eq!(fact["origin"]["developerMode"], true);
    assert_eq!(
        fact["highRiskConfirmed"],
        json!(["network", "export-external"])
    );
    assert_eq!(fact["conclusion"], "未验证 · 本地检查通过");
    // 授权并不因确认而自动授予：权限仍需逐个 grant。
    let view = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|plugin| plugin.manifest.id == "risky-notes")
        .unwrap();
    assert!(view.granted_permissions.is_empty());
    assert_eq!(view.missing_permissions.len(), 3);
}

#[test]
fn trust_root_still_enforced_for_sideload_and_conclusion_stays_unverified() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");

    // 1) 缺少签名 / 分发元数据：配置信任根后强制验签，拒绝且不落文件、不写事实。
    let unsigned = make_local_plugin(tmp.path(), "unsigned-notes");
    let mut guarded = Kernel::new(
        data_dir.clone(),
        base().join("plugins"),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    let preview = guarded.sideload_preview(&unsigned).unwrap();
    assert!(!preview.eligible);
    assert_eq!(preview.signature_status, "unverified");
    assert_eq!(
        preview.signature_reason.as_deref(),
        Some("signature.missing")
    );
    assert!(preview
        .blockers
        .iter()
        .any(|blocker| blocker.code == "signature.missing"));
    let err = guarded
        .install_sideload(&unsigned, &preview.artifact_sha256, false, &[])
        .unwrap_err();
    assert_eq!(err.code(), Some("signature.missing"));
    assert!(!data_dir.join("plugins/unsigned-notes").exists());
    assert!(install_facts(&guarded).is_empty());

    // 2) 已由注册发布者签名的包：验签通过、记录发布者；但接受结论仍只标未验证 · 本地检查通过（SRC-04）。
    let data_dir2 = tmp.path().join("data2");
    let signed_src = tmp.path().join("signed-sideload");
    copy_dir_all(&base().join("plugins/notes"), &signed_src);
    let mut kernel = Kernel::new(
        data_dir2.clone(),
        base().join("plugins"),
        support::desktop_profile(),
    )
    .unwrap()
    .with_publisher_registry_file(&seed_registry_path())
    .unwrap();
    let preview = kernel.sideload_preview(&signed_src).unwrap();
    assert!(preview.eligible, "blockers={:?}", preview.blockers);
    assert_eq!(preview.signature_status, "verified");
    assert_eq!(preview.publisher.as_deref(), Some("hivepost"));
    assert_eq!(preview.conclusion, "未验证 · 本地检查通过");
    assert!(preview.high_risk.is_empty());
    kernel
        .install_sideload(&signed_src, &preview.artifact_sha256, false, &[])
        .unwrap();
    let view = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|plugin| plugin.manifest.id == "notes")
        .unwrap();
    assert_eq!(view.source_type, "sideload");
    assert_eq!(view.publisher.as_deref(), Some("hivepost"));
    assert_eq!(view.signature_status, "verified");
    assert_eq!(view.conclusion, "未验证 · 本地检查通过");
    assert_eq!(view.signature_status, "verified");
    let fact = &install_facts(&kernel)[0];
    assert_eq!(fact["signature"]["conclusion"], "verified");
    assert_eq!(fact["signature"]["publisherId"], "hivepost");
    assert_eq!(fact["conclusion"], "未验证 · 本地检查通过");
}
