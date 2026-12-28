//! 柜根身份服务扩展点（ADR 0116）：未注入 fail-closed；注入假实现走契约。

use std::path::Path;
use std::sync::Arc;

use hivepost_core::identity_signer::{
    IdentitySignature, IdentitySigner, IdentityView, IDENTITY_SERVICE_UNAVAILABLE,
};
use hivepost_core::kernel::Kernel;
use hivepost_core::KernelError;
use serde_json::json;
use tempfile::tempdir;

mod support;

fn fake_view() -> IdentityView {
    IdentityView {
        person_id: "pn_00000000000000000000000000000001".into(),
        person_public_key: "fake-root-key".into(),
        device_id: "dv_00000000000000000000000000000002".into(),
        device_ed25519: "fake-ed".into(),
        device_curve25519: "fake-curve".into(),
    }
}

struct FakeSigner;

impl IdentitySigner for FakeSigner {
    fn initialize(
        &self,
        _data_dir: &Path,
        _vmk: &[u8; 32],
        _now_ms: u64,
    ) -> Result<(IdentityView, bool), KernelError> {
        Ok((fake_view(), true))
    }

    fn identity(
        &self,
        _data_dir: &Path,
        _vmk: &[u8; 32],
    ) -> Result<Option<IdentityView>, KernelError> {
        Ok(Some(fake_view()))
    }

    fn sign(
        &self,
        _data_dir: &Path,
        _vmk: &[u8; 32],
        _message: &[u8],
    ) -> Result<IdentitySignature, KernelError> {
        Ok(IdentitySignature {
            person_id: fake_view().person_id,
            person_public_key: fake_view().person_public_key,
            signature: "fake-signature".into(),
        })
    }

    fn created_fact(&self, view: &IdentityView) -> Option<(&'static str, serde_json::Value)> {
        Some((
            "test.identity.created",
            json!({ "personId": view.person_id, "deviceId": view.device_id }),
        ))
    }
}

#[test]
fn sync_primary_init_fails_closed_without_identity_signer() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    std::fs::create_dir_all(&sources).unwrap();
    let mut kernel =
        Kernel::new(tmp.path().join("data"), sources, support::desktop_profile()).unwrap();
    kernel.vault_initialize("pass-12345678").unwrap();
    let err = kernel.sync_primary_init("pass-12345678").unwrap_err();
    assert_eq!(err.code(), Some(IDENTITY_SERVICE_UNAVAILABLE));
    assert!(!tmp.path().join("data/sync/state.sealed.json").exists());
}

#[test]
fn injected_fake_identity_signer_drives_sync_init_and_created_fact() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    std::fs::create_dir_all(&sources).unwrap();
    let mut kernel = Kernel::new(tmp.path().join("data"), sources, support::desktop_profile())
        .unwrap()
        .with_identity_signer(Arc::new(FakeSigner));
    kernel.vault_initialize("pass-12345678").unwrap();
    let view = kernel.sync_primary_init("pass-12345678").unwrap();
    assert_eq!(view.role, hivepost_core::sync::SyncRole::Primary);
    assert_eq!(
        view.person_id.as_deref(),
        Some("pn_00000000000000000000000000000001")
    );
    let facts = kernel.state().unwrap().facts;
    let created = facts
        .iter()
        .find(|f| f.kind == "test.identity.created")
        .expect("created_fact 应落日志");
    assert_eq!(
        created.payload["deviceId"],
        "dv_00000000000000000000000000000002"
    );
}
