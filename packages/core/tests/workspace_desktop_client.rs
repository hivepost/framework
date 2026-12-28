//! 桌面端工作区 E2EE 共享前置切片（ADR 0108 切片 A / ADR 0107 切片 B）：
//! 会话式 `WorkspaceClient` 门面与三项共享客户端能力的前置校验/错误语义。
//! 仅合成夹具；网络与真实 PG 流程由 `apps/server/tests/platform_workspace_client_e2e.rs` 覆盖。

use hivepost_core::workspace_vault::client::{DeviceBundle, RecoveryInput, WorkspaceClient};
use hivepost_core::workspace_vault::parse_device_credential;
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;

const DEVICE_BUNDLE_FORMAT: &str = "hivepost-workspace-device-bundle";
const CLIENT_SCHEMA: u32 = 1;
const WORKSPACE_ID: &str = "ws_01010101010101010101010101010101";

fn synthetic_bundle() -> DeviceBundle {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("workspace-v1")
        .join("device-credential-owner.json");
    let bytes = fs::read(fixture).unwrap();
    let credential = parse_device_credential(&bytes).unwrap();
    DeviceBundle {
        format: DEVICE_BUNDLE_FORMAT.to_string(),
        schema: CLIENT_SCHEMA,
        account_id: credential.account_id.clone(),
        device_id: credential.device_id.clone(),
        sig_public_key: credential.sig_public_key.clone(),
        kex_public_key: credential.kex_public_key.clone(),
        credential_sha256: credential.credential_sha256().unwrap(),
        label: credential.label.clone(),
        fingerprint: credential.fingerprint_hex().unwrap(),
        safety_code: credential.safety_code().unwrap(),
    }
}

#[test]
fn workspace_client_starts_locked_and_empty() {
    let tmp = tempdir().unwrap();
    let mut client = WorkspaceClient::new(None, tmp.path().to_path_buf(), None);
    client.load_state_if_exists().unwrap();
    assert!(client.state().is_none());
    client.set_login_credentials(Some("alice".into()), Some("pw".into()));
    client.set_keystore_password(Some("ks".into()));
    client.set_kit_password(Some("kit".into()));
    client.lock();
    assert!(client.state().is_none());
}

#[test]
fn add_device_to_workspace_rejects_bad_bundle_and_safety_code_without_network() {
    let tmp = tempdir().unwrap();
    let mut client = WorkspaceClient::new(None, tmp.path().to_path_buf(), None);
    let mut bad = synthetic_bundle();
    bad.format = "hivepost-unknown-bundle".to_string();
    let error = client
        .add_device_to_workspace(WORKSPACE_ID, &bad, &bad.safety_code, false, None)
        .unwrap_err();
    assert_eq!(error.code, "workspace.device-credential");

    let mut bundle = synthetic_bundle();
    let wrong_code = if bundle.safety_code.starts_with("0000") {
        "1111 2222 3333 4444 5555 6666 7777 8888 9999 aaaa"
    } else {
        "0000 0000 0000 0000 0000 0000 0000 0000 0000 0000"
    };
    let error = client
        .add_device_to_workspace(WORKSPACE_ID, &bundle, wrong_code, false, None)
        .unwrap_err();
    assert_eq!(error.code, "workspace.approval-denied");

    // 自洽校验失败同样在联网前拒绝，且不写任何本地文件。
    bundle.credential_sha256 = "ff".repeat(32);
    let error = client
        .add_device_to_workspace(WORKSPACE_ID, &bundle, &bundle.safety_code, false, None)
        .unwrap_err();
    assert_eq!(error.code, "workspace.device-credential");
    assert!(!tmp.path().join("workspace-client-state.json").exists());
}

#[test]
fn remove_device_and_set_role_validate_inputs_before_network() {
    let tmp = tempdir().unwrap();
    let mut client = WorkspaceClient::new(None, tmp.path().to_path_buf(), None);
    let codes = hivepost_core::workspace_vault::client::RecoveryCodes {
        recovery_code: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-G".to_string(),
        keeper_code: "1111-2222-3333-4444-5555-6666-7".to_string(),
    };
    let error = client
        .remove_device_from_workspace(WORKSPACE_ID, "not-a-device", &codes)
        .unwrap_err();
    assert_eq!(error.code, "workspace.directory");

    let account = "acct_01010101010101010101010101010101";
    let error = client
        .set_member_role(WORKSPACE_ID, account, "not-a-role")
        .unwrap_err();
    assert_eq!(error.code, "workspace.directory");
}

#[test]
fn desktop_facade_status_lock_and_recovery_input_validation() {
    let tmp = tempdir().unwrap();
    let mut client = WorkspaceClient::new_desktop(tmp.path().to_path_buf());
    let status = client.desktop_status().unwrap();
    assert_eq!(status["connected"], serde_json::json!(false));
    assert_eq!(status["hasLocalState"], serde_json::json!(false));
    assert_eq!(status["hasKeystore"], serde_json::json!(false));
    assert_eq!(status["unlocked"], serde_json::json!(false));
    assert_eq!(
        client.desktop_lock().unwrap()["locked"],
        serde_json::json!(true)
    );

    // 未连接时受限操作 fail-closed 返回稳定码 auth.required。
    let error = client
        .desktop_workspace_rotate(WORKSPACE_ID, None)
        .unwrap_err();
    assert_eq!(error.code, "auth.required");
    let error = client.desktop_workspace_list().unwrap_err();
    assert_eq!(error.code, "auth.required");
    let error = client
        .desktop_connect("ftp://example.invalid", "alice", "pw")
        .unwrap_err();
    assert_eq!(error.code, "workspace.cli");

    let inline = RecoveryInput::from_parts(None, Some(" recover "), Some(" keeper "))
        .unwrap()
        .unwrap();
    match inline {
        RecoveryInput::Inline {
            recovery_code,
            keeper_code,
        } => {
            assert_eq!(recovery_code, "recover");
            assert_eq!(keeper_code, "keeper");
        }
        _ => panic!("期望内联恢复输入"),
    }
    match RecoveryInput::from_parts(Some(" /tmp/codes.json "), None, None)
        .unwrap()
        .unwrap()
    {
        RecoveryInput::CodesPath(path) => assert_eq!(path, "/tmp/codes.json"),
        _ => panic!("期望文件路径恢复输入"),
    }
    assert!(RecoveryInput::from_parts(None, None, None)
        .unwrap()
        .is_none());
    assert_eq!(
        RecoveryInput::from_parts(None, Some("recover"), None)
            .unwrap_err()
            .code,
        "workspace.recovery"
    );
    assert_eq!(
        RecoveryInput::from_parts(Some("path"), Some("recover"), Some("keeper"))
            .unwrap_err()
            .code,
        "workspace.recovery"
    );
}
