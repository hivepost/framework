//! 工作区保险柜格式/纯密码学层测试（S1 切片 1，ADR 0102）。
//! 不依赖数据库或网络；夹具加载测试见 `workspace_vault_fixtures.rs`。

use hivepost_core::workspace_vault::*;
use hivepost_core::KernelError;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

const WORKSPACE: &str = "ws_unit_e2ee";
const OWNER_ACCOUNT: &str = "acct_unit_owner";
const EDITOR_ACCOUNT: &str = "acct_unit_editor";
const OWNER_DEVICE: &str = "dv_11111111111111111111111111111111";
const EDITOR_DEVICE: &str = "dv_22222222222222222222222222222222";
const OTHER_DEVICE: &str = "dv_33333333333333333333333333333333";
const OWNER_ROOT_SECRET: &str = "1100000000000000000000000000000000000000000000000000000000000000";
const OWNER_SIG_SECRET: &str = "1300000000000000000000000000000000000000000000000000000000000000";
const OWNER_KEX_SECRET: &str = "1400000000000000000000000000000000000000000000000000000000000000";
const EDITOR_SIG_SECRET: &str = "2300000000000000000000000000000000000000000000000000000000000000";
const EDITOR_KEX_SECRET: &str = "2400000000000000000000000000000000000000000000000000000000000000";
const WK: [u8; 32] = [0x5a; 32];
const WK2: [u8; 32] = [0x6b; 32];

fn assert_code<T>(result: Result<T, KernelError>, code: &str) {
    match result {
        Ok(_) => panic!("expected error {code}, got Ok(())"),
        Err(error) => assert_eq!(error.code(), Some(code), "unexpected error: {error}"),
    }
}

fn keys() -> (AccountRoot, DeviceKeys, DeviceKeys) {
    (
        AccountRoot::from_secret_hex(OWNER_ROOT_SECRET).unwrap(),
        DeviceKeys::from_secret_hex(OWNER_SIG_SECRET, OWNER_KEX_SECRET).unwrap(),
        DeviceKeys::from_secret_hex(EDITOR_SIG_SECRET, EDITOR_KEX_SECRET).unwrap(),
    )
}

fn credential_for(
    root: &AccountRoot,
    account_id: &str,
    device_id: &str,
    device: &DeviceKeys,
    label: &str,
) -> DeviceCredential {
    root.issue_credential(&DeviceCredentialParams {
        account_id: account_id.to_string(),
        device_id: device_id.to_string(),
        sig_public_key: device.sig_public_key_hex(),
        kex_public_key: device.kex_public_key_hex(),
        label: label.to_string(),
        issued_at_ms: 1_760_000_000_000,
        expires_at_ms: None,
    })
    .unwrap()
}

fn member_for(credential: &DeviceCredential, role: &str) -> DirectoryMember {
    DirectoryMember {
        member_id: credential.account_id.clone(),
        account_id: credential.account_id.clone(),
        role: role.to_string(),
        status: "active".to_string(),
        devices: vec![DirectoryDevice {
            device_id: credential.device_id.clone(),
            sig_public_key: credential.sig_public_key.clone(),
            kex_public_key: credential.kex_public_key.clone(),
            credential_sha256: credential.credential_sha256().unwrap(),
        }],
    }
}

#[allow(clippy::too_many_arguments)]
fn signed_directory(
    version: u64,
    previous: Option<String>,
    key_epoch: u64,
    rotation_state: &str,
    rotation: Option<RotationInfo>,
    members: Vec<DirectoryMember>,
    signer_device_id: &str,
    signer_secret_hex: &str,
) -> Result<WorkspaceDirectory, KernelError> {
    let mut dir = WorkspaceDirectory {
        format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: WORKSPACE.to_string(),
        version,
        previous_sha256: previous,
        key_epoch,
        rotation_state: rotation_state.to_string(),
        rotation,
        members,
        issued_at_ms: 1_760_000_000_000 + version * 1_000,
        signer_device_id: signer_device_id.to_string(),
        signature: String::new(),
    };
    dir.sign(signer_secret_hex)?;
    Ok(dir)
}

fn raw_directory(members: Vec<DirectoryMember>) -> WorkspaceDirectory {
    WorkspaceDirectory {
        format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: WORKSPACE.to_string(),
        version: 1,
        previous_sha256: None,
        key_epoch: 1,
        rotation_state: "steady".to_string(),
        rotation: None,
        members,
        issued_at_ms: 1,
        signer_device_id: OWNER_DEVICE.to_string(),
        signature: "0".repeat(128),
    }
}

fn owner_directory(epoch: u64) -> (WorkspaceDirectory, DeviceCredential, DeviceCredential) {
    let (root, owner_device, editor_device) = keys();
    let owner_cred = credential_for(&root, OWNER_ACCOUNT, OWNER_DEVICE, &owner_device, "owner");
    let editor_cred = credential_for(
        &root,
        EDITOR_ACCOUNT,
        EDITOR_DEVICE,
        &editor_device,
        "editor",
    );
    let dir = signed_directory(
        1,
        None,
        epoch,
        "steady",
        None,
        vec![
            member_for(&owner_cred, "workspace_owner"),
            member_for(&editor_cred, "workspace_editor"),
        ],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    (dir, owner_cred, editor_cred)
}

fn seal_input(epoch: u64, recipient_kex: &str) -> EnvelopeSealInput {
    EnvelopeSealInput {
        workspace_id: WORKSPACE.to_string(),
        member_id: OWNER_ACCOUNT.to_string(),
        device_id: OWNER_DEVICE.to_string(),
        key_epoch: epoch,
        recipient_kex_public_key_hex: recipient_kex.to_string(),
        sender_device_id: OWNER_DEVICE.to_string(),
        created_at_ms: 1_760_000_500_000,
    }
}

fn deterministic_envelope_material(seed: &str) -> EnvelopeSealMaterial {
    EnvelopeSealMaterial {
        envelope_id: format!("we_{}", seed.repeat(16)),
        ephemeral_secret_hex: seed.repeat(32),
        nonce_hex: seed.repeat(12),
    }
}

#[test]
fn jcs_domain_separation_hex_and_id_rules_are_fail_closed() {
    let a = json!({"b": 1, "a": [true, null, "中文"], "n": 42});
    let b = json!({"n": 42, "a": [true, null, "中文"], "b": 1});
    let canonical_a = canonicalize_value(&a).unwrap();
    let canonical_b = canonicalize_value(&b).unwrap();
    assert_eq!(canonical_a, canonical_b);
    assert_eq!(
        String::from_utf8(canonical_a.clone()).unwrap(),
        "{\"a\":[true,null,\"中文\"],\"b\":1,\"n\":42}"
    );
    assert!(canonicalize_value(&json!({"n": 1.5})).is_err());

    let credential_msg = domain_separated_message(DOMAIN_DEVICE_CREDENTIAL, b"{}");
    let directory_msg = domain_separated_message(DOMAIN_WORKSPACE_DIRECTORY, b"{}");
    assert_ne!(credential_msg, directory_msg);
    assert!(credential_msg.ends_with(b"\n{}"));
    assert_eq!(
        domain_separated_hash_hex(DOMAIN_DEVICE_FINGERPRINT, b"{}"),
        sha256_hex(&domain_separated_message(DOMAIN_DEVICE_FINGERPRINT, b"{}"))
    );
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // objectKey 语法
    for valid in [
        "record/abc",
        "version/commit-1.2:3",
        "asset/a_b",
        "evidence/e-1",
        "fact/f1",
        "sync/s1",
        "other/o1",
    ] {
        validate_object_key(valid).unwrap();
    }
    for invalid in [
        "",
        "record/",
        "/abc",
        "unknown/abc",
        "record/a/b",
        "record/..",
        "record/a..b",
        "record/a b",
        "record/a\0b",
        &format!("record/{}", "a".repeat(161)),
    ] {
        assert_code(validate_object_key(invalid), "workspace.object");
    }
}

#[test]
fn device_credential_signature_fingerprint_stability_and_tamper_rejection() {
    let (root, owner_device, editor_device) = keys();
    let cred = credential_for(
        &root,
        OWNER_ACCOUNT,
        OWNER_DEVICE,
        &owner_device,
        "我的合成设备",
    );
    root.verify_credential(&cred).unwrap();
    cred.validate_shape().unwrap();
    assert_eq!(cred.device_id, OWNER_DEVICE);
    assert_eq!(cred.expires_at_ms, None);

    let encoded = cred.canonical_json().unwrap();
    let parsed = parse_device_credential(&encoded).unwrap();
    assert_eq!(parsed, cred);
    assert_eq!(parsed.canonical_json().unwrap(), encoded);

    let fingerprint = cred.fingerprint_hex().unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(fingerprint, parsed.fingerprint_hex().unwrap());
    assert_eq!(fingerprint, cred.fingerprint_hex().unwrap());
    let safety = cred.safety_code().unwrap();
    assert_eq!(safety.split(' ').count(), 10);
    assert!(safety.split(' ').all(|group| group.len() == 4));
    assert_eq!(safety.replace(' ', ""), fingerprint[..40]);
    let qr = cred.qr_payload().unwrap();
    assert!(qr.contains("\"format\":\"hivepost-device-qr\""));
    assert!(qr.contains(&fingerprint));

    // 错误账号根签名
    let other_root = AccountRoot::from_secret_hex(
        "2200000000000000000000000000000000000000000000000000000000000000",
    )
    .unwrap();
    assert_code(
        other_root.verify_credential(&cred),
        "workspace.device-credential",
    );

    // 篡改任一字段均拒绝
    let mut tampered = cred.clone();
    tampered.label = "篡改设备名".to_string();
    assert_code(
        tampered.verify_signature(&root.public_key_hex()),
        "workspace.device-credential",
    );
    let mut tampered = cred.clone();
    tampered.expires_at_ms = Some(1_760_000_100_000);
    assert_code(
        tampered.verify_signature(&root.public_key_hex()),
        "workspace.device-credential",
    );
    let mut tampered = cred.clone();
    tampered.kex_public_key = editor_device.kex_public_key_hex();
    assert_code(
        tampered.verify_signature(&root.public_key_hex()),
        "workspace.device-credential",
    );
    let mut tampered = cred.clone();
    tampered.account_root_signature = "0".repeat(128);
    assert_code(
        tampered.verify_signature(&root.public_key_hex()),
        "workspace.device-credential",
    );
    // 大写 hex 不接受
    let mut upper = cred.clone();
    upper.sig_public_key = upper.sig_public_key.to_ascii_uppercase();
    assert_code(upper.validate_shape(), "workspace.device-credential");

    // 未知字段/超长 label/越界有效期
    let mut value = serde_json::to_value(&cred).unwrap();
    value["unknownField"] = json!(true);
    assert_code(
        parse_device_credential(&canonicalize_value(&value).unwrap()),
        "workspace.device-credential",
    );
    let mut long = cred.clone();
    long.label = "设".repeat(121);
    assert_code(long.validate_shape(), "workspace.device-credential");
    let mut long_ok = cred.clone();
    long_ok.label = "设".repeat(120);
    assert_code(
        long_ok.verify_signature(&root.public_key_hex()),
        "workspace.device-credential",
    );
    let long_issue = root.issue_credential(&DeviceCredentialParams {
        account_id: OWNER_ACCOUNT.to_string(),
        device_id: OWNER_DEVICE.to_string(),
        sig_public_key: owner_device.sig_public_key_hex(),
        kex_public_key: owner_device.kex_public_key_hex(),
        label: "设".repeat(120),
        issued_at_ms: 1_760_000_000_000,
        expires_at_ms: Some(1_760_000_000_001),
    });
    long_issue.unwrap();
    assert_code(
        root.issue_credential(&DeviceCredentialParams {
            account_id: OWNER_ACCOUNT.to_string(),
            device_id: OWNER_DEVICE.to_string(),
            sig_public_key: owner_device.sig_public_key_hex(),
            kex_public_key: owner_device.kex_public_key_hex(),
            label: "x".to_string(),
            issued_at_ms: 100,
            expires_at_ms: Some(100),
        }),
        "workspace.device-credential",
    );
    let mut bad_format = cred.clone();
    bad_format.format = "hivepost-device-credential-v2".to_string();
    assert_code(bad_format.validate_shape(), "workspace.unsupported");
    let mut bad_schema = cred;
    bad_schema.schema = 2;
    assert_code(bad_schema.validate_shape(), "workspace.unsupported");
}

#[test]
fn directory_chain_version_epoch_authority_and_shape_rules() {
    let (root, owner_device, editor_device) = keys();
    let owner_cred = credential_for(&root, OWNER_ACCOUNT, OWNER_DEVICE, &owner_device, "owner");
    let editor_cred = credential_for(
        &root,
        EDITOR_ACCOUNT,
        EDITOR_DEVICE,
        &editor_device,
        "editor",
    );
    let owner_member = member_for(&owner_cred, "workspace_owner");
    let editor_member = member_for(&editor_cred, "workspace_editor");

    let v1 = signed_directory(
        1,
        None,
        1,
        "steady",
        None,
        vec![owner_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    let v1_bytes = v1.canonical_json().unwrap();
    let parsed = parse_workspace_directory(&v1_bytes).unwrap();
    assert_eq!(parsed, v1);
    assert_eq!(parsed.canonical_json().unwrap(), v1_bytes);
    verify_directory_chain(None, &v1).unwrap();
    let v1_sha = v1.directory_sha256().unwrap();

    // 签名伪造/篡改
    let mut bad_sig = v1.clone();
    bad_sig.issued_at_ms += 1;
    assert_code(bad_sig.verify_signature(), "workspace.directory");
    assert_code(
        verify_directory_chain(None, &bad_sig),
        "workspace.directory",
    );
    let mut tamper = v1.clone();
    tamper.workspace_id = "ws_other_e2ee".to_string();
    assert_code(tamper.verify_signature(), "workspace.directory");
    let mut tamper = v1.clone();
    tamper.key_epoch = 2;
    assert_code(tamper.verify_signature(), "workspace.directory");
    let mut tamper = v1.clone();
    tamper.version = 2;
    tamper.previous_sha256 = Some("00".repeat(32));
    assert_code(tamper.verify_signature(), "workspace.directory");
    let mut tamper = v1.clone();
    tamper.signer_device_id = EDITOR_DEVICE.to_string();
    assert_code(tamper.verify_signature(), "workspace.directory");
    let mut tamper = v1.clone();
    tamper.members[0].devices[0].credential_sha256 = "00".repeat(32);
    assert_code(tamper.verify_signature(), "workspace.directory");

    // 签名者必须是 Owner/Admin 设备
    assert_code(
        signed_directory(
            1,
            None,
            1,
            "steady",
            None,
            vec![owner_member.clone(), editor_member.clone()],
            EDITOR_DEVICE,
            &editor_device.sig_secret_hex(),
        ),
        "workspace.directory",
    );
    // 至少一个带设备的 active owner
    let viewer_member = member_for(&owner_cred, "workspace_viewer");
    assert_code(
        signed_directory(
            1,
            None,
            1,
            "steady",
            None,
            vec![viewer_member],
            OWNER_DEVICE,
            &owner_device.sig_secret_hex(),
        ),
        "workspace.directory",
    );
    // memberId != accountId / 重复设备 / 非法角色或状态
    let mut bad_member = owner_member.clone();
    bad_member.member_id = "acct_other".to_string();
    assert_code(
        raw_directory(vec![bad_member.clone()]).validate_shape(),
        "workspace.directory",
    );
    assert_code(
        WorkspaceDirectory {
            format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
            schema: 1,
            workspace_id: WORKSPACE.to_string(),
            version: 1,
            previous_sha256: None,
            key_epoch: 1,
            rotation_state: "steady".to_string(),
            rotation: None,
            members: vec![owner_member.clone(), owner_member.clone()],
            issued_at_ms: 1,
            signer_device_id: OWNER_DEVICE.to_string(),
            signature: "0".repeat(128),
        }
        .validate_shape(),
        "workspace.directory",
    );
    let mut wrong_role = owner_member.clone();
    wrong_role.role = "workspace_superuser".to_string();
    assert_code(
        raw_directory(vec![wrong_role]).validate_shape(),
        "workspace.directory",
    );
    let mut wrong_status = owner_member.clone();
    wrong_status.status = "removed".to_string();
    assert_code(
        raw_directory(vec![wrong_status]).validate_shape(),
        "workspace.directory",
    );

    // v2：添加 editor
    let v2 = signed_directory(
        2,
        Some(v1_sha.clone()),
        1,
        "steady",
        None,
        vec![owner_member.clone(), editor_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    verify_directory_chain(Some(&v1), &v2).unwrap();

    // 版本回滚、跳号、分叉、错误 previous
    assert_code(
        verify_directory_chain(Some(&v2), &v1),
        "workspace.directory",
    );
    let v3_skip = signed_directory(
        4,
        Some(v2.directory_sha256().unwrap()),
        1,
        "steady",
        None,
        vec![owner_member.clone(), editor_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    assert_code(
        verify_directory_chain(Some(&v2), &v3_skip),
        "workspace.directory",
    );
    let v3_fork = signed_directory(
        3,
        Some(v1_sha.clone()),
        1,
        "steady",
        None,
        vec![owner_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    assert_code(
        verify_directory_chain(Some(&v2), &v3_fork),
        "workspace.directory",
    );
    // 新设备注入：签名者不在前序目录
    let other_device = DeviceKeys::from_secret_hex(
        "7300000000000000000000000000000000000000000000000000000000000000",
        "7400000000000000000000000000000000000000000000000000000000000000",
    )
    .unwrap();
    let other_cred = credential_for(
        &root,
        "acct_unit_other",
        OTHER_DEVICE,
        &other_device,
        "other",
    );
    let injected = signed_directory(
        3,
        Some(v2.directory_sha256().unwrap()),
        1,
        "steady",
        None,
        vec![
            owner_member.clone(),
            editor_member.clone(),
            member_for(&other_cred, "workspace_admin"),
        ],
        OTHER_DEVICE,
        &other_device.sig_secret_hex(),
    )
    .unwrap();
    assert_code(
        verify_directory_chain(Some(&v2), &injected),
        "workspace.directory",
    );

    // steady→steady 改 epoch 拒绝
    let epoch_jump = signed_directory(
        3,
        Some(v2.directory_sha256().unwrap()),
        2,
        "steady",
        None,
        vec![owner_member.clone(), editor_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    assert_code(
        verify_directory_chain(Some(&v2), &epoch_jump),
        "workspace.key-epoch",
    );

    // steady→pending（移除 editor，目标 epoch 2）
    let pending = signed_directory(
        3,
        Some(v2.directory_sha256().unwrap()),
        1,
        "pending",
        Some(RotationInfo {
            target_epoch: 2,
            initiated_by_device_id: OWNER_DEVICE.to_string(),
            reason: "member_removed".to_string(),
        }),
        vec![owner_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    verify_directory_chain(Some(&v2), &pending).unwrap();
    let pending_sha = pending.directory_sha256().unwrap();
    // pending 非法原因 / targetEpoch
    let mut bad_rotation = pending.clone();
    bad_rotation.rotation.as_mut().unwrap().reason = "whatever".to_string();
    assert_code(bad_rotation.validate_shape(), "workspace.directory");
    let mut bad_target = pending.clone();
    bad_target.rotation.as_mut().unwrap().target_epoch = 3;
    assert_code(bad_target.validate_shape(), "workspace.directory");
    // pending→pending 拒绝
    let pending_again = signed_directory(
        4,
        Some(pending_sha.clone()),
        1,
        "pending",
        Some(RotationInfo {
            target_epoch: 2,
            initiated_by_device_id: OWNER_DEVICE.to_string(),
            reason: "explicit_rotate".to_string(),
        }),
        vec![owner_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    assert_code(
        verify_directory_chain(Some(&pending), &pending_again),
        "workspace.key-epoch",
    );
    // pending→steady 错 epoch 拒绝
    let wrong_epoch_done = signed_directory(
        4,
        Some(pending_sha.clone()),
        1,
        "steady",
        None,
        vec![owner_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    assert_code(
        verify_directory_chain(Some(&pending), &wrong_epoch_done),
        "workspace.key-epoch",
    );
    let done = signed_directory(
        4,
        Some(pending_sha),
        2,
        "steady",
        None,
        vec![owner_member.clone()],
        OWNER_DEVICE,
        &owner_device.sig_secret_hex(),
    )
    .unwrap();
    verify_directory_chain(Some(&pending), &done).unwrap();

    // 数量上限：17 个设备
    let mut too_many_member = owner_member;
    for i in 0..16u8 {
        let device_id = format!("dv_{:032x}", 0x1000u128 + i as u128);
        let inactive_ok = DirectoryDevice {
            device_id,
            sig_public_key: owner_cred.sig_public_key.clone(),
            kex_public_key: owner_cred.kex_public_key.clone(),
            credential_sha256: owner_cred.credential_sha256().unwrap(),
        };
        too_many_member.devices.push(inactive_ok);
    }
    assert_code(
        raw_directory(vec![too_many_member]).validate_shape(),
        "workspace.directory",
    );
}

#[test]
fn envelope_roundtrip_tamper_and_directory_authorization_rules() {
    let (directory, _, _) = owner_directory(1);
    let (_, owner_device, editor_device) = keys();
    let input = seal_input(1, &owner_device.kex_public_key_hex());
    let envelope = seal_workspace_key_envelope_with_material(
        &input,
        &WK,
        &owner_device.sig_secret_hex(),
        &deterministic_envelope_material("aa"),
    )
    .unwrap();
    let bytes = envelope.canonical_json().unwrap();
    let parsed = parse_workspace_key_envelope(&bytes).unwrap();
    assert_eq!(parsed, envelope);
    assert_eq!(parsed.canonical_json().unwrap(), bytes);
    assert_eq!(
        envelope.key_commitment,
        workspace_key_commitment(&WK, WORKSPACE, 1)
    );
    assert_eq!(envelope.ciphertext.len(), 96);

    verify_envelope_for_directory(&envelope, &directory).unwrap();
    let opened = open_workspace_key_envelope_for_directory(
        &envelope,
        &owner_device.kex_secret_hex(),
        &directory,
    )
    .unwrap();
    assert_eq!(opened, WK);

    // 错收件人私钥
    assert_code(
        open_workspace_key_envelope_for_directory(
            &envelope,
            &editor_device.kex_secret_hex(),
            &directory,
        ),
        "workspace.key-envelope",
    );
    // 错 epoch 期望
    let expectations = EnvelopeExpectations {
        workspace_id: WORKSPACE,
        member_id: OWNER_ACCOUNT,
        device_id: OWNER_DEVICE,
        key_epoch: 2,
        sender_device_id: OWNER_DEVICE,
        recipient_kex_public_key_hex: &owner_device.kex_public_key_hex(),
    };
    assert_code(
        open_workspace_key_envelope(
            &envelope,
            &owner_device.kex_secret_hex(),
            &expectations,
            &owner_device.sig_public_key_hex(),
        ),
        "workspace.key-envelope",
    );
    // 错发送者公钥
    let expectations = EnvelopeExpectations {
        workspace_id: WORKSPACE,
        member_id: OWNER_ACCOUNT,
        device_id: OWNER_DEVICE,
        key_epoch: 1,
        sender_device_id: OWNER_DEVICE,
        recipient_kex_public_key_hex: &owner_device.kex_public_key_hex(),
    };
    assert_code(
        open_workspace_key_envelope(
            &envelope,
            &owner_device.kex_secret_hex(),
            &expectations,
            &editor_device.sig_public_key_hex(),
        ),
        "workspace.key-envelope",
    );

    // 篡改字段：逐项修改并重新序列化
    let mut tamper = envelope.clone();
    tamper.member_id = "acct_unit_other".to_string();
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.device_id = OTHER_DEVICE.to_string();
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.key_epoch = 2;
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.sender_device_id = EDITOR_DEVICE.to_string();
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.created_at_ms += 1;
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.nonce = "00".repeat(12);
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    let flipped = if tamper.ciphertext.starts_with('0') {
        '1'
    } else {
        '0'
    };
    tamper.ciphertext.replace_range(0..1, &flipped.to_string());
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.key_commitment = "0".repeat(64);
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.recipient_key_agreement_public_key = editor_device.kex_public_key_hex();
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.workspace_id = "ws_other_e2ee".to_string();
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.envelope_id = format!("we_{}", "ff".repeat(16));
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.ephemeral_public_key = editor_device.kex_public_key_hex();
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.key-envelope",
    );
    let mut tamper = envelope.clone();
    tamper.crypto_suite = "x25519-hkdf-sha256-aes256gcm-v2".to_string();
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.unsupported",
    );
    let mut tamper = envelope.clone();
    tamper.format = "hivepost-workspace-key-envelope-v2".to_string();
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.unsupported",
    );
    let mut tamper = envelope.clone();
    tamper.schema = 2;
    assert_code(
        verify_envelope_for_directory(&tamper, &directory),
        "workspace.unsupported",
    );

    // 未知字段与超 16 KiB 信封
    let mut value = serde_json::to_value(&envelope).unwrap();
    value["unexpected"] = json!(1);
    assert_code(
        parse_workspace_key_envelope(&canonicalize_value(&value).unwrap()),
        "workspace.key-envelope",
    );
    let mut big = bytes.clone();
    big.resize(MAX_ENVELOPE_BYTES + 1, b' ');
    assert_code(parse_workspace_key_envelope(&big), "workspace.key-envelope");

    // 目录中不存在的接收设备 / 编辑器发送者
    let mut removed_directory = directory.clone();
    removed_directory
        .members
        .retain(|m| m.account_id == OWNER_ACCOUNT);
    let editor_input = EnvelopeSealInput {
        member_id: EDITOR_ACCOUNT.to_string(),
        device_id: EDITOR_DEVICE.to_string(),
        sender_device_id: EDITOR_DEVICE.to_string(),
        recipient_kex_public_key_hex: editor_device.kex_public_key_hex(),
        ..input.clone()
    };
    let editor_envelope = seal_workspace_key_envelope_with_material(
        &editor_input,
        &WK,
        &editor_device.sig_secret_hex(),
        &deterministic_envelope_material("ab"),
    )
    .unwrap();
    assert_code(
        verify_envelope_for_directory(&editor_envelope, &directory),
        "workspace.key-envelope",
    );

    // pending 目录允许目标 epoch 信封
    let (root, owner_device2, _) = keys();
    let owner_cred = credential_for(&root, OWNER_ACCOUNT, OWNER_DEVICE, &owner_device2, "owner");
    let pending = signed_directory(
        2,
        Some(directory.directory_sha256().unwrap()),
        1,
        "pending",
        Some(RotationInfo {
            target_epoch: 2,
            initiated_by_device_id: OWNER_DEVICE.to_string(),
            reason: "explicit_rotate".to_string(),
        }),
        vec![member_for(&owner_cred, "workspace_owner")],
        OWNER_DEVICE,
        &owner_device2.sig_secret_hex(),
    )
    .unwrap();
    let rotation_input = seal_input(2, &owner_device2.kex_public_key_hex());
    let rotation_envelope = seal_workspace_key_envelope_with_material(
        &rotation_input,
        &WK2,
        &owner_device2.sig_secret_hex(),
        &deterministic_envelope_material("ac"),
    )
    .unwrap();
    verify_envelope_for_directory(&rotation_envelope, &pending).unwrap();
    assert_eq!(
        open_workspace_key_envelope_for_directory(
            &rotation_envelope,
            &owner_device2.kex_secret_hex(),
            &pending,
        )
        .unwrap(),
        WK2
    );
    let future_input = seal_input(3, &owner_device2.kex_public_key_hex());
    let future = seal_workspace_key_envelope_with_material(
        &future_input,
        &WK2,
        &owner_device2.sig_secret_hex(),
        &deterministic_envelope_material("ad"),
    )
    .unwrap();
    assert_code(
        verify_envelope_for_directory(&future, &pending),
        "workspace.key-envelope",
    );
}

fn object_header_len(object_key: &str, object_type: &str, nonce: &str) -> usize {
    WorkspaceObjectHeader {
        format: WORKSPACE_OBJECT_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: WORKSPACE.to_string(),
        object_key: object_key.to_string(),
        object_type: object_type.to_string(),
        key_epoch: 1,
        crypto_suite: SUITE_AES256GCM_V1.to_string(),
        nonce: nonce.to_string(),
    }
    .canonical_json()
    .unwrap()
    .len()
}

fn rebuild_with_header(container: &[u8], new_header: &WorkspaceObjectHeader) -> Vec<u8> {
    let parsed = parse_workspace_object(container).unwrap();
    let header_bytes = new_header.canonical_json().unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(OBJECT_MAGIC);
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(parsed.ciphertext);
    out
}

#[test]
fn object_container_roundtrip_limits_and_header_tamper_rejection() {
    let nonce = "0a".repeat(12);
    let plaintext = b"synthetic object payload \x00\xff";
    let container = seal_workspace_object_with_material(
        &WK,
        WORKSPACE,
        "version/commit-1",
        "version_body",
        1,
        1,
        plaintext,
        &nonce,
    )
    .unwrap();
    let again = seal_workspace_object_with_material(
        &WK,
        WORKSPACE,
        "version/commit-1",
        "version_body",
        1,
        1,
        plaintext,
        &nonce,
    )
    .unwrap();
    assert_eq!(container, again);
    assert_eq!(&container[..8], b"HPWOBJ01");
    let parsed = parse_workspace_object(&container).unwrap();
    assert_eq!(parsed.header.workspace_id, WORKSPACE);
    assert_eq!(parsed.header.object_key, "version/commit-1");
    assert_eq!(parsed.header.object_type, "version_body");
    assert_eq!(parsed.header.key_epoch, 1);
    assert_eq!(parsed.header.nonce, nonce);
    assert_eq!(
        container_digest(&container).unwrap(),
        sha256_hex(parsed.ciphertext)
    );
    assert_eq!(parsed.header.canonical_json().unwrap(), parsed.header_bytes);
    let (header, opened) = open_workspace_object(&WK, &container, WORKSPACE, Some(1)).unwrap();
    assert_eq!(header, parsed.header);
    assert_eq!(opened, plaintext);
    let (_, digest) = validate_workspace_object_for_write(&container, WORKSPACE, 1).unwrap();
    assert_eq!(digest, container_digest(&container).unwrap());

    // 空明文：ciphertext 恰为 16B tag
    let empty = seal_workspace_object_with_material(
        &WK,
        WORKSPACE,
        "record/empty-note",
        "record_meta",
        1,
        1,
        b"",
        &"0b".repeat(12),
    )
    .unwrap();
    assert_eq!(parse_workspace_object(&empty).unwrap().ciphertext.len(), 16);
    let (_, opened) = open_workspace_object(&WK, &empty, WORKSPACE, Some(1)).unwrap();
    assert!(opened.is_empty());

    // 错 WK / 错工作区 / 错期望 epoch / 跨 epoch 写
    assert_code(
        open_workspace_object(&WK2, &container, WORKSPACE, None),
        "workspace.object",
    );
    assert_code(
        open_workspace_object(&WK, &container, "ws_other", None),
        "workspace.object",
    );
    assert_code(
        open_workspace_object(&WK, &container, WORKSPACE, Some(2)),
        "workspace.key-epoch",
    );
    assert_code(
        validate_workspace_object_for_write(&container, WORKSPACE, 2),
        "workspace.key-epoch",
    );
    assert_code(
        seal_workspace_object_with_material(
            &WK,
            WORKSPACE,
            "version/commit-1",
            "version_body",
            2,
            1,
            plaintext,
            &nonce,
        ),
        "workspace.key-epoch",
    );

    // header 每一字段篡改（重建 header，保持 ciphertext 不改）→ AAD/tag 或结构拒绝
    let base_header = parsed.header.clone();
    let mut changed = base_header.clone();
    changed.workspace_id = "ws_other_e2ee".to_string();
    let tampered = rebuild_with_header(&container, &changed);
    assert_code(
        open_workspace_object(&WK, &tampered, "ws_other_e2ee", None),
        "workspace.object",
    );
    let mut changed = base_header.clone();
    changed.object_key = "version/commit-2".to_string();
    assert_code(
        open_workspace_object(
            &WK,
            &rebuild_with_header(&container, &changed),
            WORKSPACE,
            None,
        ),
        "workspace.object",
    );
    let mut changed = base_header.clone();
    changed.object_type = "other".to_string();
    assert_code(
        open_workspace_object(
            &WK,
            &rebuild_with_header(&container, &changed),
            WORKSPACE,
            None,
        ),
        "workspace.object",
    );
    let mut changed = base_header.clone();
    changed.key_epoch = 2;
    assert_code(
        open_workspace_object(
            &WK,
            &rebuild_with_header(&container, &changed),
            WORKSPACE,
            None,
        ),
        "workspace.object",
    );
    let mut changed = base_header.clone();
    changed.nonce = "0c".repeat(12);
    assert_code(
        open_workspace_object(
            &WK,
            &rebuild_with_header(&container, &changed),
            WORKSPACE,
            None,
        ),
        "workspace.object",
    );
    let mut changed = base_header.clone();
    changed.crypto_suite = "aes-256-gcm-v2".to_string();
    assert_code(
        open_workspace_object(
            &WK,
            &rebuild_with_header(&container, &changed),
            WORKSPACE,
            None,
        ),
        "workspace.unsupported",
    );
    let mut changed = base_header.clone();
    changed.schema = 2;
    assert_code(
        open_workspace_object(
            &WK,
            &rebuild_with_header(&container, &changed),
            WORKSPACE,
            None,
        ),
        "workspace.unsupported",
    );
    let mut changed = base_header.clone();
    changed.format = "hivepost-workspace-object-v2".to_string();
    assert_code(
        open_workspace_object(
            &WK,
            &rebuild_with_header(&container, &changed),
            WORKSPACE,
            None,
        ),
        "workspace.unsupported",
    );

    // 截断/追加/魔数/headerLen/非规范 JSON/未知字段
    let mut truncated = container.clone();
    truncated.pop();
    assert_code(
        open_workspace_object(&WK, &truncated, WORKSPACE, None),
        "workspace.object",
    );
    let mut appended = container.clone();
    appended.push(0);
    assert_code(
        open_workspace_object(&WK, &appended, WORKSPACE, None),
        "workspace.object",
    );
    let mut bad_magic = container.clone();
    bad_magic[0] = b'X';
    assert_code(parse_workspace_object(&bad_magic), "workspace.object");
    assert_code(parse_workspace_object(&container[..11]), "workspace.object");
    let mut zero_header_len = Vec::from(&container[..8]);
    zero_header_len.extend_from_slice(&0u32.to_be_bytes());
    zero_header_len.extend_from_slice(&container[12..]);
    assert_code(parse_workspace_object(&zero_header_len), "workspace.object");
    let mut huge_header_len = Vec::from(&container[..8]);
    huge_header_len.extend_from_slice(&((MAX_OBJECT_HEADER_BYTES + 1) as u32).to_be_bytes());
    huge_header_len.extend_from_slice(&container[12..]);
    assert_code(parse_workspace_object(&huge_header_len), "workspace.object");

    let header_text = String::from_utf8(parsed.header_bytes.to_vec()).unwrap();
    let spaced = header_text.replacen('{', "{ ", 1);
    let header_len = spaced.len();
    let mut non_canonical = Vec::new();
    non_canonical.extend_from_slice(OBJECT_MAGIC);
    non_canonical.extend_from_slice(&(header_len as u32).to_be_bytes());
    non_canonical.extend_from_slice(spaced.as_bytes());
    non_canonical.extend_from_slice(parsed.ciphertext);
    assert_code(parse_workspace_object(&non_canonical), "workspace.object");

    let mut value: Value = serde_json::from_slice(parsed.header_bytes).unwrap();
    value["extra"] = json!(true);
    let extra_header = canonicalize_value(&value).unwrap();
    let mut extra = Vec::new();
    extra.extend_from_slice(OBJECT_MAGIC);
    extra.extend_from_slice(&(extra_header.len() as u32).to_be_bytes());
    extra.extend_from_slice(&extra_header);
    extra.extend_from_slice(parsed.ciphertext);
    assert_code(parse_workspace_object(&extra), "workspace.object");

    // headerLen 截断 / ciphertext 不足 16B
    let mut short_cipher = Vec::new();
    short_cipher.extend_from_slice(OBJECT_MAGIC);
    let short_header = parsed.header.canonical_json().unwrap();
    short_cipher.extend_from_slice(&(short_header.len() as u32).to_be_bytes());
    short_cipher.extend_from_slice(&short_header);
    short_cipher.extend_from_slice(&[0u8; 15]);
    assert_code(parse_workspace_object(&short_cipher), "workspace.object");
    let mut truncated_header = container.clone();
    truncated_header.truncate(12 + 4);
    assert_code(
        parse_workspace_object(&truncated_header),
        "workspace.object",
    );

    // 大小上限：超 16 MiB 拒绝
    let mut oversized = container.clone();
    oversized.resize(MAX_OBJECT_FILE_BYTES + 1, 0);
    assert_code(
        parse_workspace_object(&oversized),
        "workspace.object-too-large",
    );
    let header_len = object_header_len("version/max-limit", "version_body", &nonce);
    let max_plaintext_len = MAX_OBJECT_FILE_BYTES - 12 - header_len - 16;
    let max_plaintext = vec![7u8; max_plaintext_len];
    let max_container = seal_workspace_object_with_material(
        &WK,
        WORKSPACE,
        "version/max-limit",
        "version_body",
        1,
        1,
        &max_plaintext,
        &nonce,
    )
    .unwrap();
    assert_eq!(max_container.len(), MAX_OBJECT_FILE_BYTES);
    let (_, opened) = open_workspace_object(&WK, &max_container, WORKSPACE, Some(1)).unwrap();
    assert_eq!(opened.len(), max_plaintext_len);
    let over_plaintext = vec![7u8; max_plaintext_len + 1];
    assert_code(
        seal_workspace_object_with_material(
            &WK,
            WORKSPACE,
            "version/max-limit",
            "version_body",
            1,
            1,
            &over_plaintext,
            &nonce,
        ),
        "workspace.object-too-large",
    );
}

#[test]
fn recovery_threshold_aad_signature_and_tamper_rules() {
    let (_, owner_device, _) = keys();
    let recovery_key = [0x7c; 32];
    let recovery_code = "A1B2-C3D4-E5F6-G7H8-J9K0-M2N3";
    let keeper_code = "P4Q5-R6S7-T8V9-W0X1-Y2Z3-A4B5";
    let hsm_keys = DeviceKeys::from_secret_hex(
        "3300000000000000000000000000000000000000000000000000000000000000",
        "7700000000000000000000000000000000000000000000000000000000000000",
    )
    .unwrap();
    let entries = vec![
        WorkspaceKeyringEntry {
            key_epoch: 1,
            wk: hex::encode(WK),
        },
        WorkspaceKeyringEntry {
            key_epoch: 2,
            wk: hex::encode(WK2),
        },
    ];
    let plans = vec![
        RecoverySharePlan {
            factor: FACTOR_RECOVERY.to_string(),
            code: Some(recovery_code.to_string()),
            hsm_public_key_hex: None,
        },
        RecoverySharePlan {
            factor: FACTOR_KEEPER.to_string(),
            code: Some(keeper_code.to_string()),
            hsm_public_key_hex: None,
        },
        RecoverySharePlan {
            factor: FACTOR_HSM.to_string(),
            code: None,
            hsm_public_key_hex: Some(hsm_keys.kex_public_key_hex()),
        },
    ];
    let material = RecoverySealMaterial {
        kdf_salt_hex: "d4".repeat(16),
        nonce_hex: "e5".repeat(12),
        share_salts_hex: vec!["f6".repeat(16), "a7".repeat(16), String::new()],
        share_nonces_hex: vec!["b8".repeat(12), "c9".repeat(12), "ca".repeat(12)],
        hsm_ephemeral_secret_hex: Some("78".repeat(32)),
    };
    let package = seal_workspace_recovery_package(
        WORKSPACE,
        2,
        2,
        1_760_000_600_000,
        OWNER_DEVICE,
        &entries,
        &recovery_key,
        &plans,
        &owner_device.sig_secret_hex(),
        Some(&material),
    )
    .unwrap();
    let bytes = package.canonical_json().unwrap();
    let parsed = parse_workspace_recovery_package(&bytes).unwrap();
    assert_eq!(parsed, package);
    assert_eq!(parsed.canonical_json().unwrap(), bytes);
    assert_eq!(package.threshold, 2);
    assert_eq!(package.shares_total, 3);
    assert_eq!(package.key_epochs, vec![1, 2]);
    package.validate_shape().unwrap();
    assert_eq!(package.package_sha256().unwrap(), sha256_hex(&bytes));

    let signer_pub = owner_device.sig_public_key_hex();
    let open = |inputs: RecoveryUnlockInputs<'_>| {
        open_workspace_recovery_package(&package, &signer_pub, &inputs)
    };
    let keyring = open(RecoveryUnlockInputs {
        recovery_code: Some("a1b2c3d4e5f6g7h8j9k0m2n3"),
        keeper_code: Some(keeper_code),
        hsm_secret_key_hex: None,
    })
    .unwrap();
    assert_eq!(keyring.format, KEYRING_FORMAT);
    assert_eq!(keyring.workspace_id, WORKSPACE);
    assert_eq!(keyring.keys.len(), 2);
    assert_eq!(keyring.keys[0].wk_bytes().unwrap(), WK);
    assert_eq!(keyring.key_for_epoch(2).unwrap().unwrap(), WK2);
    assert!(keyring.key_for_epoch(3).is_none());
    assert_eq!(keyring.keys[0].wk, hex::encode(WK));

    // 其他组合：恢复码 + HSM；保管人码 + HSM
    assert_eq!(
        open(RecoveryUnlockInputs {
            recovery_code: Some(recovery_code),
            keeper_code: None,
            hsm_secret_key_hex: Some(&hsm_keys.kex_secret_hex()),
        })
        .unwrap()
        .keys,
        keyring.keys
    );
    assert_eq!(
        open(RecoveryUnlockInputs {
            recovery_code: None,
            keeper_code: Some(keeper_code),
            hsm_secret_key_hex: Some(&hsm_keys.kex_secret_hex()),
        })
        .unwrap()
        .keys,
        keyring.keys
    );
    // 单份不足阈值
    assert_code(
        open(RecoveryUnlockInputs {
            recovery_code: Some(recovery_code),
            keeper_code: None,
            hsm_secret_key_hex: None,
        }),
        "workspace.recovery-shares",
    );
    assert_code(
        open(RecoveryUnlockInputs {
            recovery_code: None,
            keeper_code: None,
            hsm_secret_key_hex: Some(&hsm_keys.kex_secret_hex()),
        }),
        "workspace.recovery-shares",
    );
    // 错码
    assert_code(
        open(RecoveryUnlockInputs {
            recovery_code: Some("WRONG"),
            keeper_code: Some(keeper_code),
            hsm_secret_key_hex: None,
        }),
        "workspace.recovery-unseal",
    );
    assert_code(
        open(RecoveryUnlockInputs {
            recovery_code: Some(recovery_code),
            keeper_code: Some("WRONG"),
            hsm_secret_key_hex: None,
        }),
        "workspace.recovery-unseal",
    );
    // 错签名公钥
    assert_code(
        open_workspace_recovery_package(
            &package,
            &"00".repeat(32),
            &RecoveryUnlockInputs {
                recovery_code: Some(recovery_code),
                keeper_code: Some(keeper_code),
                hsm_secret_key_hex: None,
            },
        ),
        "workspace.recovery",
    );

    // 签名优先：改字段不重签 → workspace.recovery
    let mut tampered = package.clone();
    tampered.created_at_ms += 1;
    assert_code(
        open_workspace_recovery_package(
            &tampered,
            &signer_pub,
            &RecoveryUnlockInputs {
                recovery_code: Some(recovery_code),
                keeper_code: Some(keeper_code),
                hsm_secret_key_hex: None,
            },
        ),
        "workspace.recovery",
    );
    let resign = |pkg: &mut WorkspaceRecoveryPackage| {
        let unsigned = pkg.unsigned_value();
        let canonical = canonicalize_value(&unsigned).unwrap();
        pkg.signature = owner_device.sign_message_hex(&domain_separated_message(
            DOMAIN_WORKSPACE_RECOVERY,
            &canonical,
        ));
    };

    // 重签但改密文/元数据 → AAD/tag 失败
    let mut aad_tamper = package.clone();
    aad_tamper.created_at_ms += 1;
    resign(&mut aad_tamper);
    assert_code(
        open_workspace_recovery_package(
            &aad_tamper,
            &signer_pub,
            &RecoveryUnlockInputs {
                recovery_code: Some(recovery_code),
                keeper_code: Some(keeper_code),
                hsm_secret_key_hex: None,
            },
        ),
        "workspace.recovery-unseal",
    );
    let mut share_tamper = package.clone();
    let last = share_tamper.shares[0].ciphertext.pop().unwrap();
    share_tamper.shares[0]
        .ciphertext
        .push(if last == '0' { '1' } else { '0' });
    resign(&mut share_tamper);
    assert_code(
        open_workspace_recovery_package(
            &share_tamper,
            &signer_pub,
            &RecoveryUnlockInputs {
                recovery_code: Some(recovery_code),
                keeper_code: Some(keeper_code),
                hsm_secret_key_hex: None,
            },
        ),
        "workspace.recovery-unseal",
    );
    let mut top_tamper = package.clone();
    let last = top_tamper.ciphertext.pop().unwrap();
    top_tamper
        .ciphertext
        .push(if last == '0' { '1' } else { '0' });
    resign(&mut top_tamper);
    assert_code(
        open_workspace_recovery_package(
            &top_tamper,
            &signer_pub,
            &RecoveryUnlockInputs {
                recovery_code: Some(recovery_code),
                keeper_code: Some(keeper_code),
                hsm_secret_key_hex: None,
            },
        ),
        "workspace.recovery-unseal",
    );

    // 未知 alg（重签）→ workspace.unsupported
    let mut unknown_alg = package.clone();
    unknown_alg.shares[0].alg = "argon2id+aes-256-gcm-v2".to_string();
    resign(&mut unknown_alg);
    assert_code(
        open_workspace_recovery_package(
            &unknown_alg,
            &signer_pub,
            &RecoveryUnlockInputs {
                recovery_code: Some(recovery_code),
                keeper_code: Some(keeper_code),
                hsm_secret_key_hex: None,
            },
        ),
        "workspace.unsupported",
    );

    // 阈值/份额约束
    assert_code(
        seal_workspace_recovery_package(
            WORKSPACE,
            1,
            1,
            1,
            OWNER_DEVICE,
            &entries,
            &recovery_key,
            &plans[..1],
            &owner_device.sig_secret_hex(),
            Some(&material),
        ),
        "workspace.recovery",
    );
    // 阈值/份额结构边界
    let mut threshold_too_high = package.clone();
    threshold_too_high.threshold = 4;
    assert_code(threshold_too_high.validate_shape(), "workspace.recovery");
    let mut shares_mismatch = package.clone();
    shares_mismatch.shares_total = 2;
    assert_code(shares_mismatch.validate_shape(), "workspace.recovery");
    let mut duplicate_factor = package.clone();
    duplicate_factor.shares[1].factor = FACTOR_RECOVERY.to_string();
    assert_code(duplicate_factor.validate_shape(), "workspace.recovery");
    // 已知 format/schema 之外的版本
    let mut bad_format = package.clone();
    bad_format.format = "hivepost-workspace-recovery-package-v2".to_string();
    resign(&mut bad_format);
    assert_code(
        open_workspace_recovery_package(&bad_format, &signer_pub, &RecoveryUnlockInputs::default()),
        "workspace.unsupported",
    );
    // 恢复包大小上限
    let mut big = bytes.clone();
    big.resize(MAX_RECOVERY_PACKAGE_BYTES + 1, b' ');
    assert_code(parse_workspace_recovery_package(&big), "workspace.recovery");
    // 未知字段
    let mut value = serde_json::to_value(&package).unwrap();
    value["extra"] = json!("x");
    assert_code(
        parse_workspace_recovery_package(&canonicalize_value(&value).unwrap()),
        "workspace.recovery",
    );
}

#[test]
fn keystore_roundtrip_file_write_and_tamper_rejection() {
    let payload = KeystorePayload {
        format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: OWNER_ACCOUNT.to_string(),
        account_root_private_key: Some(OWNER_ROOT_SECRET.to_string()),
        devices: vec![KeystoreDeviceKey {
            device_id: OWNER_DEVICE.to_string(),
            sig_private_key: OWNER_SIG_SECRET.to_string(),
            kex_private_key: OWNER_KEX_SECRET.to_string(),
            label: "合成设备".to_string(),
        }],
    };
    let passphrase = "synthetic-unit-pass-1234";
    let sealed = seal_workspace_device_keys_with_material(
        passphrase,
        &payload,
        &KeystoreSealMaterial {
            kdf_salt_hex: "1b".repeat(16),
            nonce_hex: "2c".repeat(12),
        },
    )
    .unwrap();
    let bytes = sealed.canonical_json().unwrap();
    let parsed = parse_sealed_workspace_device_keys(&bytes).unwrap();
    assert_eq!(parsed, sealed);
    assert_eq!(parsed.canonical_json().unwrap(), bytes);
    let unsealed = unseal_workspace_device_keys(&parsed, passphrase).unwrap();
    assert_eq!(unsealed, payload);
    assert_eq!(
        unsealed.canonical_json().unwrap(),
        payload.canonical_json().unwrap()
    );

    // 秘密不进 Debug
    let debug = format!("{:?} {:?} {:?}", parsed, unsealed, unsealed.devices);
    assert!(!debug.contains(OWNER_SIG_SECRET));
    assert!(!debug.contains(OWNER_KEX_SECRET));
    assert!(!debug.contains(OWNER_ROOT_SECRET));

    // 错误口令/篡改
    assert_code(
        unseal_workspace_device_keys(&parsed, "wrong-passphrase"),
        "workspace.keystore-unseal",
    );
    let mut tampered = parsed.clone();
    let last = tampered.ciphertext.pop().unwrap();
    tampered
        .ciphertext
        .push(if last == '0' { '1' } else { '0' });
    assert_code(
        unseal_workspace_device_keys(&tampered, passphrase),
        "workspace.keystore-unseal",
    );
    let mut tampered = parsed.clone();
    tampered.nonce = "2d".repeat(12);
    assert_code(
        unseal_workspace_device_keys(&tampered, passphrase),
        "workspace.keystore-unseal",
    );
    let mut tampered = parsed.clone();
    tampered.kdf.salt = "1c".repeat(16);
    assert_code(
        unseal_workspace_device_keys(&tampered, passphrase),
        "workspace.keystore-unseal",
    );
    let mut unknown = parsed.clone();
    unknown.kdf.alg = "scrypt".to_string();
    assert_code(unknown.validate_shape(), "workspace.unsupported");
    let mut unknown = parsed.clone();
    unknown.format = "hivepost-workspace-device-keys-v2".to_string();
    assert_code(unknown.validate_shape(), "workspace.unsupported");
    let mut low_params = parsed.clone();
    low_params.kdf.m = 8;
    assert_code(low_params.validate_shape(), "workspace.keystore");

    // 明文载荷校验
    let mut bad_payload = payload.clone();
    bad_payload.devices.clear();
    assert_code(bad_payload.validate(), "workspace.keystore");
    let mut bad_payload = payload.clone();
    bad_payload.devices.push(payload.devices[0].clone());
    assert_code(bad_payload.validate(), "workspace.keystore");
    let mut bad_payload = payload.clone();
    bad_payload.devices[0].sig_private_key = "0".repeat(63);
    assert_code(
        seal_workspace_device_keys(passphrase, &bad_payload),
        "workspace.keystore",
    );

    // 原子文件写入/读取
    let tmp = tempdir().unwrap();
    let path = tmp.path().join(KEYSTORE_FILE_NAME);
    save_workspace_keystore_file(&path, &parsed).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        load_workspace_keystore_file(&path, passphrase).unwrap(),
        payload
    );
    assert_code(
        load_workspace_keystore_file(&path, "wrong-passphrase"),
        "workspace.keystore-unseal",
    );
    let entries: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![KEYSTORE_FILE_NAME.to_string()]);
    assert!(
        (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs())
            > 0
    );
}
