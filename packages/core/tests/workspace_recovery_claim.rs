//! S1 恢复切片 B 内核单测：`WorkspaceRecoveryClaim` 形状/签名域/篡改/上限。仅合成数据。

use hivepost_core::workspace_vault::*;
use serde_json::{json, Value};

fn sample_claim(device_keys: &DeviceKeys) -> WorkspaceRecoveryClaim {
    WorkspaceRecoveryClaim {
        format: WORKSPACE_RECOVERY_CLAIM_FORMAT.to_string(),
        schema: SCHEMA_V1,
        claim_id: new_recovery_claim_id(),
        workspace_id: "ws_recovery_claim".to_string(),
        account_id: "acc_recovery_claim".to_string(),
        new_device_id: new_device_id(),
        root_public_key: device_keys.sig_public_key_hex(),
        previous_directory_sha256: "ab".repeat(32),
        target_directory_version: 3,
        key_epoch: 2,
        rotation_state: "pending".to_string(),
        rotation_target_epoch: 3,
        recovery_version: 4,
        retained_epochs: vec![1, 2],
        issued_at_ms: 1_760_000_000_000,
        signature: "0".repeat(128),
    }
}

#[test]
fn recovery_claim_sign_verify_canonical_and_tamper_rules() {
    let keys = DeviceKeys::generate();
    let mut claim = sample_claim(&keys);
    assert!(claim
        .claim_id
        .strip_prefix("rc_")
        .is_some_and(|hex| hex.len() == 32));
    claim.sign(&keys.sig_secret_hex()).unwrap();
    claim.validate_shape().unwrap();
    claim.verify_signature(&keys.sig_public_key_hex()).unwrap();

    // 规范化字节可解析回同一对象；签名/字段变化必须验签失败。
    let canonical = claim.canonical_json().unwrap();
    assert_eq!(parse_workspace_recovery_claim(&canonical).unwrap(), claim);
    let other = DeviceKeys::generate();
    let wrong_key = claim
        .verify_signature(&other.sig_public_key_hex())
        .unwrap_err();
    assert_eq!(wrong_key.code(), Some("workspace.recovery-claim"));
    let mut tampered = claim.clone();
    tampered.issued_at_ms += 1;
    assert_eq!(
        tampered
            .verify_signature(&keys.sig_public_key_hex())
            .unwrap_err()
            .code(),
        Some("workspace.recovery-claim")
    );
    let mut bad_sig = claim.clone();
    bad_sig.signature = "zz".repeat(64);
    assert_eq!(
        bad_sig.validate_shape().unwrap_err().code(),
        Some("workspace.recovery-claim")
    );
    // 不同 claimId 的签名不可互换（域分离 + 字段绑定）。
    let mut other_claim = sample_claim(&keys);
    other_claim.sign(&keys.sig_secret_hex()).unwrap();
    let mut swapped = claim.clone();
    swapped.claim_id = other_claim.claim_id;
    assert!(swapped
        .verify_signature(&keys.sig_public_key_hex())
        .is_err());
}

#[test]
fn recovery_claim_shape_field_and_size_rules_fail_closed() {
    let keys = DeviceKeys::generate();
    let mut claim = sample_claim(&keys);
    claim.sign(&keys.sig_secret_hex()).unwrap();

    type ClaimCase = (&'static str, Box<dyn Fn(&mut WorkspaceRecoveryClaim)>);
    let cases: Vec<ClaimCase> = vec![
        (
            "bad claim id prefix",
            Box::new(|c| c.claim_id = "xx_".to_string() + &"a".repeat(32)),
        ),
        (
            "bad claim id hex",
            Box::new(|c| c.claim_id = "rc_".to_string() + &"A".repeat(32)),
        ),
        (
            "bad claim id len",
            Box::new(|c| c.claim_id = "rc_".to_string() + &"a".repeat(30)),
        ),
        (
            "bad workspace id",
            Box::new(|c| c.workspace_id = "bad".to_string()),
        ),
        (
            "bad new device id",
            Box::new(|c| c.new_device_id = "dv_short".to_string()),
        ),
        (
            "bad root pubkey",
            Box::new(|c| c.root_public_key = "zz".repeat(32)),
        ),
        (
            "bad prev sha",
            Box::new(|c| c.previous_directory_sha256 = "aa".to_string()),
        ),
        (
            "target dir version",
            Box::new(|c| c.target_directory_version = 1),
        ),
        ("key epoch zero", Box::new(|c| c.key_epoch = 0)),
        (
            "rotation state",
            Box::new(|c| c.rotation_state = "steady".to_string()),
        ),
        ("rotation target", Box::new(|c| c.rotation_target_epoch = 4)),
        ("recovery version", Box::new(|c| c.recovery_version = 1)),
        ("empty epochs", Box::new(|c| c.retained_epochs = vec![])),
        (
            "epochs unsorted",
            Box::new(|c| c.retained_epochs = vec![2, 1]),
        ),
        (
            "epochs duplicate",
            Box::new(|c| c.retained_epochs = vec![1, 1]),
        ),
        ("epochs zero", Box::new(|c| c.retained_epochs = vec![0, 1])),
        ("issued at zero", Box::new(|c| c.issued_at_ms = 0)),
        (
            "unknown format",
            Box::new(|c| c.format = "other".to_string()),
        ),
        ("unknown schema", Box::new(|c| c.schema = 2)),
        (
            "signature shape",
            Box::new(|c| c.signature = "00".to_string()),
        ),
    ];
    for (name, mutate) in cases {
        let mut candidate = claim.clone();
        mutate(&mut candidate);
        let error = candidate.validate_shape().unwrap_err();
        assert_eq!(
            error.code(),
            Some("workspace.recovery-claim"),
            "case {name} should fail validate_shape"
        );
    }

    let mut value: Value = serde_json::from_slice(&claim.canonical_json().unwrap()).unwrap();
    value["extra"] = json!(true);
    let err = parse_workspace_recovery_claim(&serde_json::to_vec(&value).unwrap()).unwrap_err();
    assert_eq!(err.code(), Some("workspace.recovery-claim"));
    let err = parse_workspace_recovery_claim(b"not json").unwrap_err();
    assert_eq!(err.code(), Some("workspace.recovery-claim"));
    let oversized = vec![b'x'; MAX_RECOVERY_CLAIM_BYTES + 1];
    let err = parse_workspace_recovery_claim(&oversized).unwrap_err();
    assert_eq!(err.code(), Some("workspace.recovery-claim"));
    assert!(parse_workspace_recovery_claim(&claim.canonical_json().unwrap()).is_ok());
}

#[test]
fn recovery_chain_accepts_recovery_transition_and_rejects_fork_rollback() {
    use hivepost_core::workspace_vault::client::{
        verify_directory_chain_to_head, verify_recovery_chain_to_head, KnownHead,
    };
    use hivepost_core::KernelError;
    let ws = "ws_recover_chain";
    let account = "acc_recover_chain";
    let keys_old = DeviceKeys::generate();
    let keys_new = DeviceKeys::generate();
    let old_device_id = new_device_id();
    let new_device_id_v = new_device_id();
    let root = AccountRoot::generate();
    let cred_old = root
        .issue_credential(&DeviceCredentialParams {
            account_id: account.to_string(),
            device_id: old_device_id.clone(),
            sig_public_key: keys_old.sig_public_key_hex(),
            kex_public_key: keys_old.kex_public_key_hex(),
            label: "old".to_string(),
            issued_at_ms: 1_760_000_000_000,
            expires_at_ms: None,
        })
        .unwrap();
    let cred_new = root
        .issue_credential(&DeviceCredentialParams {
            account_id: account.to_string(),
            device_id: new_device_id_v.clone(),
            sig_public_key: keys_new.sig_public_key_hex(),
            kex_public_key: keys_new.kex_public_key_hex(),
            label: "new".to_string(),
            issued_at_ms: 1_760_000_000_000,
            expires_at_ms: None,
        })
        .unwrap();
    let old_entry = DirectoryDevice {
        device_id: old_device_id.clone(),
        sig_public_key: keys_old.sig_public_key_hex(),
        kex_public_key: keys_old.kex_public_key_hex(),
        credential_sha256: cred_old.credential_sha256().unwrap(),
    };
    let new_entry = DirectoryDevice {
        device_id: new_device_id_v.clone(),
        sig_public_key: keys_new.sig_public_key_hex(),
        kex_public_key: keys_new.kex_public_key_hex(),
        credential_sha256: cred_new.credential_sha256().unwrap(),
    };
    let member_old = DirectoryMember {
        member_id: account.to_string(),
        account_id: account.to_string(),
        role: "workspace_owner".to_string(),
        status: "active".to_string(),
        devices: vec![old_entry.clone()],
    };
    let member_pending = DirectoryMember {
        devices: vec![old_entry, new_entry.clone()],
        ..member_old.clone()
    };
    let member_done = DirectoryMember {
        devices: vec![new_entry],
        ..member_old.clone()
    };
    let build = |version: u64,
                 previous: Option<String>,
                 key_epoch: u64,
                 rotation_state: &str,
                 rotation: Option<RotationInfo>,
                 members: Vec<DirectoryMember>,
                 signer_device_id: &str,
                 signer_secret: &str|
     -> WorkspaceDirectory {
        let mut directory = WorkspaceDirectory {
            format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
            schema: SCHEMA_V1,
            workspace_id: ws.to_string(),
            version,
            previous_sha256: previous,
            key_epoch,
            rotation_state: rotation_state.to_string(),
            rotation,
            members,
            issued_at_ms: 1_760_000_000_000 + version,
            signer_device_id: signer_device_id.to_string(),
            signature: String::new(),
        };
        directory.sign(signer_secret).unwrap();
        directory
    };
    let v1 = build(
        1,
        None,
        1,
        "steady",
        None,
        vec![member_old],
        &old_device_id,
        &keys_old.sig_secret_hex(),
    );
    let s1 = v1.directory_sha256().unwrap();
    let v2 = build(
        2,
        Some(s1.clone()),
        1,
        "pending",
        Some(RotationInfo {
            target_epoch: 2,
            initiated_by_device_id: new_device_id_v.clone(),
            reason: "recovery".to_string(),
        }),
        vec![member_pending],
        &new_device_id_v,
        &keys_new.sig_secret_hex(),
    );
    let s2 = v2.directory_sha256().unwrap();
    let v3 = build(
        3,
        Some(s2.clone()),
        2,
        "steady",
        None,
        vec![member_done],
        &new_device_id_v,
        &keys_new.sig_secret_hex(),
    );
    let s3 = v3.directory_sha256().unwrap();
    let mut fetch = |version: u64| -> Result<(WorkspaceDirectory, String), KernelError> {
        match version {
            1 => Ok((v1.clone(), s1.clone())),
            2 => Ok((v2.clone(), s2.clone())),
            3 => Ok((v3.clone(), s3.clone())),
            _ => Err(KernelError::coded("workspace.directory", "bad version")),
        }
    };
    // 既有标准链校验不接受恢复新设备签名的 recovery pending 跃迁。
    let standard = verify_directory_chain_to_head(ws, None, &v2, &s2, &mut fetch).unwrap_err();
    assert_eq!(standard.code(), Some("workspace.directory"));
    // 恢复专用链校验接受 recovery pending 与后续完成目录。
    verify_recovery_chain_to_head(ws, None, &v2, &s2, &mut fetch).unwrap();
    verify_recovery_chain_to_head(ws, None, &v3, &s3, &mut fetch).unwrap();
    // 回滚/分叉（已知 head 不一致）仍拒绝。
    let fork = KnownHead {
        version: 2,
        sha256: "ff".repeat(32),
    };
    let fork_err =
        verify_recovery_chain_to_head(ws, Some(&fork), &v3, &s3, &mut fetch).unwrap_err();
    assert_eq!(fork_err.code(), Some("workspace.directory"));
    let rollback = KnownHead {
        version: 3,
        sha256: s3.clone(),
    };
    let rollback_err =
        verify_recovery_chain_to_head(ws, Some(&rollback), &v2, &s2, &mut fetch).unwrap_err();
    assert!(rollback_err.to_string().contains("回滚"));
    // recovery pending 的 previousSha256 与前序不一致 → 拒绝。
    let mut bad_prev = v2.clone();
    bad_prev.previous_sha256 = Some("cc".repeat(32));
    bad_prev.sign(&keys_new.sig_secret_hex()).unwrap();
    let bad_sha = bad_prev.directory_sha256().unwrap();
    let mut fetch_bad = |version: u64| -> Result<(WorkspaceDirectory, String), KernelError> {
        if version == 1 {
            Ok((v1.clone(), s1.clone()))
        } else {
            Err(KernelError::coded("workspace.directory", "bad version"))
        }
    };
    let bad_err =
        verify_recovery_chain_to_head(ws, None, &bad_prev, &bad_sha, &mut fetch_bad).unwrap_err();
    assert_eq!(bad_err.code(), Some("workspace.directory"));
}
