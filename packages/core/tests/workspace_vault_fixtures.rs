//! 工作区保险柜 v1 golden 夹具测试与（ignored）再生器（ADR 0102 §9）。
//!
//! 夹具全部只使用合成密钥/恢复码/正文。生成方式见
//! `packages/kernel/fixtures/workspace-v1/README.md`：
//! `cargo test -p hivepost-core --test workspace_vault_fixtures regenerate_workspace_v1_fixtures -- --ignored --nocapture`

use hivepost_core::workspace_vault::*;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const SYNRTH_OWNER_ACCOUNT: &str = "acct_synthetic_owner";
const SYNTH_EDITOR_ACCOUNT: &str = "acct_synthetic_editor";
const SYNTH_WORKSPACE: &str = "ws_fixture_e2ee";
const OWNER_ACCOUNT_ROOT_SECRET: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";
const EDITOR_ACCOUNT_ROOT_SECRET: &str =
    "2222222222222222222222222222222222222222222222222222222222222222";
const OWNER_DEVICE_ID: &str = "dv_01010101010101010101010101010101";
const EDITOR_DEVICE_ID: &str = "dv_02020202020202020202020202020202";
const OWNER_SIG_SECRET: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const OWNER_KEX_SECRET: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const EDITOR_SIG_SECRET: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const EDITOR_KEX_SECRET: &str = "6666666666666666666666666666666666666666666666666666666666666666";
const HSM_SECRET: &str = "7777777777777777777777777777777777777777777777777777777777777777";
const WK1_HEX: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const WK2_HEX: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const RECOVERY_KEY_HEX: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
const RECOVERY_CODE: &str = "A1B2-C3D4-E5F6-G7H8-J9K0-M2N3";
const KEEPER_CODE: &str = "P4Q5-R6S7-T8V9-W0X1-Y2Z3-A4B5";
const KEYSTORE_PASSPHRASE: &str = "synthetic-keystore-pass-1234";

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("workspace-v1")
}

fn hex_bytes(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hex::decode(hex).unwrap());
    out
}

fn test_keys() -> (AccountRoot, AccountRoot, DeviceKeys, DeviceKeys, [u8; 32]) {
    let owner_root = AccountRoot::from_secret_hex(OWNER_ACCOUNT_ROOT_SECRET).unwrap();
    let editor_root = AccountRoot::from_secret_hex(EDITOR_ACCOUNT_ROOT_SECRET).unwrap();
    let owner_device = DeviceKeys::from_secret_hex(OWNER_SIG_SECRET, OWNER_KEX_SECRET).unwrap();
    let editor_device = DeviceKeys::from_secret_hex(EDITOR_SIG_SECRET, EDITOR_KEX_SECRET).unwrap();
    let hsm_secret = hex_bytes(HSM_SECRET);
    (
        owner_root,
        editor_root,
        owner_device,
        editor_device,
        hsm_secret,
    )
}

fn build_owner_credential(root: &AccountRoot, owner_device: &DeviceKeys) -> DeviceCredential {
    root.issue_credential(&DeviceCredentialParams {
        account_id: SYNRTH_OWNER_ACCOUNT.to_string(),
        device_id: OWNER_DEVICE_ID.to_string(),
        sig_public_key: owner_device.sig_public_key_hex(),
        kex_public_key: owner_device.kex_public_key_hex(),
        label: "合成 Owner 设备".to_string(),
        issued_at_ms: 1_760_000_000_000,
        expires_at_ms: None,
    })
    .unwrap()
}

fn build_editor_credential(root: &AccountRoot, editor_device: &DeviceKeys) -> DeviceCredential {
    root.issue_credential(&DeviceCredentialParams {
        account_id: SYNTH_EDITOR_ACCOUNT.to_string(),
        device_id: EDITOR_DEVICE_ID.to_string(),
        sig_public_key: editor_device.sig_public_key_hex(),
        kex_public_key: editor_device.kex_public_key_hex(),
        label: "合成 Editor 设备".to_string(),
        issued_at_ms: 1_760_000_000_000,
        expires_at_ms: None,
    })
    .unwrap()
}

fn owner_member(credential: &DeviceCredential, role: &str) -> DirectoryMember {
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
fn build_directory(
    version: u64,
    previous_sha256: Option<String>,
    key_epoch: u64,
    rotation_state: &str,
    rotation: Option<RotationInfo>,
    members: Vec<DirectoryMember>,
    issued_at_ms: u64,
    owner_sig_secret: &str,
) -> WorkspaceDirectory {
    let mut directory = WorkspaceDirectory {
        format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: SYNTH_WORKSPACE.to_string(),
        version,
        previous_sha256,
        key_epoch,
        rotation_state: rotation_state.to_string(),
        rotation,
        members,
        issued_at_ms,
        signer_device_id: OWNER_DEVICE_ID.to_string(),
        signature: String::new(),
    };
    directory.sign(owner_sig_secret).unwrap();
    directory
}

fn write_fixture(root: &Path, rel: &str, bytes: &[u8], files: &mut serde_json::Map<String, Value>) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, bytes).unwrap();
    files.insert(rel.to_string(), Value::String(sha256_hex(bytes)));
}

fn deterministic_material(seed_byte: &str) -> EnvelopeSealMaterial {
    EnvelopeSealMaterial {
        envelope_id: format!("we_{}", seed_byte.repeat(16)),
        ephemeral_secret_hex: seed_byte.repeat(32),
        nonce_hex: seed_byte.repeat(12),
    }
}

#[test]
#[ignore]
fn regenerate_workspace_v1_fixtures() {
    let root = fixtures_root();
    fs::create_dir_all(&root).unwrap();
    let (owner_root, editor_root, owner_device, editor_device, hsm_secret) = test_keys();
    let mut files = serde_json::Map::new();

    // ── 合成密钥说明文件（仅测试） ──
    let hsm_public_hex = {
        let hsm_keys = DeviceKeys::from_secret_hex(OWNER_SIG_SECRET, HSM_SECRET).unwrap();
        hsm_keys.kex_public_key_hex()
    };
    let _ = hsm_secret;
    let keys_doc = json!({
        "format": "hivepost-workspace-v1-synthetic-keys",
        "schema": 1,
        "note": "仅测试用合成密钥/恢复码/正文，禁止用于生产、真实数据或任何真实密钥",
        "workspaceId": SYNTH_WORKSPACE,
        "accountRoots": {
            "owner": {"accountId": SYNRTH_OWNER_ACCOUNT, "secret": OWNER_ACCOUNT_ROOT_SECRET, "publicKey": owner_root.public_key_hex()},
            "editor": {"accountId": SYNTH_EDITOR_ACCOUNT, "secret": EDITOR_ACCOUNT_ROOT_SECRET, "publicKey": editor_root.public_key_hex()},
        },
        "devices": {
            "owner": {
                "accountId": SYNRTH_OWNER_ACCOUNT,
                "deviceId": OWNER_DEVICE_ID,
                "sigSecret": OWNER_SIG_SECRET,
                "kexSecret": OWNER_KEX_SECRET,
                "sigPublicKey": owner_device.sig_public_key_hex(),
                "kexPublicKey": owner_device.kex_public_key_hex(),
                "label": "合成 Owner 设备",
            },
            "editor": {
                "accountId": SYNTH_EDITOR_ACCOUNT,
                "deviceId": EDITOR_DEVICE_ID,
                "sigSecret": EDITOR_SIG_SECRET,
                "kexSecret": EDITOR_KEX_SECRET,
                "sigPublicKey": editor_device.sig_public_key_hex(),
                "kexPublicKey": editor_device.kex_public_key_hex(),
                "label": "合成 Editor 设备",
            },
        },
        "workspaceKeys": {"1": WK1_HEX, "2": WK2_HEX},
        "recoveryKey": RECOVERY_KEY_HEX,
        "factorCodes": {"recoveryCode": RECOVERY_CODE, "keeperCode": KEEPER_CODE},
        "hsm": {"secretKey": HSM_SECRET, "publicKey": hsm_public_hex},
        "keystorePassphrase": KEYSTORE_PASSPHRASE,
    });
    write_fixture(
        &root,
        "keys.synthetic.json",
        &canonicalize_value(&keys_doc).unwrap(),
        &mut files,
    );

    // ── 设备凭证与指纹 ──
    let owner_credential = build_owner_credential(&owner_root, &owner_device);
    let editor_credential = build_editor_credential(&editor_root, &editor_device);
    write_fixture(
        &root,
        "device-credential-owner.json",
        &owner_credential.canonical_json().unwrap(),
        &mut files,
    );
    write_fixture(
        &root,
        "device-credential-editor.json",
        &editor_credential.canonical_json().unwrap(),
        &mut files,
    );
    let fingerprint_doc = json!({
        "accountId": owner_credential.account_id,
        "deviceId": owner_credential.device_id,
        "credentialSha256": owner_credential.credential_sha256().unwrap(),
        "fingerprint": owner_credential.fingerprint_hex().unwrap(),
        "safetyCode": owner_credential.safety_code().unwrap(),
        "qrPayload": owner_credential.qr_payload().unwrap(),
    });
    write_fixture(
        &root,
        "device-fingerprint-owner.json",
        &canonicalize_value(&fingerprint_doc).unwrap(),
        &mut files,
    );

    // ── 目录链：v1 → v2 → pending → completed ──
    let owner_member_entry = owner_member(&owner_credential, "workspace_owner");
    let editor_member_entry = owner_member(&editor_credential, "workspace_editor");
    let owner_sig_secret = owner_device.sig_secret_hex();

    let directory_v1 = build_directory(
        1,
        None,
        1,
        "steady",
        None,
        vec![owner_member_entry.clone()],
        1_760_000_100_000,
        &owner_sig_secret,
    );
    let v1_sha = directory_v1.directory_sha256().unwrap();
    let directory_v2 = build_directory(
        2,
        Some(v1_sha.clone()),
        1,
        "steady",
        None,
        vec![owner_member_entry.clone(), editor_member_entry.clone()],
        1_760_000_200_000,
        &owner_sig_secret,
    );
    let v2_sha = directory_v2.directory_sha256().unwrap();
    let directory_pending = build_directory(
        3,
        Some(v2_sha.clone()),
        1,
        "pending",
        Some(RotationInfo {
            target_epoch: 2,
            initiated_by_device_id: OWNER_DEVICE_ID.to_string(),
            reason: "member_removed".to_string(),
        }),
        vec![owner_member_entry.clone()],
        1_760_000_300_000,
        &owner_sig_secret,
    );
    let pending_sha = directory_pending.directory_sha256().unwrap();
    let directory_completed = build_directory(
        4,
        Some(pending_sha.clone()),
        2,
        "steady",
        None,
        vec![owner_member_entry.clone()],
        1_760_000_400_000,
        &owner_sig_secret,
    );
    let completed_sha = directory_completed.directory_sha256().unwrap();

    let directories = [
        (
            "directories/directory-v1.json",
            &directory_v1,
            v1_sha.clone(),
        ),
        (
            "directories/directory-v2.json",
            &directory_v2,
            v2_sha.clone(),
        ),
        (
            "directories/directory-pending.json",
            &directory_pending,
            pending_sha.clone(),
        ),
        (
            "directories/directory-completed.json",
            &directory_completed,
            completed_sha.clone(),
        ),
    ];
    let mut directory_cases = Vec::new();
    for (rel, directory, sha) in directories {
        write_fixture(&root, rel, &directory.canonical_json().unwrap(), &mut files);
        directory_cases.push(json!({
            "file": rel,
            "sha256": sha,
            "directorySha256": directory.directory_sha256().unwrap(),
            "version": directory.version,
            "keyEpoch": directory.key_epoch,
            "rotationState": directory.rotation_state,
            "expected": "ok",
        }));
    }

    // ── 信封夹具 ──
    let wk1 = hex_bytes(WK1_HEX);
    let wk2 = hex_bytes(WK2_HEX);
    let base_envelope_input = EnvelopeSealInput {
        workspace_id: SYNTH_WORKSPACE.to_string(),
        member_id: SYNRTH_OWNER_ACCOUNT.to_string(),
        device_id: OWNER_DEVICE_ID.to_string(),
        key_epoch: 2,
        recipient_kex_public_key_hex: owner_device.kex_public_key_hex(),
        sender_device_id: OWNER_DEVICE_ID.to_string(),
        created_at_ms: 1_760_000_500_000,
    };
    let envelope_valid = seal_workspace_key_envelope_with_material(
        &base_envelope_input,
        &wk2,
        &owner_sig_secret,
        &deterministic_material("8a"),
    )
    .unwrap();
    let mut envelope_tampered = envelope_valid.clone();
    envelope_tampered.member_id = "acct_synthetic_tampered".to_string();
    let mut envelope_bad_signature = envelope_valid.clone();
    let last = envelope_bad_signature.signature.pop().unwrap();
    envelope_bad_signature
        .signature
        .push(if last == '0' { '1' } else { '0' });
    let mut envelope_unknown_suite = envelope_valid.clone();
    envelope_unknown_suite.crypto_suite = "x25519-hkdf-sha256-aes256gcm-v2".to_string();

    let mut wrong_recipient_input = base_envelope_input.clone();
    wrong_recipient_input.recipient_kex_public_key_hex = editor_device.kex_public_key_hex();
    let envelope_wrong_recipient = seal_workspace_key_envelope_with_material(
        &wrong_recipient_input,
        &wk2,
        &owner_sig_secret,
        &deterministic_material("8b"),
    )
    .unwrap();
    let mut wrong_epoch_input = base_envelope_input.clone();
    wrong_epoch_input.key_epoch = 1;
    wrong_epoch_input.created_at_ms = 1_760_000_500_001;
    let envelope_wrong_epoch = seal_workspace_key_envelope_with_material(
        &wrong_epoch_input,
        &wk1,
        &owner_sig_secret,
        &deterministic_material("8c"),
    )
    .unwrap();

    let envelope_files = [
        ("envelopes/envelope-valid.json", &envelope_valid, "ok", None),
        (
            "envelopes/envelope-tampered-field.json",
            &envelope_tampered,
            "error",
            Some("workspace.key-envelope"),
        ),
        (
            "envelopes/envelope-wrong-recipient.json",
            &envelope_wrong_recipient,
            "error",
            Some("workspace.key-envelope"),
        ),
        (
            "envelopes/envelope-wrong-epoch.json",
            &envelope_wrong_epoch,
            "error",
            Some("workspace.key-envelope"),
        ),
        (
            "envelopes/envelope-bad-signature.json",
            &envelope_bad_signature,
            "error",
            Some("workspace.key-envelope"),
        ),
        (
            "envelopes/envelope-unknown-suite.json",
            &envelope_unknown_suite,
            "error",
            Some("workspace.unsupported"),
        ),
    ];
    let mut envelope_cases = Vec::new();
    for (rel, envelope, kind, error) in envelope_files {
        let bytes = envelope.canonical_json().unwrap();
        write_fixture(&root, rel, &bytes, &mut files);
        envelope_cases.push(json!({
            "file": rel,
            "sha256": sha256_hex(&bytes),
            "expected": kind,
            "expectedError": error,
            "expectedWkHex": (kind == "ok").then_some(WK2_HEX),
        }));
    }

    // ── 对象容器夹具 ──
    let short_text = b"Synthetic workspace short text fixture (hivepost-workspace-v1).";
    let short_container = seal_workspace_object_with_material(
        &wk2,
        SYNTH_WORKSPACE,
        "version/v1-short-text",
        "version_body",
        2,
        2,
        short_text,
        &"01".repeat(12),
    )
    .unwrap();
    let asset_plaintext: Vec<u8> = (0..512u32).map(|i| (i % 251) as u8).collect();
    let asset_container = seal_workspace_object_with_material(
        &wk2,
        SYNTH_WORKSPACE,
        "asset/synthetic-asset-01",
        "asset",
        2,
        2,
        &asset_plaintext,
        &"02".repeat(12),
    )
    .unwrap();
    let empty_container = seal_workspace_object_with_material(
        &wk2,
        SYNTH_WORKSPACE,
        "record/synthetic-empty",
        "record_meta",
        2,
        2,
        b"",
        &"03".repeat(12),
    )
    .unwrap();

    // header 篡改（保持 header 长度不变，仅替换 objectKey 内容）
    let parsed_short = parse_workspace_object(&short_container).unwrap();
    let mut tampered_header_text = String::from_utf8(parsed_short.header_bytes.to_vec()).unwrap();
    tampered_header_text =
        tampered_header_text.replace("\"version/v1-short-text\"", "\"version/v2-short-text\"");
    let tampered_bytes = tampered_header_text.as_bytes();
    assert_eq!(tampered_bytes.len(), parsed_short.header_bytes.len());
    let mut header_tampered = Vec::new();
    header_tampered.extend_from_slice(OBJECT_MAGIC);
    header_tampered.extend_from_slice(&(tampered_bytes.len() as u32).to_be_bytes());
    header_tampered.extend_from_slice(tampered_bytes);
    header_tampered.extend_from_slice(parsed_short.ciphertext);

    let mut truncated = short_container.clone();
    truncated.pop();
    let mut appended = short_container.clone();
    appended.push(0x00);

    #[allow(clippy::type_complexity)]
    let object_fixtures: [(&str, &[u8], &[u8], Option<&str>); 6] = [
        (
            "objects/object-short-text.hpwobj",
            &short_container,
            short_text,
            None,
        ),
        (
            "objects/object-asset.hpwobj",
            &asset_container,
            &asset_plaintext,
            None,
        ),
        ("objects/object-empty.hpwobj", &empty_container, b"", None),
        (
            "objects/object-header-tampered.hpwobj",
            &header_tampered,
            short_text,
            Some("workspace.object"),
        ),
        (
            "objects/object-truncated.hpwobj",
            &truncated,
            short_text,
            Some("workspace.object"),
        ),
        (
            "objects/object-appended.hpwobj",
            &appended,
            short_text,
            Some("workspace.object"),
        ),
    ];
    let mut object_cases = Vec::new();
    for (rel, bytes, plaintext, error) in object_fixtures {
        write_fixture(&root, rel, bytes, &mut files);
        let digest = container_digest(bytes).unwrap();
        object_cases.push(json!({
            "file": rel,
            "sha256": sha256_hex(bytes),
            "containerDigest": digest,
            "plaintextSha256": sha256_hex(plaintext),
            "plaintextBytes": plaintext.len(),
            "expected": error.map_or("ok", |_| "error"),
            "expectedError": error,
        }));
    }

    // 最大边界 / 超限（确定性 spec，不提交 16 MiB 不可压缩二进制）
    let max_key = "version/max-boundary-01";
    let max_nonce = "04".repeat(12);
    let max_header = WorkspaceObjectHeader {
        format: WORKSPACE_OBJECT_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: SYNTH_WORKSPACE.to_string(),
        object_key: max_key.to_string(),
        object_type: "version_body".to_string(),
        key_epoch: 2,
        crypto_suite: SUITE_AES256GCM_V1.to_string(),
        nonce: max_nonce.clone(),
    };
    let max_header_len = max_header.canonical_json().unwrap().len();
    let max_plaintext_len = MAX_OBJECT_FILE_BYTES - 12 - max_header_len - 16;
    let max_plaintext: Vec<u8> = (0..max_plaintext_len).map(|i| (i % 251) as u8).collect();
    let max_container = seal_workspace_object_with_material(
        &wk2,
        SYNTH_WORKSPACE,
        max_key,
        "version_body",
        2,
        2,
        &max_plaintext,
        &max_nonce,
    )
    .unwrap();
    assert_eq!(max_container.len(), MAX_OBJECT_FILE_BYTES);
    let max_spec = json!({
        "format": "hivepost-workspace-object-spec",
        "schema": 1,
        "kind": "max-boundary",
        "workspaceId": SYNTH_WORKSPACE,
        "objectKey": max_key,
        "objectType": "version_body",
        "cryptoSuite": SUITE_AES256GCM_V1,
        "keyEpoch": 2,
        "activeKeyEpoch": 2,
        "nonce": max_nonce,
        "plaintextPattern": "index-mod-251",
        "plaintextSha256": sha256_hex(&max_plaintext),
        "plaintextBytes": max_plaintext_len,
        "expectedFileBytes": MAX_OBJECT_FILE_BYTES,
        "expectedSha256": sha256_hex(&max_container),
        "expectedContainerDigest": container_digest(&max_container).unwrap(),
        "expectedError": null,
    });
    let max_spec_bytes = canonicalize_value(&max_spec).unwrap();
    write_fixture(
        &root,
        "objects/object-max-boundary.spec.json",
        &max_spec_bytes,
        &mut files,
    );
    object_cases.push(json!({
        "file": "objects/object-max-boundary.spec.json",
        "sha256": sha256_hex(&max_spec_bytes),
        "kind": "max-boundary-spec",
        "expected": "ok",
        "expectedError": null,
    }));

    let oversize_spec = json!({
        "format": "hivepost-workspace-object-spec",
        "schema": 1,
        "kind": "oversize",
        "workspaceId": SYNTH_WORKSPACE,
        "objectKey": max_key,
        "objectType": "version_body",
        "cryptoSuite": SUITE_AES256GCM_V1,
        "keyEpoch": 2,
        "activeKeyEpoch": 2,
        "nonce": max_nonce,
        "plaintextPattern": "index-mod-251",
        "plaintextBytes": max_plaintext_len + 1,
        "expectedError": "workspace.object-too-large",
    });
    let oversize_spec_bytes = canonicalize_value(&oversize_spec).unwrap();
    write_fixture(
        &root,
        "objects/object-oversize.spec.json",
        &oversize_spec_bytes,
        &mut files,
    );
    object_cases.push(json!({
        "file": "objects/object-oversize.spec.json",
        "sha256": sha256_hex(&oversize_spec_bytes),
        "kind": "oversize-spec",
        "expected": "error",
        "expectedError": "workspace.object-too-large",
    }));

    // ── 恢复包夹具 ──
    let wk1_entry = WorkspaceKeyringEntry {
        key_epoch: 1,
        wk: WK1_HEX.to_string(),
    };
    let wk2_entry = WorkspaceKeyringEntry {
        key_epoch: 2,
        wk: WK2_HEX.to_string(),
    };
    let recovery_key = hex_bytes(RECOVERY_KEY_HEX);

    let plan_recovery = RecoverySharePlan {
        factor: FACTOR_RECOVERY.to_string(),
        code: Some(RECOVERY_CODE.to_string()),
        hsm_public_key_hex: None,
    };
    let plan_keeper = RecoverySharePlan {
        factor: FACTOR_KEEPER.to_string(),
        code: Some(KEEPER_CODE.to_string()),
        hsm_public_key_hex: None,
    };
    let plan_hsm = RecoverySharePlan {
        factor: FACTOR_HSM.to_string(),
        code: None,
        hsm_public_key_hex: Some(hsm_public_hex.clone()),
    };

    let material_2of2 = RecoverySealMaterial {
        kdf_salt_hex: "d4".repeat(16),
        nonce_hex: "e5".repeat(12),
        share_salts_hex: vec!["f6".repeat(16), "a7".repeat(16)],
        share_nonces_hex: vec!["b8".repeat(12), "c9".repeat(12)],
        hsm_ephemeral_secret_hex: None,
    };
    let recovery_2of2 = seal_workspace_recovery_package(
        SYNTH_WORKSPACE,
        1,
        2,
        1_760_000_600_000,
        OWNER_DEVICE_ID,
        std::slice::from_ref(&wk1_entry),
        &recovery_key,
        &[plan_recovery.clone(), plan_keeper.clone()],
        &owner_sig_secret,
        Some(&material_2of2),
    )
    .unwrap();

    let material_2of3 = RecoverySealMaterial {
        kdf_salt_hex: "d5".repeat(16),
        nonce_hex: "e6".repeat(12),
        share_salts_hex: vec!["f7".repeat(16), "a8".repeat(16), String::new()],
        share_nonces_hex: vec!["b9".repeat(12), "cb".repeat(12), "dc".repeat(12)],
        hsm_ephemeral_secret_hex: Some("de".repeat(32)),
    };
    let recovery_2of3 = seal_workspace_recovery_package(
        SYNTH_WORKSPACE,
        2,
        2,
        1_760_000_700_000,
        OWNER_DEVICE_ID,
        &[wk1_entry.clone(), wk2_entry.clone()],
        &recovery_key,
        &[plan_recovery, plan_keeper, plan_hsm],
        &owner_sig_secret,
        Some(&material_2of3),
    )
    .unwrap();

    let mut recovery_unknown_suite = recovery_2of2.clone();
    recovery_unknown_suite.shares[0].alg = "argon2id+aes-256-gcm-v2".to_string();
    let unsigned = recovery_unknown_suite.unsigned_value();
    let canonical = canonicalize_value(&unsigned).unwrap();
    recovery_unknown_suite.signature = owner_device.sign_message_hex(&domain_separated_message(
        DOMAIN_WORKSPACE_RECOVERY,
        &canonical,
    ));

    let mut recovery_cases = Vec::new();
    for (rel, package, kind, error) in [
        ("recovery/recovery-2of2.json", &recovery_2of2, "ok", None),
        ("recovery/recovery-2of3.json", &recovery_2of3, "ok", None),
        (
            "recovery/recovery-unknown-suite.json",
            &recovery_unknown_suite,
            "error",
            Some("workspace.unsupported"),
        ),
    ] {
        let bytes = package.canonical_json().unwrap();
        write_fixture(&root, rel, &bytes, &mut files);
        recovery_cases.push(json!({
            "file": rel,
            "sha256": sha256_hex(&bytes),
            "expected": kind,
            "expectedError": error,
            "recoveryVersion": package.recovery_version,
            "threshold": package.threshold,
            "sharesTotal": package.shares_total,
            "keyEpochs": package.key_epochs,
        }));
    }

    // ── 客户端 keystore 夹具 ──
    let keystore_payload = KeystorePayload {
        format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: SYNRTH_OWNER_ACCOUNT.to_string(),
        account_root_private_key: Some(OWNER_ACCOUNT_ROOT_SECRET.to_string()),
        devices: vec![KeystoreDeviceKey {
            device_id: OWNER_DEVICE_ID.to_string(),
            sig_private_key: OWNER_SIG_SECRET.to_string(),
            kex_private_key: OWNER_KEX_SECRET.to_string(),
            label: "合成 Owner 设备".to_string(),
        }],
    };
    let sealed_keystore = seal_workspace_device_keys_with_material(
        KEYSTORE_PASSPHRASE,
        &keystore_payload,
        &KeystoreSealMaterial {
            kdf_salt_hex: "1b".repeat(16),
            nonce_hex: "2c".repeat(12),
        },
    )
    .unwrap();
    let keystore_bytes = sealed_keystore.canonical_json().unwrap();
    write_fixture(
        &root,
        "keystore/workspace-device-keys.sealed.json",
        &keystore_bytes,
        &mut files,
    );

    // ── manifest ──
    let manifest = json!({
        "format": "hivepost-workspace-v1-fixtures",
        "schema": 1,
        "syntheticOnly": true,
        "generation": "cargo test -p hivepost-core --test workspace_vault_fixtures regenerate_workspace_v1_fixtures -- --ignored --nocapture",
        "note": "全部密钥/恢复码/正文均为合成测试数据；JSON 夹具为 JCS 规范字节（无尾随换行），sha256 按文件字节计算",
        "workspaceId": SYNTH_WORKSPACE,
        "files": Value::Object(files),
        "device": {
            "credentialOwner": "device-credential-owner.json",
            "credentialEditor": "device-credential-editor.json",
            "fingerprintOwner": "device-fingerprint-owner.json",
            "fingerprint": owner_credential.fingerprint_hex().unwrap(),
            "safetyCode": owner_credential.safety_code().unwrap(),
        },
        "directories": directory_cases,
        "envelopes": envelope_cases,
        "objects": object_cases,
        "recovery": recovery_cases,
        "keystore": [{
            "file": "keystore/workspace-device-keys.sealed.json",
            "sha256": sha256_hex(&keystore_bytes),
            "expected": "ok",
            "wrongPassError": "workspace.keystore-unseal",
        }],
    });
    let mut manifest_text = serde_json::to_string_pretty(&manifest).unwrap();
    manifest_text.push('\n');
    fs::write(root.join("manifest.json"), manifest_text).unwrap();
    println!("已生成 workspace-v1 夹具到 {}", root.display());
}

// ───────────── 夹具加载与预期校验测试 ─────────────

fn load_json(rel: &str) -> Value {
    let bytes = fs::read(fixtures_root().join(rel)).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn load_bytes(rel: &str) -> Vec<u8> {
    fs::read(fixtures_root().join(rel)).unwrap()
}

fn assert_code(result: Result<impl std::fmt::Debug, hivepost_core::KernelError>, code: &str) {
    match result {
        Ok(value) => panic!("expected error {code}, got Ok({value:?})"),
        Err(error) => assert_eq!(error.code(), Some(code), "unexpected error: {error}"),
    }
}

#[test]
fn workspace_v1_fixtures_match_manifest_sha256_and_expected_outcomes() {
    let manifest = load_json("manifest.json");
    assert_eq!(manifest["syntheticOnly"], true);
    let files = manifest["files"].as_object().unwrap();
    for (rel, expected_sha) in files {
        let bytes = load_bytes(rel);
        assert_eq!(
            sha256_hex(&bytes),
            expected_sha.as_str().unwrap(),
            "fixture sha256 mismatch: {rel}"
        );
    }
    let keys = load_json("keys.synthetic.json");
    let owner_root =
        AccountRoot::from_secret_hex(keys["accountRoots"]["owner"]["secret"].as_str().unwrap())
            .unwrap();
    let owner_device = DeviceKeys::from_secret_hex(
        keys["devices"]["owner"]["sigSecret"].as_str().unwrap(),
        keys["devices"]["owner"]["kexSecret"].as_str().unwrap(),
    )
    .unwrap();
    let editor_device = DeviceKeys::from_secret_hex(
        keys["devices"]["editor"]["sigSecret"].as_str().unwrap(),
        keys["devices"]["editor"]["kexSecret"].as_str().unwrap(),
    )
    .unwrap();
    let hsm_device = DeviceKeys::from_secret_hex(
        keys["devices"]["owner"]["sigSecret"].as_str().unwrap(),
        keys["hsm"]["secretKey"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(
        owner_root.public_key_hex(),
        keys["accountRoots"]["owner"]["publicKey"]
    );
    assert_eq!(
        owner_device.sig_public_key_hex(),
        keys["devices"]["owner"]["sigPublicKey"]
    );
    assert_eq!(
        owner_device.kex_public_key_hex(),
        keys["devices"]["owner"]["kexPublicKey"]
    );
    assert_eq!(
        editor_device.kex_public_key_hex(),
        keys["devices"]["editor"]["kexPublicKey"]
    );
    assert_eq!(hsm_device.kex_public_key_hex(), keys["hsm"]["publicKey"]);

    // 设备凭证与指纹
    let owner_cred = parse_device_credential(&load_bytes("device-credential-owner.json")).unwrap();
    owner_root.verify_credential(&owner_cred).unwrap();
    let editor_cred =
        parse_device_credential(&load_bytes("device-credential-editor.json")).unwrap();
    AccountRoot::from_secret_hex(keys["accountRoots"]["editor"]["secret"].as_str().unwrap())
        .unwrap()
        .verify_credential(&editor_cred)
        .unwrap();
    let fingerprint_doc = load_json("device-fingerprint-owner.json");
    assert_eq!(
        fingerprint_doc["fingerprint"].as_str().unwrap(),
        owner_cred.fingerprint_hex().unwrap()
    );
    assert_eq!(
        fingerprint_doc["safetyCode"].as_str().unwrap(),
        owner_cred.safety_code().unwrap()
    );
    assert_eq!(owner_cred.safety_code().unwrap().split(' ').count(), 10);
    assert_eq!(
        fingerprint_doc["qrPayload"].as_str().unwrap(),
        owner_cred.qr_payload().unwrap()
    );
    assert_eq!(
        fingerprint_doc["credentialSha256"].as_str().unwrap(),
        owner_cred.credential_sha256().unwrap()
    );

    // 目录链
    let mut dirs: Vec<WorkspaceDirectory> = Vec::new();
    for entry in manifest["directories"].as_array().unwrap() {
        let dir = parse_workspace_directory(&load_bytes(entry["file"].as_str().unwrap())).unwrap();
        assert_eq!(
            dir.directory_sha256().unwrap(),
            entry["directorySha256"].as_str().unwrap()
        );
        assert_eq!(dir.version, entry["version"].as_u64().unwrap());
        assert_eq!(dir.key_epoch, entry["keyEpoch"].as_u64().unwrap());
        assert_eq!(dir.rotation_state, entry["rotationState"].as_str().unwrap());
        dirs.push(dir);
    }
    assert_eq!(dirs.len(), 4);
    verify_directory_chain(None, &dirs[0]).unwrap();
    verify_directory_chain(Some(&dirs[0]), &dirs[1]).unwrap();
    verify_directory_chain(Some(&dirs[1]), &dirs[2]).unwrap();
    verify_directory_chain(Some(&dirs[2]), &dirs[3]).unwrap();
    let completed_dir = dirs.last().unwrap();
    let v1_dir = &dirs[0];
    // 回滚/乱序拒绝
    assert_code(
        verify_directory_chain(Some(&dirs[1]), v1_dir),
        "workspace.directory",
    );
    assert_code(
        verify_directory_chain(Some(&dirs[0]), &dirs[2]),
        "workspace.directory",
    );
    assert_code(
        verify_directory_chain(Some(&dirs[2]), &dirs[1]),
        "workspace.directory",
    );
    // 缺前序链的“首版”拒绝
    assert_code(
        verify_directory_chain(None, &dirs[1]),
        "workspace.directory",
    );

    // 信封
    let wk2 = keys["workspaceKeys"]["2"].as_str().unwrap();
    let expected_wk2: [u8; 32] = {
        let mut out = [0u8; 32];
        out.copy_from_slice(&hex::decode(wk2).unwrap());
        out
    };
    for entry in manifest["envelopes"].as_array().unwrap() {
        let envelope: WorkspaceKeyEnvelope =
            serde_json::from_slice(&load_bytes(entry["file"].as_str().unwrap())).unwrap();
        let rel = entry["file"].as_str().unwrap();
        let outcome = open_workspace_key_envelope_for_directory(
            &envelope,
            &owner_device.kex_secret_hex(),
            completed_dir,
        );
        match entry["expectedError"].as_str() {
            None => {
                let wk = outcome.unwrap();
                assert_eq!(wk, expected_wk2, "valid envelope should unwrap WK_2: {rel}");
                assert_eq!(entry["expectedWkHex"].as_str().unwrap(), wk2);
            }
            Some(code) => assert_code(outcome, code),
        }
    }

    // 对象容器
    let wk2_arr = expected_wk2;
    let workspace_id = manifest["workspaceId"].as_str().unwrap();
    for entry in manifest["objects"].as_array().unwrap() {
        let rel = entry["file"].as_str().unwrap();
        let bytes = load_bytes(rel);
        if rel.ends_with(".spec.json") {
            let spec = load_json(rel);
            let plaintext_len = spec["plaintextBytes"].as_u64().unwrap() as usize;
            let plaintext: Vec<u8> = (0..plaintext_len).map(|i| (i % 251) as u8).collect();
            let outcome = seal_workspace_object_with_material(
                &wk2_arr,
                spec["workspaceId"].as_str().unwrap(),
                spec["objectKey"].as_str().unwrap(),
                spec["objectType"].as_str().unwrap(),
                spec["keyEpoch"].as_u64().unwrap(),
                spec["activeKeyEpoch"].as_u64().unwrap(),
                &plaintext,
                spec["nonce"].as_str().unwrap(),
            );
            if let Some(code) = entry["expectedError"].as_str() {
                assert_code(outcome, code);
            } else {
                let container = outcome.unwrap();
                assert_eq!(
                    container.len() as u64,
                    spec["expectedFileBytes"].as_u64().unwrap()
                );
                assert_eq!(
                    sha256_hex(&container),
                    spec["expectedSha256"].as_str().unwrap()
                );
                assert_eq!(
                    container_digest(&container).unwrap(),
                    spec["expectedContainerDigest"].as_str().unwrap()
                );
                assert_eq!(
                    sha256_hex(&plaintext),
                    spec["plaintextSha256"].as_str().unwrap()
                );
                let (header, opened) =
                    open_workspace_object(&wk2_arr, &container, workspace_id, Some(2)).unwrap();
                assert_eq!(header.object_key, spec["objectKey"].as_str().unwrap());
                assert_eq!(opened, plaintext);
            }
        } else {
            let plaintext_ref: Option<Vec<u8>> = match rel {
                "objects/object-short-text.hpwobj"
                | "objects/object-header-tampered.hpwobj"
                | "objects/object-truncated.hpwobj"
                | "objects/object-appended.hpwobj" => Some(
                    b"Synthetic workspace short text fixture (hivepost-workspace-v1).".to_vec(),
                ),
                "objects/object-asset.hpwobj" => {
                    Some((0..512u32).map(|i| (i % 251) as u8).collect())
                }
                "objects/object-empty.hpwobj" => Some(Vec::new()),
                other => panic!("unexpected object fixture {other}"),
            };
            let plaintext = plaintext_ref.unwrap();
            assert_eq!(
                sha256_hex(&plaintext),
                entry["plaintextSha256"].as_str().unwrap()
            );
            assert_eq!(
                container_digest(&bytes).unwrap(),
                entry["containerDigest"].as_str().unwrap()
            );
            let outcome = open_workspace_object(&wk2_arr, &bytes, workspace_id, None);
            match entry["expectedError"].as_str() {
                None => {
                    let (header, opened) = outcome.unwrap();
                    assert_eq!(header.key_epoch, 2);
                    assert_eq!(opened, plaintext);
                    let (_, digest) =
                        validate_workspace_object_for_write(&bytes, workspace_id, 2).unwrap();
                    assert_eq!(digest, entry["containerDigest"].as_str().unwrap());
                }
                Some(code) => assert_code(outcome, code),
            }
        }
    }

    // 恢复包
    let owner_sig_public = owner_device.sig_public_key_hex();
    let recovery_code = keys["factorCodes"]["recoveryCode"].as_str().unwrap();
    let keeper_code = keys["factorCodes"]["keeperCode"].as_str().unwrap();
    let hsm_secret = keys["hsm"]["secretKey"].as_str().unwrap();
    for entry in manifest["recovery"].as_array().unwrap() {
        let rel = entry["file"].as_str().unwrap();
        let package = parse_workspace_recovery_package(&load_bytes(rel)).unwrap();
        if let Some(code) = entry["expectedError"].as_str() {
            let outcome = open_workspace_recovery_package(
                &package,
                &owner_sig_public,
                &RecoveryUnlockInputs {
                    recovery_code: Some(recovery_code),
                    keeper_code: Some(keeper_code),
                    hsm_secret_key_hex: None,
                },
            );
            assert_code(outcome, code);
            assert_code(package.validate_shape(), code);
            continue;
        }
        let inputs = RecoveryUnlockInputs {
            recovery_code: Some(recovery_code),
            keeper_code: Some(keeper_code),
            hsm_secret_key_hex: None,
        };
        let keyring =
            open_workspace_recovery_package(&package, &owner_sig_public, &inputs).unwrap();
        assert_eq!(keyring.format, KEYRING_FORMAT);
        assert_eq!(keyring.workspace_id, workspace_id);
        assert_eq!(
            keyring.keys.iter().map(|k| k.key_epoch).collect::<Vec<_>>(),
            package.key_epochs
        );
        assert_eq!(
            keyring.keys[0].wk,
            keys["workspaceKeys"]["1"].as_str().unwrap()
        );
        if package.key_epochs.len() > 1 {
            assert_eq!(
                keyring.keys[1].wk,
                keys["workspaceKeys"]["2"].as_str().unwrap()
            );
        }

        // 缺份 / 错码
        let recovery_only = open_workspace_recovery_package(
            &package,
            &owner_sig_public,
            &RecoveryUnlockInputs {
                recovery_code: Some(recovery_code),
                keeper_code: None,
                hsm_secret_key_hex: None,
            },
        );
        assert_code(recovery_only, "workspace.recovery-shares");
        let wrong_code = open_workspace_recovery_package(
            &package,
            &owner_sig_public,
            &RecoveryUnlockInputs {
                recovery_code: Some("WRONG-CODE"),
                keeper_code: Some(keeper_code),
                hsm_secret_key_hex: None,
            },
        );
        assert_code(wrong_code, "workspace.recovery-unseal");
        if rel.ends_with("recovery-2of3.json") {
            // 保管人码 + 平台 HSM 份额也能达到阈值；HSM 单份不足
            let keeper_hsm = open_workspace_recovery_package(
                &package,
                &owner_sig_public,
                &RecoveryUnlockInputs {
                    recovery_code: None,
                    keeper_code: Some(keeper_code),
                    hsm_secret_key_hex: Some(hsm_secret),
                },
            )
            .unwrap();
            assert_eq!(keeper_hsm.keys, keyring.keys);
            let hsm_only = open_workspace_recovery_package(
                &package,
                &owner_sig_public,
                &RecoveryUnlockInputs {
                    recovery_code: None,
                    keeper_code: None,
                    hsm_secret_key_hex: Some(hsm_secret),
                },
            );
            assert_code(hsm_only, "workspace.recovery-shares");
        }
    }

    // keystore
    let keystore_bytes = load_bytes("keystore/workspace-device-keys.sealed.json");
    let sealed = parse_sealed_workspace_device_keys(&keystore_bytes).unwrap();
    let passphrase = keys["keystorePassphrase"].as_str().unwrap();
    let payload = unseal_workspace_device_keys(&sealed, passphrase).unwrap();
    assert_eq!(payload.account_id, SYNRTH_OWNER_ACCOUNT);
    assert_eq!(
        payload.devices[0].sig_private_key,
        keys["devices"]["owner"]["sigSecret"].as_str().unwrap()
    );
    assert_eq!(
        payload.devices[0].kex_private_key,
        keys["devices"]["owner"]["kexSecret"].as_str().unwrap()
    );
    assert_code(
        unseal_workspace_device_keys(&sealed, "wrong-passphrase"),
        "workspace.keystore-unseal",
    );
}
