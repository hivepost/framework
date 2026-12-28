//! S1 恢复切片 A 内核单测：账号根恢复套件格式/口令/篡改/公钥派生/0600/拒绝覆盖/
//! Debug 脱敏与 CLI `account-recovery-export` 离线冒烟。仅合成数据。

use hivepost_core::workspace_vault::client::run_cli;
use hivepost_core::workspace_vault::*;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

fn sample_payload(account_id: &str, root: &AccountRoot) -> AccountRootRecoveryPayload {
    AccountRootRecoveryPayload {
        format: ACCOUNT_ROOT_RECOVERY_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: account_id.to_string(),
        root_public_key: root.public_key_hex(),
        root_private_key: root.secret_hex(),
        created_at_ms: 1_760_000_000_000,
    }
}

#[test]
fn recovery_kit_roundtrip_format_and_debug_redaction() {
    let root = AccountRoot::generate();
    let payload = sample_payload("acc_kit_roundtrip", &root);
    let kit = seal_account_root_recovery_kit("kit-pass-123", &payload).unwrap();
    assert_eq!(kit.format, ACCOUNT_ROOT_RECOVERY_FORMAT);
    assert_eq!(kit.schema, SCHEMA_V1);
    assert_eq!(kit.account_id, "acc_kit_roundtrip");
    assert_eq!(kit.root_public_key, root.public_key_hex());
    assert_eq!(kit.kdf.alg, "argon2id");
    assert_eq!(kit.kdf.m, 65536);
    assert_eq!(kit.kdf.t, 3);
    assert_eq!(kit.kdf.p, 1);
    assert_eq!(kit.kdf.salt.len(), 32);
    assert_eq!(kit.nonce.len(), 24);
    kit.validate_shape().unwrap();

    let bytes = kit.canonical_json().unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(!text.contains(&root.secret_hex()), "套件不得含根私钥明文");
    assert!(!text.contains("kit-pass-123"), "套件不得含套件口令");
    let parsed = parse_account_root_recovery_kit(&bytes).unwrap();
    assert_eq!(parsed, kit);

    let unsealed = unseal_account_root_recovery_kit(&kit, "kit-pass-123").unwrap();
    assert_eq!(unsealed, payload);
    assert_eq!(unsealed.root_private_key, root.secret_hex());

    let debug_payload = format!("{:?}", payload);
    assert!(debug_payload.contains("<redacted>"));
    assert!(!debug_payload.contains(&root.secret_hex()));
    let debug_kit = format!("{:?}", kit);
    assert!(debug_kit.contains("<sealed>"));
    assert!(!debug_kit.contains(&kit.ciphertext));

    // 同口令 + 随机盐/nonce：两次密封密文不同。
    let again = seal_account_root_recovery_kit("kit-pass-123", &payload).unwrap();
    assert_ne!(again.ciphertext, kit.ciphertext);
    assert_ne!(again.kdf.salt, kit.kdf.salt);
}

#[test]
fn recovery_kit_wrong_password_tamper_and_shape_rules() {
    let root = AccountRoot::generate();
    let payload = sample_payload("acc_kit_tamper", &root);
    let kit = seal_account_root_recovery_kit("correct-pass", &payload).unwrap();

    let wrong = unseal_account_root_recovery_kit(&kit, "wrong-pass").unwrap_err();
    assert_eq!(wrong.code(), Some("account.root-recovery"));
    assert!(!wrong.to_string().contains("correct-pass"));
    assert!(!wrong.to_string().contains(&root.secret_hex()));

    // 篡改 ciphertext / nonce / 顶层元数据：AAD 或 GCM tag 拒绝。
    let mut bad = kit.clone();
    let mut chars: Vec<char> = bad.ciphertext.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    bad.ciphertext = chars.into_iter().collect();
    assert_eq!(
        unseal_account_root_recovery_kit(&bad, "correct-pass")
            .unwrap_err()
            .code(),
        Some("account.root-recovery")
    );
    let mut bad = kit.clone();
    bad.nonce = "00".repeat(12);
    assert!(unseal_account_root_recovery_kit(&bad, "correct-pass").is_err());
    let mut bad = kit.clone();
    bad.account_id = "acc_kit_other".to_string();
    assert!(unseal_account_root_recovery_kit(&bad, "correct-pass").is_err());
    let other_root = AccountRoot::generate();
    let mut bad = kit.clone();
    bad.root_public_key = other_root.public_key_hex();
    assert!(unseal_account_root_recovery_kit(&bad, "correct-pass").is_err());

    // 参数低于默认值 / 非法 kdf / 未知字段 / 超限。
    let mut low = kit.clone();
    low.kdf.m = 1024;
    assert_eq!(
        low.validate_shape().unwrap_err().code(),
        Some("account.root-recovery")
    );
    let mut bad_alg = kit.clone();
    bad_alg.kdf.alg = "scrypt".to_string();
    assert_eq!(
        bad_alg.validate_shape().unwrap_err().code(),
        Some("account.root-recovery")
    );
    let mut value: Value = serde_json::from_slice(&kit.canonical_json().unwrap()).unwrap();
    value["extra"] = json!(true);
    let err = parse_account_root_recovery_kit(&serde_json::to_vec(&value).unwrap()).unwrap_err();
    assert_eq!(err.code(), Some("account.root-recovery"));
    let oversized = vec![b' '; MAX_ACCOUNT_ROOT_RECOVERY_KIT_BYTES + 1];
    let err = parse_account_root_recovery_kit(&oversized).unwrap_err();
    assert_eq!(err.code(), Some("account.root-recovery"));
    let err = parse_account_root_recovery_kit(b"not json").unwrap_err();
    assert_eq!(err.code(), Some("account.root-recovery"));
}

#[test]
fn recovery_kit_rejects_mismatched_root_key_derivation() {
    let root = AccountRoot::generate();
    let other = AccountRoot::generate();
    let mut payload = sample_payload("acc_kit_mismatch", &root);
    payload.root_public_key = other.public_key_hex();
    let err = seal_account_root_recovery_kit("pass", &payload).unwrap_err();
    assert_eq!(err.code(), Some("account.root-recovery"));
    assert!(err.to_string().contains("公钥派生不符"));
    let mut payload = sample_payload("acc_kit_mismatch", &root);
    payload.root_public_key = "zz".repeat(32);
    assert_eq!(
        seal_account_root_recovery_kit("pass", &payload)
            .unwrap_err()
            .code(),
        Some("account.root-recovery")
    );
    let mut payload = sample_payload("acc_kit_mismatch", &root);
    payload.created_at_ms = 0;
    assert_eq!(
        seal_account_root_recovery_kit("pass", &payload)
            .unwrap_err()
            .code(),
        Some("account.root-recovery")
    );
    let payload = sample_payload("acc_kit_mismatch", &root);
    assert_eq!(
        seal_account_root_recovery_kit("", &payload)
            .unwrap_err()
            .code(),
        Some("account.root-recovery")
    );
}

#[test]
fn recovery_kit_file_private_atomic_and_refuses_overwrite() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("kits");
    let path = dir.join("account-root-kit.json");
    let root = AccountRoot::generate();
    let payload = sample_payload("acc_kit_file", &root);
    let kit = seal_account_root_recovery_kit("file-pass", &payload).unwrap();
    save_account_root_recovery_kit_file(&path, &kit).unwrap();
    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains(&root.secret_hex()));
    assert!(!raw.contains("file-pass"));
    let loaded = read_account_root_recovery_kit_file(&path).unwrap();
    assert_eq!(loaded, kit);
    assert_eq!(
        unseal_account_root_recovery_kit(&loaded, "file-pass").unwrap(),
        payload
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // 拒绝覆盖既有文件，原文件保持不变且不残留临时文件。
    let err = save_account_root_recovery_kit_file(&path, &kit).unwrap_err();
    assert_eq!(err.code(), Some("account.root-recovery"));
    assert_eq!(fs::read_to_string(&path).unwrap(), raw);
    let names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec!["account-root-kit.json".to_string()]);

    let missing = read_account_root_recovery_kit_file(&dir.join("missing.json")).unwrap_err();
    assert_eq!(missing.code(), Some("account.root-recovery"));
    let bad_path = dir.join("bad.json");
    fs::write(&bad_path, b"{\"format\":\"x\"}").unwrap();
    assert_eq!(
        read_account_root_recovery_kit_file(&bad_path)
            .unwrap_err()
            .code(),
        Some("account.root-recovery")
    );
}

fn write_secret(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
}

fn export_argv(
    out: &Path,
    kit_password_file: &Path,
    state_dir: &Path,
    keystore_password_file: &Path,
) -> Vec<String> {
    vec![
        "account-recovery-export".to_string(),
        "--out".to_string(),
        out.to_string_lossy().to_string(),
        "--kit-password-file".to_string(),
        kit_password_file.to_string_lossy().to_string(),
        "--state-dir".to_string(),
        state_dir.to_string_lossy().to_string(),
        "--keystore-password-file".to_string(),
        keystore_password_file.to_string_lossy().to_string(),
        "--json".to_string(),
    ]
}

#[test]
fn cli_account_recovery_export_smoke_refuses_overwrite_and_redacts() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let root = AccountRoot::generate();
    let keys = DeviceKeys::generate();
    let device_id = new_device_id();
    let keystore_payload = KeystorePayload {
        format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: "acc_cli_export".to_string(),
        account_root_private_key: Some(root.secret_hex()),
        devices: vec![KeystoreDeviceKey {
            device_id,
            sig_private_key: keys.sig_secret_hex(),
            kex_private_key: keys.kex_secret_hex(),
            label: "laptop".to_string(),
        }],
    };
    let sealed = seal_workspace_device_keys("ks-pass-456", &keystore_payload).unwrap();
    save_workspace_keystore_file(&state_dir.join(KEYSTORE_FILE_NAME), &sealed).unwrap();
    let kit_pw_plain = "kit pass secret 789";
    let ks_pw_file = tmp.path().join("ks-pw.txt");
    let kit_pw_file = tmp.path().join("kit-pw.txt");
    write_secret(&ks_pw_file, "ks-pass-456");
    write_secret(&kit_pw_file, kit_pw_plain);
    let out = tmp.path().join("account-root-kit.json");
    let result = run_cli(&export_argv(&out, &kit_pw_file, &state_dir, &ks_pw_file));
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
    let value: Value = serde_json::from_str(result.stdout.trim()).unwrap();
    assert_eq!(value["ok"], true);
    assert_eq!(value["format"], ACCOUNT_ROOT_RECOVERY_FORMAT);
    assert_eq!(value["schema"], SCHEMA_V1);
    assert_eq!(value["accountId"], "acc_cli_export");
    assert_eq!(value["rootPublicKey"], root.public_key_hex());
    assert_eq!(value["kitFile"], out.to_string_lossy().as_ref());
    assert!(value.get("ciphertext").is_none());
    assert!(!result.stdout.contains(&root.secret_hex()));
    assert!(!result.stdout.contains(kit_pw_plain));
    assert!(!result.stderr.contains(kit_pw_plain));
    let raw = fs::read_to_string(&out).unwrap();
    assert!(!raw.contains(&root.secret_hex()));
    assert!(!raw.contains(kit_pw_plain));
    let kit = read_account_root_recovery_kit_file(&out).unwrap();
    let unsealed = unseal_account_root_recovery_kit(&kit, kit_pw_plain).unwrap();
    assert_eq!(unsealed.root_private_key, root.secret_hex());

    // 既有输出文件拒绝覆盖。
    let overwrite = run_cli(&export_argv(&out, &kit_pw_file, &state_dir, &ks_pw_file));
    assert_eq!(overwrite.exit_code, 1);
    let value: Value = serde_json::from_str(overwrite.stdout.trim()).unwrap();
    assert_eq!(value["ok"], false);
    assert_eq!(value["code"], "account.root-recovery");
    assert_eq!(fs::read_to_string(&out).unwrap(), raw);

    // 缺套件口令 / 错误使用 --kit-password-stdin 的参数错误。
    let missing_kit_pw = run_cli(&[
        "account-recovery-export".to_string(),
        "--out".to_string(),
        tmp.path().join("other.json").to_string_lossy().to_string(),
        "--state-dir".to_string(),
        state_dir.to_string_lossy().to_string(),
        "--keystore-password-file".to_string(),
        ks_pw_file.to_string_lossy().to_string(),
        "--json".to_string(),
    ]);
    assert_eq!(missing_kit_pw.exit_code, 2);
    let value: Value = serde_json::from_str(missing_kit_pw.stdout.trim()).unwrap();
    assert_eq!(value["code"], "workspace.cli");
    let bad_flag = run_cli(&[
        "device-list".to_string(),
        "--kit-password-stdin".to_string(),
        "--json".to_string(),
    ]);
    assert_eq!(bad_flag.exit_code, 2);
    assert_eq!(
        serde_json::from_str::<Value>(bad_flag.stdout.trim()).unwrap()["code"],
        "workspace.cli"
    );

    // keystore 不含根私钥：导出拒绝（workspace.keystore）。
    let no_root_dir = tmp.path().join("state-no-root");
    fs::create_dir_all(&no_root_dir).unwrap();
    let mut no_root_payload = keystore_payload;
    no_root_payload.account_root_private_key = None;
    let sealed = seal_workspace_device_keys("ks-pass-456", &no_root_payload).unwrap();
    save_workspace_keystore_file(&no_root_dir.join(KEYSTORE_FILE_NAME), &sealed).unwrap();
    let no_root = run_cli(&export_argv(
        &tmp.path().join("no-root-kit.json"),
        &kit_pw_file,
        &no_root_dir,
        &ks_pw_file,
    ));
    assert_eq!(no_root.exit_code, 1);
    let value: Value = serde_json::from_str(no_root.stdout.trim()).unwrap();
    assert_eq!(value["code"], "workspace.keystore");
    assert!(!tmp.path().join("no-root-kit.json").exists());
}
