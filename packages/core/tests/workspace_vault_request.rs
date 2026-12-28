//! 设备请求签名纯函数与防重放窗口测试（S1 切片 2B，ADR 0102 §8）。
//! 仅纯函数；服务器路由/鉴权失败语义见 `apps/server/tests/platform_workspace_e2ee_http.rs`。

use hivepost_core::workspace_vault::*;
use hivepost_core::KernelError;
use serde_json::json;

const WORKSPACE: &str = "ws_unit_e2ee";
const DEVICE_ID: &str = "dv_11111111111111111111111111111111";
const OTHER_DEVICE_ID: &str = "dv_22222222222222222222222222222222";
const SIG_SECRET: &str = "2100000000000000000000000000000000000000000000000000000000000000";
const OTHER_SIG_SECRET: &str = "2200000000000000000000000000000000000000000000000000000000000000";
const NONCE: &str = "0123456789abcdef0123456789abcdef";
const BODY_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NOW: u64 = 1_760_000_000_000;

fn assert_code<T>(result: Result<T, KernelError>, code: &str) {
    match result {
        Ok(_) => panic!("expected error {code}, got Ok(())"),
        Err(error) => assert_eq!(error.code(), Some(code), "unexpected error: {error}"),
    }
}

fn sample_request() -> WorkspaceRequestSignature {
    WorkspaceRequestSignature {
        method: "PUT".to_string(),
        path: format!("/api/workspaces/{WORKSPACE}/objects/version/c1"),
        workspace_id: WORKSPACE.to_string(),
        device_id: DEVICE_ID.to_string(),
        timestamp_ms: NOW,
        nonce: NONCE.to_string(),
        body_sha256: BODY_SHA.to_string(),
    }
}

fn public_key_for(secret_hex: &str) -> String {
    let keys = DeviceKeys::from_secret_hex(secret_hex, secret_hex).unwrap();
    keys.sig_public_key_hex()
}

#[test]
fn request_signature_roundtrip_and_domain_separation() {
    let request = sample_request();
    let signature = sign_workspace_request(SIG_SECRET, &request).unwrap();
    assert_eq!(signature.len(), 128);
    assert!(signature
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    let public_key = public_key_for(SIG_SECRET);
    verify_workspace_request_signature(&public_key, &request, &signature).unwrap();
    verify_workspace_request_at(
        &public_key,
        &request,
        &signature,
        NOW,
        REQUEST_TIMESTAMP_WINDOW_MS,
    )
    .unwrap();

    // 签名输入固定为域前缀 + "\n" + JCS 规范化 JSON（键按码点排序）。
    let message = request.signing_message().unwrap();
    let expected_prefix = format!("{DOMAIN_WORKSPACE_REQUEST}\n");
    assert!(message.starts_with(expected_prefix.as_bytes()));
    let canonical = &message[expected_prefix.len()..];
    let expected = canonicalize_value(&json!({
        "bodySha256": BODY_SHA,
        "deviceId": DEVICE_ID,
        "method": "PUT",
        "nonce": NONCE,
        "path": format!("/api/workspaces/{WORKSPACE}/objects/version/c1"),
        "timestampMs": NOW,
        "workspaceId": WORKSPACE,
    }))
    .unwrap();
    assert_eq!(canonical, expected.as_slice());
    // 不复用同步中继签名域。
    assert_ne!(DOMAIN_WORKSPACE_REQUEST, "hivepost/sync-relay/v1");
    assert_ne!(DOMAIN_WORKSPACE_REQUEST, DOMAIN_WORKSPACE_DIRECTORY);
    assert_ne!(DOMAIN_WORKSPACE_REQUEST, DOMAIN_WORKSPACE_OBJECT);
}

#[test]
fn request_signature_rejects_tampered_fields_and_wrong_device_key() {
    let request = sample_request();
    let signature = sign_workspace_request(SIG_SECRET, &request).unwrap();
    let public_key = public_key_for(SIG_SECRET);

    let mutations: Vec<(&str, WorkspaceRequestSignature)> = vec![
        ("method", {
            let mut r = request.clone();
            r.method = "POST".to_string();
            r
        }),
        ("path", {
            let mut r = request.clone();
            r.path = format!("/api/workspaces/{WORKSPACE}/objects/version/c2");
            r
        }),
        ("workspaceId", {
            let mut r = request.clone();
            r.workspace_id = "ws_other".to_string();
            r
        }),
        ("deviceId", {
            let mut r = request.clone();
            r.device_id = OTHER_DEVICE_ID.to_string();
            r
        }),
        ("timestampMs", {
            let mut r = request.clone();
            r.timestamp_ms = NOW + 1;
            r
        }),
        ("nonce", {
            let mut r = request.clone();
            r.nonce = "ffffffffffffffffffffffffffffffff".to_string();
            r
        }),
        ("bodySha256", {
            let mut r = request.clone();
            r.body_sha256 = workspace_request_body_sha256(b"other body");
            r
        }),
    ];
    for (field, mutated) in mutations {
        assert!(mutated.validate_fields().is_ok(), "{field}");
        assert_code(
            verify_workspace_request_signature(&public_key, &mutated, &signature),
            "workspace.request",
        );
    }

    // 篡改签名本身。
    let mut bad_sig = signature.clone();
    let last = if bad_sig.ends_with('0') { '1' } else { '0' };
    bad_sig.pop();
    bad_sig.push(last);
    assert_code(
        verify_workspace_request_signature(&public_key, &request, &bad_sig),
        "workspace.request",
    );

    // 错设备公钥（另一台设备的签名无法通过本设备公钥验证）。
    let other_public = public_key_for(OTHER_SIG_SECRET);
    assert_code(
        verify_workspace_request_signature(&other_public, &request, &signature),
        "workspace.request",
    );
    let other_signature = sign_workspace_request(OTHER_SIG_SECRET, &request).unwrap();
    assert_code(
        verify_workspace_request_signature(&public_key, &request, &other_signature),
        "workspace.request",
    );

    // 错账号由服务端 device.account_id == session.account_id 绑定校验；
    // 纯函数层保证 deviceId 在签名输入内且设备公钥与签名匹配。
}

#[test]
fn request_timestamp_window_is_plus_minus_five_minutes() {
    let request = sample_request();
    let signature = sign_workspace_request(SIG_SECRET, &request).unwrap();
    let public_key = public_key_for(SIG_SECRET);
    let window = REQUEST_TIMESTAMP_WINDOW_MS;
    assert_eq!(window, 5 * 60 * 1000);

    verify_workspace_request_at(&public_key, &request, &signature, NOW, window).unwrap();
    verify_workspace_request_at(&public_key, &request, &signature, NOW + window, window).unwrap();
    verify_workspace_request_at(&public_key, &request, &signature, NOW - window + 10, window)
        .unwrap();
    assert_code(
        verify_workspace_request_at(&public_key, &request, &signature, NOW + window + 1, window),
        "workspace.request",
    );
    assert_code(
        verify_workspace_request_at(
            &public_key,
            &request,
            &signature,
            NOW.saturating_sub(window + 1),
            window,
        ),
        "workspace.request",
    );
}

#[test]
fn request_body_digest_binds_exact_bytes_and_empty_body_value() {
    assert_eq!(
        workspace_request_body_sha256(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let body = b"HPWOBJ01\x00\x00\x00\x02{}payload";
    let mut request = sample_request();
    request.body_sha256 = workspace_request_body_sha256(body);
    let signature = sign_workspace_request(SIG_SECRET, &request).unwrap();
    let public_key = public_key_for(SIG_SECRET);
    verify_workspace_request_signature(&public_key, &request, &signature).unwrap();

    // 实际收到的正文与签名时摘要不一致（哪怕 1 字节）。
    let mut changed = body.to_vec();
    changed.push(0);
    let mut mismatched = request.clone();
    mismatched.body_sha256 = workspace_request_body_sha256(&changed);
    assert_code(
        verify_workspace_request_signature(&public_key, &mismatched, &signature),
        "workspace.request",
    );
}

#[test]
fn request_rejects_malformed_fields_and_unknown_json_keys() {
    let base = sample_request();
    let cases: Vec<WorkspaceRequestSignature> = vec![
        WorkspaceRequestSignature {
            method: "put".to_string(),
            ..base.clone()
        },
        WorkspaceRequestSignature {
            method: String::new(),
            ..base.clone()
        },
        WorkspaceRequestSignature {
            path: "api/workspaces/no-slash".to_string(),
            ..base.clone()
        },
        WorkspaceRequestSignature {
            path: format!("/api/workspaces/{WORKSPACE}?x=1"),
            ..base.clone()
        },
        WorkspaceRequestSignature {
            workspace_id: "not-a-workspace".to_string(),
            ..base.clone()
        },
        WorkspaceRequestSignature {
            device_id: "device-1".to_string(),
            ..base.clone()
        },
        WorkspaceRequestSignature {
            timestamp_ms: 0,
            ..base.clone()
        },
        WorkspaceRequestSignature {
            nonce: "ABCDEF0123456789ABCDEF0123456789".to_string(),
            ..base.clone()
        },
        WorkspaceRequestSignature {
            nonce: "0123".to_string(),
            ..base.clone()
        },
        WorkspaceRequestSignature {
            body_sha256: "A".repeat(64),
            ..base.clone()
        },
    ];
    for case in cases {
        assert_code(case.validate_fields(), "workspace.request");
    }

    let unknown = json!({
        "method": "GET",
        "path": "/api/workspaces",
        "workspaceId": "",
        "deviceId": DEVICE_ID,
        "timestampMs": NOW,
        "nonce": NONCE,
        "bodySha256": BODY_SHA,
        "extra": true,
    });
    let parsed: Result<WorkspaceRequestSignature, _> = serde_json::from_value(unknown);
    assert!(parsed.is_err(), "未知字段必须拒绝");
    // 账户级/创建自动生成 id 的请求允许空 workspaceId。
    let mut account_level = base;
    account_level.workspace_id = String::new();
    account_level.path = "/api/workspaces".to_string();
    account_level.method = "POST".to_string();
    account_level.validate_fields().unwrap();
}

#[test]
fn request_nonce_window_rejects_replay_and_expires_lazily() {
    let mut window = RequestNonceWindow::new();
    assert!(window.is_empty());
    let ttl_ms = REQUEST_TIMESTAMP_WINDOW_MS * 2;
    window.record(DEVICE_ID, NONCE, NOW, ttl_ms).unwrap();
    assert_eq!(window.len(), 1);
    assert_code(
        window.record(DEVICE_ID, NONCE, NOW + 1, ttl_ms),
        "workspace.request-replay",
    );
    // 同一 nonce 另一设备独立计数（按 (deviceId, nonce)）。
    window
        .record(OTHER_DEVICE_ID, NONCE, NOW + 2, ttl_ms)
        .unwrap();
    assert_eq!(window.len(), 2);
    // 窗口未过期前继续拒绝（TTL 到期前 1ms）。
    assert_code(
        window.record(DEVICE_ID, NONCE, NOW + ttl_ms - 1, ttl_ms),
        "workspace.request-replay",
    );
    // 到期后惰性清理并允许重新记录（独立实例不共享状态）。
    window
        .record(DEVICE_ID, NONCE, NOW + ttl_ms, ttl_ms)
        .unwrap();
    let mut separate = RequestNonceWindow::new();
    separate.record(DEVICE_ID, NONCE, NOW, ttl_ms).unwrap();
    assert_code(
        separate.record(DEVICE_ID, NONCE, NOW, 0),
        "workspace.request",
    );
    assert_code(
        window.record("bad-device", NONCE, NOW + ttl_ms + 2, ttl_ms),
        "workspace.request",
    );
    assert_code(
        window.record(DEVICE_ID, "BAD", NOW + ttl_ms + 3, ttl_ms),
        "workspace.request",
    );
}
