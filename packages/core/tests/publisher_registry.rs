use hivepost_core::publisher::{
    key_fingerprint, key_rotation_proof_value, PublisherRegistry, PublisherSigner,
};
use serde_json::json;
use tempfile::tempdir;

const T0: &str = "2026-12-17T12:00:00Z";
const T1: &str = "2026-12-17T13:00:00Z";
const T2: &str = "2026-12-17T14:00:00Z";

#[test]
fn register_publisher_binds_namespace_and_first_key() {
    let mut registry = PublisherRegistry::new();
    let signer = PublisherSigner::generate();
    assert_eq!(
        key_fingerprint(signer.public_key_spki()).as_deref(),
        Some(signer.fingerprint())
    );

    let record = registry
        .register_publisher(
            "hivepost",
            "HivePost",
            "hivepost",
            signer.public_key_spki(),
            T0,
        )
        .unwrap();
    assert_eq!(record.control_epoch, 1);
    assert_eq!(record.keys.len(), 1);
    assert_eq!(record.keys[0].status, "active");
    assert_eq!(record.keys[0].fingerprint, signer.fingerprint());
    assert!(registry
        .active_key("hivepost", signer.fingerprint())
        .is_some());
    assert_eq!(
        registry.publisher_by_namespace("hivepost").unwrap().id,
        "hivepost"
    );

    let other = PublisherSigner::generate();
    // 重复 id
    let err = registry
        .register_publisher("hivepost", "X", "other-ns", other.public_key_spki(), T0)
        .unwrap_err();
    assert_eq!(err.code(), Some("publisher.exists"));
    // 命名空间被占
    let err = registry
        .register_publisher("other", "X", "hivepost", other.public_key_spki(), T0)
        .unwrap_err();
    assert_eq!(err.code(), Some("publisher.namespace-taken"));
    // 同一把公钥不能登记给第二个发布者
    let err = registry
        .register_publisher("third", "X", "third-ns", signer.public_key_spki(), T0)
        .unwrap_err();
    assert_eq!(err.code(), Some("publisher.key-in-use"));
    // 非法公钥
    let err = registry
        .register_publisher("fourth", "X", "fourth-ns", "not-a-key", T0)
        .unwrap_err();
    assert_eq!(err.code(), Some("publisher.key-invalid"));

    let kinds: Vec<&str> = registry.events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, vec!["publisher.registered"]);
    assert_eq!(registry.events[0].seq, 1);
}

#[test]
fn key_rotation_requires_old_key_proof_and_keeps_control_epoch() {
    let mut registry = PublisherRegistry::new();
    let old = PublisherSigner::generate();
    let new = PublisherSigner::generate();
    registry
        .register_publisher(
            "hivepost",
            "HivePost",
            "hivepost",
            old.public_key_spki(),
            T0,
        )
        .unwrap();

    let proof_value =
        key_rotation_proof_value("hivepost", old.fingerprint(), new.fingerprint(), T1);
    // 用新钥自签的证明无效
    let bad_proof = new.sign(&proof_value).unwrap();
    let err = registry
        .rotate_key(
            "hivepost",
            old.fingerprint(),
            new.public_key_spki(),
            &bad_proof,
            T1,
        )
        .unwrap_err();
    assert_eq!(err.code(), Some("publisher.proof-invalid"));

    let proof = old.sign(&proof_value).unwrap();
    let record = registry
        .rotate_key(
            "hivepost",
            old.fingerprint(),
            new.public_key_spki(),
            &proof,
            T1,
        )
        .unwrap();
    assert_eq!(record.control_epoch, 1);
    assert!(record.control_changed_at.is_none());
    let old_key = record
        .keys
        .iter()
        .find(|queue| queue.fingerprint == old.fingerprint())
        .unwrap();
    assert_eq!(old_key.status, "retired");
    assert_eq!(old_key.retired_at.as_deref(), Some(T1));
    let new_key = record
        .keys
        .iter()
        .find(|queue| queue.fingerprint == new.fingerprint())
        .unwrap();
    assert_eq!(new_key.status, "active");

    // 已退役的旧钥不能再次发起轮换
    let third = PublisherSigner::generate();
    let third_proof_value =
        key_rotation_proof_value("hivepost", old.fingerprint(), third.fingerprint(), T2);
    let third_proof = old.sign(&third_proof_value).unwrap();
    let err = registry
        .rotate_key(
            "hivepost",
            old.fingerprint(),
            third.public_key_spki(),
            &third_proof,
            T2,
        )
        .unwrap_err();
    assert_eq!(err.code(), Some("publisher.key-not-active"));

    // 验签只认活动公钥
    let payload = json!({ "op": "publish", "version": "0.1.0" });
    let new_sig = new.sign(&payload).unwrap();
    assert!(registry.verify_publisher_signature("hivepost", new.fingerprint(), &payload, &new_sig));
    let old_sig = old.sign(&payload).unwrap();
    assert!(!registry.verify_publisher_signature(
        "hivepost",
        old.fingerprint(),
        &payload,
        &old_sig
    ));

    let kinds: Vec<&str> = registry.events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, vec!["publisher.registered", "publisher.key.rotated"]);
}

#[test]
fn control_change_increments_epoch_and_retires_active_keys() {
    let mut registry = PublisherRegistry::new();
    let old = PublisherSigner::generate();
    let new = PublisherSigner::generate();
    registry
        .register_publisher(
            "hivepost",
            "HivePost",
            "hivepost",
            old.public_key_spki(),
            T0,
        )
        .unwrap();

    let record = registry
        .control_change(
            "hivepost",
            new.public_key_spki(),
            "密钥丢失，平台核验找回",
            T1,
        )
        .unwrap();
    assert_eq!(record.control_epoch, 2);
    assert_eq!(record.control_changed_at.as_deref(), Some(T1));
    assert_eq!(
        record
            .keys
            .iter()
            .find(|k| k.fingerprint == old.fingerprint())
            .unwrap()
            .status,
        "retired"
    );
    assert_eq!(
        record
            .keys
            .iter()
            .find(|k| k.fingerprint == new.fingerprint())
            .unwrap()
            .status,
        "active"
    );

    let event = registry.events.last().unwrap();
    assert_eq!(event.kind, "publisher.control.changed");
    assert_eq!(event.detail["previousEpoch"], 1);
    assert_eq!(event.detail["controlEpoch"], 2);
    assert_eq!(event.detail["reason"], "密钥丢失，平台核验找回");
    assert_eq!(
        event.detail["retiredFingerprints"],
        json!([old.fingerprint()])
    );

    let payload = json!({ "op": "publish" });
    let old_sig = old.sign(&payload).unwrap();
    assert!(!registry.verify_publisher_signature(
        "hivepost",
        old.fingerprint(),
        &payload,
        &old_sig
    ));
    let new_sig = new.sign(&payload).unwrap();
    assert!(registry.verify_publisher_signature("hivepost", new.fingerprint(), &payload, &new_sig));

    // 原因必填、新钥不能复用旧钥
    let another = PublisherSigner::generate();
    assert_eq!(
        registry
            .control_change("hivepost", another.public_key_spki(), "  ", T2)
            .unwrap_err()
            .code(),
        Some("publisher.reason-required")
    );
    assert_eq!(
        registry
            .control_change("hivepost", old.public_key_spki(), "复用旧钥", T2)
            .unwrap_err()
            .code(),
        Some("publisher.key-in-use")
    );
}

#[test]
fn revoke_rules_and_registry_persistence() {
    let mut registry = PublisherRegistry::new();
    let first = PublisherSigner::generate();
    let second = PublisherSigner::generate();
    registry
        .register_publisher(
            "hivepost",
            "HivePost",
            "hivepost",
            first.public_key_spki(),
            T0,
        )
        .unwrap();
    let proof_value =
        key_rotation_proof_value("hivepost", first.fingerprint(), second.fingerprint(), T1);
    let proof = first.sign(&proof_value).unwrap();
    registry
        .rotate_key(
            "hivepost",
            first.fingerprint(),
            second.public_key_spki(),
            &proof,
            T1,
        )
        .unwrap();

    // 唯一活动公钥不可撤销（替换走控制权变更）
    let err = registry
        .revoke_key("hivepost", second.fingerprint(), "主动撤销", T2)
        .unwrap_err();
    assert_eq!(err.code(), Some("publisher.last-key"));
    // 已退役的旧钥可标记撤销
    let record = registry
        .revoke_key("hivepost", first.fingerprint(), "旧钥泄露", T2)
        .unwrap();
    let revoked = record
        .keys
        .iter()
        .find(|key| key.fingerprint == first.fingerprint())
        .unwrap();
    assert_eq!(revoked.status, "revoked");
    assert_eq!(revoked.revoked_at.as_deref(), Some(T2));
    // 重复撤销被拒
    assert_eq!(
        registry
            .revoke_key("hivepost", first.fingerprint(), "再来一次", T2)
            .unwrap_err()
            .code(),
        Some("publisher.key-revoked")
    );

    let tmp = tempdir().unwrap();
    let path = tmp.path().join("publisher-registry.json");
    registry.save(&path).unwrap();
    let loaded = PublisherRegistry::load(&path).unwrap().unwrap();
    assert_eq!(loaded, registry);
    assert_eq!(
        PublisherRegistry::load(&tmp.path().join("missing.json")).unwrap(),
        None
    );

    // 篡改落盘文件（把指纹改掉）后加载必须失败。
    let raw = std::fs::read_to_string(&path).unwrap();
    let tampered = raw.replace(second.fingerprint(), &"0".repeat(64));
    std::fs::write(&path, tampered).unwrap();
    let err = PublisherRegistry::load(&path).unwrap_err();
    assert_eq!(err.code(), Some("publisher.registry-invalid"));
}
