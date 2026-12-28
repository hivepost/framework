#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::needless_range_loop
)]

//! HivePost 工作区 E2EE 纯格式与密码学核心（ADR 0102 / ADR 0107 切片 A）。
//!
//! 单一实现供 `hivepost-core`（re-export，保持既有 API/路径不变）与
//! `hivepost-workspace-wasm`（浏览器 WASM）共用：
//! - 无宿主持久化/网络依赖；文件读写函数在 `wasm32` 上按 `cfg` 剔除；
//! - native 随机数使用 `rand::rngs::OsRng`，`wasm32-unknown-unknown` 通过
//!   `env.hivepost_host_random` / `env.hivepost_host_now_ms` 导入由浏览器提供；
//! - 密码学原语：Ed25519（`ed25519-dalek`）、X25519（`x25519-dalek`）、
//!   Argon2id、HKDF-SHA256、AES-256-GCM、SHA-256/HMAC 与 JCS-1 规范化，
//!   与 golden 夹具/CLI/服务端字节级一致。

pub mod canonical;
pub mod device;
pub mod directory;
pub mod envelope;
pub mod error;
pub mod export;
pub mod flow;
pub mod keystore;
pub mod object;
pub mod recovery;
pub mod recovery_claim;
pub mod recovery_kit;
pub mod request;
pub mod vault_defaults;

pub use canonical::{
    canonicalize_serializable, canonicalize_value, domain_separated_hash_hex,
    domain_separated_message, is_lower_hex_exact, now_ms, random_bytes, sha256_hex,
    validate_account_id, validate_device_id, validate_ed25519_public_hex, validate_workspace_id,
    validate_x25519_public_hex, ACCOUNT_ROOT_RECOVERY_FORMAT, ACCOUNT_ROOT_RECOVERY_PAYLOAD_FORMAT,
    DEVICE_CREDENTIAL_FORMAT, DEVICE_KEYS_FORMAT, DEVICE_KEYS_PAYLOAD_FORMAT, DEVICE_QR_FORMAT,
    DOMAIN_ACCOUNT_ROOT_RECOVERY, DOMAIN_DEVICE_CREDENTIAL, DOMAIN_DEVICE_FINGERPRINT,
    DOMAIN_WORKSPACE_DEVICE_KEYS, DOMAIN_WORKSPACE_DIRECTORY, DOMAIN_WORKSPACE_KEY_COMMITMENT,
    DOMAIN_WORKSPACE_KEY_ENVELOPE, DOMAIN_WORKSPACE_OBJECT, DOMAIN_WORKSPACE_RECOVERY,
    DOMAIN_WORKSPACE_RECOVERY_CLAIM, JCS_VERSION, KEYRING_FORMAT, KEY_ENVELOPE_FORMAT,
    RECOVERY_PACKAGE_FORMAT, SCHEMA_V1, SUITE_AES256GCM_V1, SUITE_ED25519_V1, SUITE_ENVELOPE_V1,
    SUITE_RECOVERY_ARGON2_AES, SUITE_X25519_HKDF_SHA256_V1, WORKSPACE_DIRECTORY_FORMAT,
    WORKSPACE_OBJECT_FORMAT, WORKSPACE_RECOVERY_CLAIM_FORMAT,
};
pub use device::{
    new_device_id, parse_device_credential, safety_code_from_fingerprint, AccountRoot,
    DeviceCredential, DeviceCredentialParams, DeviceKeys, MAX_LABEL_CHARS,
};
pub use directory::{
    parse_workspace_directory, verify_directory_chain, DirectoryDevice, DirectoryMember,
    RotationInfo, WorkspaceDirectory, MAX_ACTIVE_DEVICES, MAX_DEVICES_PER_MEMBER,
    MAX_DIRECTORY_BYTES, MAX_MEMBERS, ROTATION_REASONS,
};
pub use envelope::{
    open_workspace_key_envelope, open_workspace_key_envelope_for_directory,
    parse_workspace_key_envelope, seal_workspace_key_envelope,
    seal_workspace_key_envelope_with_material, verify_envelope_for_directory,
    workspace_key_commitment, EnvelopeExpectations, EnvelopeSealInput, EnvelopeSealMaterial,
    WorkspaceKeyEnvelope, ENVELOPE_CIPHERTEXT_BYTES, MAX_ENVELOPE_BYTES,
};
pub use error::KernelError;
pub use export::{
    parse_sealed_workspace_export, seal_workspace_export, seal_workspace_export_with_material,
    unseal_workspace_export, SealedWorkspaceExport, WorkspaceExportKdf, WorkspaceExportObject,
    WorkspaceExportPayload, WorkspaceExportSealMaterial, WorkspaceExportSource,
    WorkspaceExportWorkspace, MAX_WORKSPACE_EXPORT_FILE_BYTES, MAX_WORKSPACE_EXPORT_OBJECTS,
    WORKSPACE_EXPORT_FORMAT, WORKSPACE_EXPORT_PAYLOAD_FORMAT,
};
pub use flow::{
    build_recovery_package_for_epochs, build_signed_directory, build_workspace_init_material,
    device_fingerprint_hex, generate_recovery_code, new_recovery_codes, seal_envelope_to,
    validate_confirmation_code, validate_device_bundle_fields, DeviceBundleFields,
    DirectoryBuildInput, EnvelopeSealTarget, RecoveryCodes, WorkspaceInitInput,
    WorkspaceInitMaterial, DEVICE_BUNDLE_FORMAT,
};
#[cfg(not(target_arch = "wasm32"))]
pub use keystore::{load_workspace_keystore_file, save_workspace_keystore_file};
pub use keystore::{
    parse_sealed_workspace_device_keys, seal_workspace_device_keys,
    seal_workspace_device_keys_with_material, unseal_workspace_device_keys, KeystoreDeviceKey,
    KeystoreKdf, KeystorePayload, KeystoreSealMaterial, SealedWorkspaceDeviceKeys,
    KEYSTORE_FILE_NAME, MAX_KEYSTORE_FILE_BYTES,
};
pub use object::{
    container_digest, derive_object_key, object_aad, open_workspace_object, parse_workspace_object,
    seal_workspace_object, seal_workspace_object_with_material, validate_object_key,
    validate_workspace_object_for_write, ParsedWorkspaceObject, WorkspaceObjectHeader,
    MAX_OBJECT_FILE_BYTES, MAX_OBJECT_HEADER_BYTES, MAX_OBJECT_KEY_LEN, OBJECT_KEY_PREFIXES,
    OBJECT_MAGIC, OBJECT_TYPES,
};
pub use recovery::{
    normalize_factor_code, open_workspace_recovery_package, parse_workspace_recovery_package,
    recovery_aad_bytes, seal_workspace_recovery_package, RecoveryKdf, RecoverySealMaterial,
    RecoveryShare, RecoverySharePlan, RecoveryUnlockInputs, WorkspaceKeyringDocument,
    WorkspaceKeyringEntry, WorkspaceRecoveryPackage, FACTOR_HSM, FACTOR_KEEPER, FACTOR_RECOVERY,
    MAX_RECOVERY_PACKAGE_BYTES, RECOVERY_FACTORS,
};
pub use recovery_claim::{
    new_recovery_claim_id, parse_workspace_recovery_claim, WorkspaceRecoveryClaim,
    MAX_RECOVERY_CLAIM_BYTES,
};
pub use recovery_kit::{
    parse_account_root_recovery_kit, seal_account_root_recovery_kit,
    seal_account_root_recovery_kit_with_material, unseal_account_root_recovery_kit,
    AccountRootRecoveryKit, AccountRootRecoveryKitKdf, AccountRootRecoveryKitMaterial,
    AccountRootRecoveryPayload, MAX_ACCOUNT_ROOT_RECOVERY_KIT_BYTES,
};
#[cfg(not(target_arch = "wasm32"))]
pub use recovery_kit::{read_account_root_recovery_kit_file, save_account_root_recovery_kit_file};
pub use request::{
    sign_workspace_request, verify_workspace_request_at, verify_workspace_request_signature,
    workspace_request_body_sha256, RequestNonceWindow, WorkspaceRequestSignature,
    DOMAIN_WORKSPACE_REQUEST, REQUEST_BODY_SHA256_HEX_LEN, REQUEST_NONCE_HEX_LEN,
    REQUEST_TIMESTAMP_WINDOW_MS,
};
