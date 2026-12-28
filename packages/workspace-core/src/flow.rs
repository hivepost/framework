//! 工作区初始化纯流程（ADR 0110 S3-A）。
//!
//! 供内核 `WorkspaceClient`（CLI/桌面）与浏览器 `hivepost-workspace-wasm` 共用：
//! - 恢复码/保管人码生成（Crockford 风格 24 字符、四字一组）；
//! - 工作区首次初始化材料：`WK1`、目录 v1（Owner 单设备）、自收件信封、阈值 2-of-2
//!   恢复包（恢复码 + 保管人码）与 `keyCommitment`/目录摘要。
//!
//! 本模块只依赖 `workspace-core` 的纯格式/密码学实现，无文件系统/网络/宿主依赖，
//! 可编译 native 与 wasm32；返回结构中的 `wk` 只交给调用方内存持有，不序列化给浏览器 JS。

use crate::canonical::*;
use crate::device::safety_code_from_fingerprint;
use crate::directory::{DirectoryDevice, DirectoryMember, RotationInfo, WorkspaceDirectory};
use crate::envelope::{
    seal_workspace_key_envelope, workspace_key_commitment, EnvelopeSealInput, WorkspaceKeyEnvelope,
};
use crate::error::KernelError;
use crate::recovery::{
    seal_workspace_recovery_package, RecoverySharePlan, WorkspaceKeyringEntry,
    WorkspaceRecoveryPackage, FACTOR_KEEPER, FACTOR_RECOVERY,
};
use std::collections::BTreeMap;
use std::fmt;

const CODE: &str = "workspace.directory";
/// 设备目录包（`DeviceBundle`，ADR 0102 §5 / ADR 0108）format 常量。
pub const DEVICE_BUNDLE_FORMAT: &str = "hivepost-workspace-device-bundle";

/// 一次性恢复码/保管人码（仅内存与用户显式下载路径短暂存在；Debug 脱敏）。
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCodes {
    pub recovery_code: String,
    pub keeper_code: String,
}

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodes(<redacted>)")
    }
}

/// 生成 24 字符恢复码（四字一组，共 6 组）；与内核/CLI 既有格式一致。
pub fn generate_recovery_code() -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let bytes = random_bytes::<24>();
    let chars: Vec<String> = bytes
        .iter()
        .map(|byte| {
            let index = (*byte as usize) & 0x1f;
            (ALPHABET[index] as char).to_string()
        })
        .collect();
    chars
        .chunks(4)
        .map(|chunk| chunk.concat())
        .collect::<Vec<_>>()
        .join("-")
}

/// 生成一对恢复码与保管人码。
pub fn new_recovery_codes() -> RecoveryCodes {
    RecoveryCodes {
        recovery_code: generate_recovery_code(),
        keeper_code: generate_recovery_code(),
    }
}

/// 工作区首次初始化输入（全部为公开/调用方内存中的身份材料）。
pub struct WorkspaceInitInput<'a> {
    pub workspace_id: &'a str,
    pub account_id: &'a str,
    pub device_id: &'a str,
    pub sig_secret_hex: &'a str,
    pub kex_public_key_hex: &'a str,
    pub credential_sha256: &'a str,
}

/// 工作区首次初始化材料；`wk` 为当前 epoch 工作区密钥，仅调用方内存持有。
pub struct WorkspaceInitMaterial {
    pub wk: [u8; 32],
    pub directory: WorkspaceDirectory,
    pub envelope: WorkspaceKeyEnvelope,
    pub recovery_package: WorkspaceRecoveryPackage,
    pub recovery_codes: RecoveryCodes,
    pub key_commitment: String,
    pub directory_sha256: String,
}

/// 构造工作区首次初始化材料：目录 v1（Owner 单设备）、epoch 1 自收件信封、
/// 恢复版本 1 的 2-of-2 恢复包（恢复码 + 保管人码）与 commitment/摘要。
pub fn build_workspace_init_material(
    input: &WorkspaceInitInput<'_>,
) -> Result<WorkspaceInitMaterial, KernelError> {
    validate_workspace_id(input.workspace_id, CODE)?;
    validate_account_id(input.account_id, "accountId", CODE)?;
    validate_device_id(input.device_id, "deviceId", CODE)?;
    let wk = random_bytes::<32>();
    let created_at_ms = now_ms().max(1);
    let mut directory = WorkspaceDirectory {
        format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: input.workspace_id.to_string(),
        version: 1,
        previous_sha256: None,
        key_epoch: 1,
        rotation_state: "steady".to_string(),
        rotation: None,
        members: vec![DirectoryMember {
            member_id: input.account_id.to_string(),
            account_id: input.account_id.to_string(),
            role: "workspace_owner".to_string(),
            status: "active".to_string(),
            devices: vec![DirectoryDevice {
                device_id: input.device_id.to_string(),
                sig_public_key: derive_sig_public_key(input.sig_secret_hex)?,
                kex_public_key: input.kex_public_key_hex.to_string(),
                credential_sha256: input.credential_sha256.to_string(),
            }],
        }],
        issued_at_ms: created_at_ms,
        signer_device_id: input.device_id.to_string(),
        signature: String::new(),
    };
    directory.sign(input.sig_secret_hex)?;
    directory.validate_shape()?;
    let directory_sha256 = directory.directory_sha256()?;

    let envelope = seal_workspace_key_envelope(
        &EnvelopeSealInput {
            workspace_id: input.workspace_id.to_string(),
            member_id: input.account_id.to_string(),
            device_id: input.device_id.to_string(),
            key_epoch: 1,
            recipient_kex_public_key_hex: input.kex_public_key_hex.to_string(),
            sender_device_id: input.device_id.to_string(),
            created_at_ms,
        },
        &wk,
        input.sig_secret_hex,
    )?;

    let recovery_codes = new_recovery_codes();
    let entries = vec![WorkspaceKeyringEntry {
        key_epoch: 1,
        wk: hex::encode(wk),
    }];
    let recovery_key = random_bytes::<32>();
    let plans = vec![
        RecoverySharePlan {
            factor: FACTOR_RECOVERY.to_string(),
            code: Some(recovery_codes.recovery_code.clone()),
            hsm_public_key_hex: None,
        },
        RecoverySharePlan {
            factor: FACTOR_KEEPER.to_string(),
            code: Some(recovery_codes.keeper_code.clone()),
            hsm_public_key_hex: None,
        },
    ];
    let recovery_package = seal_workspace_recovery_package(
        input.workspace_id,
        1,
        2,
        created_at_ms,
        input.device_id,
        &entries,
        &recovery_key,
        &plans,
        input.sig_secret_hex,
        None,
    )?;
    let key_commitment = workspace_key_commitment(&wk, input.workspace_id, 1);
    Ok(WorkspaceInitMaterial {
        wk,
        directory,
        envelope,
        recovery_package,
        recovery_codes,
        key_commitment,
        directory_sha256,
    })
}

/// 由 Ed25519 私钥派生公钥（仅用于目录成员设备公钥；私钥不落盘/不返回）。
fn derive_sig_public_key(sig_secret_hex: &str) -> Result<String, KernelError> {
    let secret = decode_lower_hex_exact::<32>(sig_secret_hex, "sigSecretHex", CODE)?;
    let signing = ed25519_dalek::SigningKey::from_bytes(&secret);
    Ok(hex::encode(signing.verifying_key().to_bytes()))
}

/// 构造并签名一版工作区目录（ADR 0102 §4；内核/CLI 与浏览器共用）。
pub struct DirectoryBuildInput<'a> {
    pub workspace_id: &'a str,
    pub version: u64,
    pub previous_sha256: Option<String>,
    pub key_epoch: u64,
    pub rotation_state: &'a str,
    pub rotation: Option<RotationInfo>,
    pub members: Vec<DirectoryMember>,
    pub signer_device_id: &'a str,
    pub signer_sig_secret_hex: &'a str,
}

pub fn build_signed_directory(
    input: DirectoryBuildInput<'_>,
) -> Result<WorkspaceDirectory, KernelError> {
    let mut directory = WorkspaceDirectory {
        format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: input.workspace_id.to_string(),
        version: input.version,
        previous_sha256: input.previous_sha256,
        key_epoch: input.key_epoch,
        rotation_state: input.rotation_state.to_string(),
        rotation: input.rotation,
        members: input.members,
        issued_at_ms: now_ms(),
        signer_device_id: input.signer_device_id.to_string(),
        signature: String::new(),
    };
    directory.sign(input.signer_sig_secret_hex)?;
    directory.validate_shape()?;
    Ok(directory)
}

/// 向指定成员设备封装一个 epoch 的工作区密钥信封（签名发送者为 `sender_device_id`）。
pub struct EnvelopeSealTarget<'a> {
    pub workspace_id: &'a str,
    pub member_account_id: &'a str,
    pub device_id: &'a str,
    pub recipient_kex_public_key_hex: &'a str,
    pub key_epoch: u64,
    pub wk: &'a [u8; 32],
    pub sender_device_id: &'a str,
    pub sender_sig_secret_hex: &'a str,
}

pub fn seal_envelope_to(
    input: EnvelopeSealTarget<'_>,
) -> Result<WorkspaceKeyEnvelope, KernelError> {
    let seal_input = EnvelopeSealInput {
        workspace_id: input.workspace_id.to_string(),
        member_id: input.member_account_id.to_string(),
        device_id: input.device_id.to_string(),
        key_epoch: input.key_epoch,
        recipient_kex_public_key_hex: input.recipient_kex_public_key_hex.to_string(),
        sender_device_id: input.sender_device_id.to_string(),
        created_at_ms: now_ms(),
    };
    seal_workspace_key_envelope(&seal_input, input.wk, input.sender_sig_secret_hex)
}

/// 用给定 epoch→WK 映射构造 2-of-2（恢复码 + 保管人码）恢复包（内核/CLI 与浏览器共用）。
pub fn build_recovery_package_for_epochs(
    workspace_id: &str,
    recovery_version: u64,
    signer_device_id: &str,
    signer_sig_secret_hex: &str,
    epochs: &BTreeMap<u64, [u8; 32]>,
    codes: &RecoveryCodes,
) -> Result<WorkspaceRecoveryPackage, KernelError> {
    let entries: Vec<WorkspaceKeyringEntry> = epochs
        .iter()
        .map(|(epoch, wk)| WorkspaceKeyringEntry {
            key_epoch: *epoch,
            wk: hex::encode(wk),
        })
        .collect();
    if entries.is_empty() {
        return Err(err("workspace.recovery", "恢复包 keyring 为空"));
    }
    let recovery_key = random_bytes::<32>();
    let plans = vec![
        RecoverySharePlan {
            factor: FACTOR_RECOVERY.to_string(),
            code: Some(codes.recovery_code.clone()),
            hsm_public_key_hex: None,
        },
        RecoverySharePlan {
            factor: FACTOR_KEEPER.to_string(),
            code: Some(codes.keeper_code.clone()),
            hsm_public_key_hex: None,
        },
    ];
    seal_workspace_recovery_package(
        workspace_id,
        recovery_version,
        2,
        now_ms(),
        signer_device_id,
        &entries,
        &recovery_key,
        &plans,
        signer_sig_secret_hex,
        None,
    )
}

/// 设备指纹（ADR 0102 §5；内核/CLI/浏览器共用）。
pub fn device_fingerprint_hex(
    account_id: &str,
    device_id: &str,
    sig_public_key: &str,
    kex_public_key: &str,
    credential_sha256: &str,
) -> Result<String, KernelError> {
    let core = serde_json::json!({
        "accountId": account_id,
        "deviceId": device_id,
        "sigPublicKey": sig_public_key,
        "kexPublicKey": kex_public_key,
        "credentialSha256": credential_sha256,
    });
    let canonical = canonicalize_value(&core)?;
    Ok(domain_separated_hash_hex(
        DOMAIN_DEVICE_FINGERPRINT,
        &canonical,
    ))
}

/// 安全码确认（忽略连字符/空白/大小写）；不匹配统一 `workspace.approval-denied`。
pub fn validate_confirmation_code(
    expected_code: &str,
    provided: &str,
    what: &str,
) -> Result<(), KernelError> {
    let normalize = |value: &str| -> String {
        value
            .chars()
            .filter(|ch| *ch != '-' && !ch.is_whitespace())
            .map(|ch| ch.to_ascii_lowercase())
            .collect()
    };
    let expected = normalize(expected_code);
    let given = normalize(provided);
    if given.is_empty() || given != expected {
        return Err(err(
            "workspace.approval-denied",
            format!("{what}安全码不匹配，操作已拒绝"),
        ));
    }
    Ok(())
}

/// 设备目录包公开字段（`DeviceBundle` 形状；内核 `DeviceBundle` 与 WASM JSON 共用校验）。
pub struct DeviceBundleFields<'a> {
    pub format: &'a str,
    pub schema: u32,
    pub account_id: &'a str,
    pub device_id: &'a str,
    pub sig_public_key: &'a str,
    pub kex_public_key: &'a str,
    pub credential_sha256: &'a str,
    pub fingerprint: &'a str,
    pub safety_code: &'a str,
}

/// 校验设备目录包格式/字段/指纹与安全码自洽；成功返回安全码。
pub fn validate_device_bundle_fields(
    bundle: &DeviceBundleFields<'_>,
) -> Result<String, KernelError> {
    const BUNDLE_CODE: &str = "workspace.device-credential";
    if bundle.format != DEVICE_BUNDLE_FORMAT || bundle.schema != SCHEMA_V1 {
        return Err(err(BUNDLE_CODE, "设备目录包 format/schema 不受支持"));
    }
    validate_account_id(bundle.account_id, "accountId", BUNDLE_CODE)?;
    validate_device_id(bundle.device_id, "deviceId", BUNDLE_CODE)?;
    validate_ed25519_public_hex(bundle.sig_public_key, "sigPublicKey", BUNDLE_CODE)?;
    validate_x25519_public_hex(bundle.kex_public_key, "kexPublicKey", BUNDLE_CODE)?;
    if !is_lower_hex_exact(bundle.credential_sha256, 32) {
        return Err(err(BUNDLE_CODE, "设备目录包 credentialSha256 非法"));
    }
    let fingerprint = device_fingerprint_hex(
        bundle.account_id,
        bundle.device_id,
        bundle.sig_public_key,
        bundle.kex_public_key,
        bundle.credential_sha256,
    )?;
    let safety_code = safety_code_from_fingerprint(&fingerprint);
    if bundle.fingerprint != fingerprint || bundle.safety_code != safety_code {
        return Err(err(BUNDLE_CODE, "设备目录包指纹/安全码自洽校验失败"));
    }
    Ok(safety_code)
}
