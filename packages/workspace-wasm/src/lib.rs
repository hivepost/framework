#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::needless_range_loop,
    clippy::not_unsafe_ptr_arg_deref
)]

//! HivePost 工作区 E2EE 浏览器 WASM ABI（ADR 0107 切片 A/D）。
//!
//! 设计约束：
//! - 所有密码学/格式操作复用 `hivepost-workspace-core` 单一实现（Ed25519/X25519/
//!   Argon2id/HKDF/AES-256-GCM/SHA-256/HMAC/JCS），不得在 JS 侧重写密码学；
//! - 无 wasm-bindgen CLI 依赖：导出最小 JSON ABI（`tl_alloc`/`tl_free`/`tl_call`/
//!   `tl_result_free`），CI 只需 `cargo build --target wasm32-unknown-unknown`；
//! - 宿主 JS 通过 `env.hivepost_host_random` / `env.hivepost_host_now_ms` 注入
//!   浏览器 CSPRNG 与时钟；WK/私钥不离开 WASM 内存（仅返回本模块明确输出的公开字段
//!   或调用方请求解密的明文/密钥材料）。
//!
//! 安全：`tl_call` 的返回缓冲区包含请求结果；JS 调用后必须读取并调用
//! `tl_result_free` 释放。错误返回稳定错误码（与内核/CLI 相同的 `workspace.*`）。

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use hivepost_workspace_core::*;
use serde_json::{json, Value};
use std::alloc::{alloc, dealloc, Layout};
use std::collections::BTreeMap;
use std::sync::Mutex;

const DEVICE_CREDENTIAL_REQUEST_FORMAT: &str = "hivepost-device-credential-request";
const DEVICE_CREDENTIAL_APPROVAL_FORMAT: &str = "hivepost-device-credential-approval";
const DEVICE_BUNDLE_FORMAT: &str = "hivepost-workspace-device-bundle";

mod governance;

struct BrowserIdentity {
    account_id: String,
    device_id: String,
    label: String,
    keys: DeviceKeys,
}

#[derive(Clone)]
pub(crate) struct PendingRotation {
    pub(crate) new_epoch: u64,
    pub(crate) new_wk: [u8; 32],
    pub(crate) pending_version: u64,
    pub(crate) pending_sha256: String,
    pub(crate) pending_members: Vec<DirectoryMember>,
    pub(crate) codes: RecoveryCodes,
    pub(crate) completion: Option<WorkspaceDirectory>,
}

#[derive(Clone)]
pub(crate) struct PendingImport {
    pub(crate) payload: WorkspaceExportPayload,
    pub(crate) new_wk: [u8; 32],
}

#[derive(Clone)]
pub(crate) struct PendingRecovery {
    pub(crate) pending_version: u64,
    pub(crate) pending_sha256: String,
    pub(crate) key_epoch: u64,
    pub(crate) pending_members: Vec<DirectoryMember>,
    pub(crate) retained_wks: BTreeMap<u64, [u8; 32]>,
    pub(crate) base_recovery_version: u64,
    pub(crate) codes: RecoveryCodes,
    pub(crate) old_device_ids: Vec<String>,
    pub(crate) new_epoch: Option<u64>,
    pub(crate) new_wk: Option<[u8; 32]>,
    pub(crate) completion_version: Option<u64>,
    pub(crate) completion_sha256: Option<String>,
    pub(crate) completion_members: Option<Vec<DirectoryMember>>,
}

struct BrowserState {
    identity: Option<BrowserIdentity>,
    credential: Option<DeviceCredential>,
    credential_sha256: Option<String>,
    /// 账号根公钥（公开；解锁含根私钥的 keystore 或账号根初始化/套件导入后设置）。
    account_root_public_key: Option<String>,
    /// (workspaceId, keyEpoch) -> WK；仅 WASM 内存持有，锁定即清零。
    wks: BTreeMap<(String, u64), [u8; 32]>,
    /// 进行中的轮换/恢复流程（仅内存；锁定即清零）。
    pending_rotations: BTreeMap<String, PendingRotation>,
    pending_recoveries: BTreeMap<String, PendingRecovery>,
    pending_imports: BTreeMap<String, PendingImport>,
}

impl BrowserState {
    const fn new() -> Self {
        Self {
            identity: None,
            credential: None,
            credential_sha256: None,
            account_root_public_key: None,
            wks: BTreeMap::new(),
            pending_rotations: BTreeMap::new(),
            pending_recoveries: BTreeMap::new(),
            pending_imports: BTreeMap::new(),
        }
    }

    fn clear(&mut self) {
        // 丢弃设备密钥/凭证/所有 WK；WK 数组先尽力清零再移除。
        self.identity = None;
        self.credential = None;
        self.credential_sha256 = None;
        self.account_root_public_key = None;
        for wk in self.wks.values_mut() {
            wk.fill(0);
        }
        self.wks.clear();
        for pending in self.pending_rotations.values_mut() {
            pending.new_wk.fill(0);
        }
        self.pending_rotations.clear();
        for pending in self.pending_recoveries.values_mut() {
            for wk in pending.retained_wks.values_mut() {
                wk.fill(0);
            }
            if let Some(wk) = pending.new_wk.as_mut() {
                wk.fill(0);
            }
        }
        self.pending_recoveries.clear();
        for pending in self.pending_imports.values_mut() {
            pending.new_wk.fill(0);
        }
        self.pending_imports.clear();
    }

    fn public_status(&self) -> Value {
        match &self.identity {
            Some(identity) => {
                let epochs: Vec<Value> = self
                    .wks
                    .keys()
                    .map(|(workspace_id, epoch)| {
                        json!({ "workspaceId": workspace_id, "keyEpoch": epoch })
                    })
                    .collect();
                json!({
                    "unlocked": true,
                    "accountId": identity.account_id,
                    "deviceId": identity.device_id,
                    "label": identity.label,
                    "sigPublicKey": identity.keys.sig_public_key_hex(),
                    "kexPublicKey": identity.keys.kex_public_key_hex(),
                    "credentialSha256": self.credential_sha256,
                    "hasAccountRoot": self.account_root_public_key.is_some(),
                    "readyKeys": epochs,
                })
            }
            None => json!({ "unlocked": false }),
        }
    }
}

static BROWSER: Mutex<BrowserState> = Mutex::new(BrowserState::new());

pub(crate) fn normalize_code(raw: &str) -> String {
    raw.chars()
        .filter(|ch| *ch != '-' && !ch.is_whitespace())
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

fn parse_credential_value(value: &Value) -> Result<DeviceCredential, KernelError> {
    let credential: DeviceCredential =
        serde_json::from_value(value.clone()).map_err(KernelError::from)?;
    credential.validate_shape()?;
    Ok(credential)
}

fn import_credential_for_identity(
    identity: &BrowserIdentity,
    value: &Value,
) -> Result<(DeviceCredential, String, String, String), KernelError> {
    let credential = parse_credential_value(value)?;
    if credential.account_id != identity.account_id
        || credential.device_id != identity.device_id
        || credential.sig_public_key != identity.keys.sig_public_key_hex()
        || credential.kex_public_key != identity.keys.kex_public_key_hex()
    {
        return Err(err(
            "workspace.device-credential",
            "设备凭证与本地设备密钥/账号不一致",
        ));
    }
    let credential_sha256 = credential.credential_sha256()?;
    let fingerprint = credential.fingerprint_hex()?;
    let safety_code = credential.safety_code()?;
    Ok((credential, credential_sha256, fingerprint, safety_code))
}

fn verify_directory_views(input: &Value) -> Result<Value, KernelError> {
    let (head, head_sha, active_device_ids) = verify_directory_views_head(input)?;
    Ok(json!({
        "head": serde_json::to_value(&head).map_err(KernelError::from)?,
        "directorySha256": head_sha,
        "headVersion": head.version,
        "keyEpoch": head.key_epoch,
        "rotationState": head.rotation_state,
        "activeDeviceIds": active_device_ids,
    }))
}

/// 校验完整目录视图链（含本地已知 head 防回滚）并返回 `(head, headSha256, activeDeviceIds)`。
pub(crate) fn verify_directory_views_head(
    input: &Value,
) -> Result<(WorkspaceDirectory, String, Vec<String>), KernelError> {
    let views = input
        .get("views")
        .and_then(Value::as_array)
        .ok_or_else(|| err("workspace.directory", "missing views array"))?;
    if views.is_empty() {
        return Err(err("workspace.directory", "目录链为空"));
    }
    let expected_workspace = req_str(input, "workspaceId", "workspace.directory")?;
    let mut parsed: Vec<(WorkspaceDirectory, String)> = Vec::with_capacity(views.len());
    for (index, view) in views.iter().enumerate() {
        let expected_version = (index as u64) + 1;
        if view.get("workspaceId").and_then(Value::as_str) != Some(expected_workspace.as_str()) {
            return Err(err("workspace.directory", "目录响应 workspaceId 不一致"));
        }
        let version = view
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| err("workspace.directory", "目录响应缺少 version"))?;
        if version != expected_version {
            return Err(err("workspace.directory", "目录链版本不连续"));
        }
        let directory_sha = view
            .get("directorySha256")
            .and_then(Value::as_str)
            .filter(|value| value.len() == 64)
            .ok_or_else(|| err("workspace.directory", "目录响应缺少 digest"))?
            .to_string();
        let directory_value = view
            .get("directory")
            .ok_or_else(|| err("workspace.directory", "目录响应缺少 directory"))?;
        let bytes = serde_json::to_vec(directory_value).map_err(KernelError::from)?;
        let directory = parse_workspace_directory(&bytes)?;
        if directory.workspace_id != expected_workspace || directory.version != version {
            return Err(err("workspace.directory", "目录文档与响应元数据不一致"));
        }
        let computed = directory.directory_sha256()?;
        if computed != directory_sha {
            return Err(err("workspace.directory", "目录摘要不一致"));
        }
        parsed.push((directory, directory_sha));
    }
    if let Some(known) = input.get("known").filter(|value| !value.is_null()) {
        let known_version = req_u64(known, "version", "workspace.directory")?;
        let known_sha = req_str(known, "sha256", "workspace.directory")?;
        if known_version == 0 || known_version > parsed.len() as u64 {
            return Err(err(
                "workspace.directory",
                "本地已知目录版本超出链范围/回滚",
            ));
        }
        let (_, actual) = &parsed[(known_version - 1) as usize];
        if actual != &known_sha {
            return Err(err(
                "workspace.directory",
                "本地已知目录哈希不一致（分叉/回滚）",
            ));
        }
    }
    let (first, first_sha) = &parsed[0];
    verify_directory_chain(None, first)?;
    if first.directory_sha256()? != *first_sha {
        return Err(err("workspace.directory", "首版目录摘要与文档不一致"));
    }
    for index in 1..parsed.len() {
        let (previous, _) = &parsed[index - 1];
        let (candidate, _) = &parsed[index];
        let recovery_transition = previous.rotation_state == "steady"
            && candidate.rotation_state == "pending"
            && candidate
                .rotation
                .as_ref()
                .is_some_and(|rotation| rotation.reason == "recovery");
        if recovery_transition {
            // 恢复过渡（ADR 0104 风险 3）：签名者为新目录 active Owner/Admin、不在前序目录中，
            // 版本 +1、前序哈希/keyEpoch/targetEpoch 严格连续。
            candidate.verify_signature()?;
            let previous_sha = previous.directory_sha256()?;
            let rotation = candidate
                .rotation
                .as_ref()
                .ok_or_else(|| err("workspace.directory", "恢复 pending 目录缺少 rotation"))?;
            let (signer_member, _) = candidate
                .device_entry(&candidate.signer_device_id)
                .ok_or_else(|| err("workspace.directory", "恢复 pending 签名者不在新目录中"))?;
            if candidate.workspace_id != expected_workspace
                || candidate.version != previous.version + 1
                || candidate.previous_sha256.as_deref() != Some(previous_sha.as_str())
                || candidate.key_epoch != previous.key_epoch
                || candidate.signer_device_id != rotation.initiated_by_device_id
                || rotation.target_epoch != candidate.key_epoch.saturating_add(1)
                || !matches!(
                    signer_member.role.as_str(),
                    "workspace_owner" | "workspace_admin"
                )
                || previous.device_entry(&candidate.signer_device_id).is_some()
            {
                return Err(err("workspace.directory", "恢复 pending 目录链校验失败"));
            }
        } else {
            verify_directory_chain(Some(previous), candidate)?;
        }
        if candidate.directory_sha256()? != parsed[index].1 {
            return Err(err("workspace.directory", "目录版本摘要与文档不一致"));
        }
    }
    let (head, head_sha) = parsed.last().expect("non-empty");
    Ok((head.clone(), head_sha.clone(), head.active_device_ids()))
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    #[link_name = "hivepost_env_random"]
    fn env_random(ptr: *mut u8, len: usize) -> i32;
    #[link_name = "hivepost_env_now_ms"]
    fn env_now_ms() -> f64;
}

/// 提供 workspace-core 在 wasm32 上引用的宿主随机数符号；由浏览器 CSPRNG 注入。
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hivepost_host_random(ptr: *mut u8, len: usize) -> i32 {
    unsafe { env_random(ptr, len) }
}

/// 提供 workspace-core 在 wasm32 上引用的宿主时钟符号（毫秒）。
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hivepost_host_now_ms() -> f64 {
    unsafe { env_now_ms() }
}

#[cfg(target_arch = "wasm32")]
fn host_getrandom(dest: &mut [u8]) -> Result<(), getrandom::Error> {
    let rc = unsafe { env_random(dest.as_mut_ptr(), dest.len()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(core::num::NonZeroU32::new(rc as u32)
            .unwrap_or_else(|| core::num::NonZeroU32::new(1).expect("nonzero"))
            .into())
    }
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(host_getrandom);

pub(crate) fn err(code: &'static str, message: impl Into<String>) -> KernelError {
    KernelError::coded(code, message)
}

pub(crate) fn req_str(input: &Value, key: &str, code: &'static str) -> Result<String, KernelError> {
    input
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| err(code, format!("missing string field {key}")))
}

pub(crate) fn opt_str(input: &Value, key: &str) -> Option<String> {
    input.get(key).and_then(Value::as_str).map(str::to_string)
}

pub(crate) fn req_u64(input: &Value, key: &str, code: &'static str) -> Result<u64, KernelError> {
    input
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| err(code, format!("missing u64 field {key}")))
}

fn decode_hex32(input: &Value, key: &str, code: &'static str) -> Result<[u8; 32], KernelError> {
    let raw = req_str(input, key, code)?;
    if !is_lower_hex_exact(&raw, 32) {
        return Err(err(code, format!("{key} must be 64 lowercase hex chars")));
    }
    let bytes = hex::decode(raw).map_err(|_| err(code, format!("{key} hex decode failed")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub(crate) fn decode_base64(
    input: &Value,
    key: &str,
    code: &'static str,
) -> Result<Vec<u8>, KernelError> {
    let encoded = req_str(input, key, code)?;
    BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| err(code, format!("{key} base64 decode failed")))
}

fn encode_public_error(error: &KernelError) -> Value {
    let (code, message) = match error {
        KernelError::Coded { code, message } => (*code, message.clone()),
        other => ("workspace.unsupported", other.to_string()),
    };
    json!({ "code": code, "message": message })
}

/// 纯分发入口（native 测试与 WASM ABI 共用）。
pub fn dispatch(op: &str, input: &Value) -> Result<Value, KernelError> {
    match op {
        "generate_device_keys" => {
            let keys = DeviceKeys::generate();
            Ok(json!({
                "deviceId": new_device_id(),
                "sigSecretHex": keys.sig_secret_hex(),
                "kexSecretHex": keys.kex_secret_hex(),
                "sigPublicKeyHex": keys.sig_public_key_hex(),
                "kexPublicKeyHex": keys.kex_public_key_hex(),
            }))
        }
        "new_device_id" => Ok(json!({ "deviceId": new_device_id() })),
        "canonicalize" => {
            let value = input
                .get("value")
                .ok_or_else(|| err("workspace.unsupported", "missing value"))?;
            let bytes = canonicalize_value(value)?;
            let text = String::from_utf8(bytes.clone())
                .map_err(|_| err("workspace.unsupported", "canonical output is not utf8"))?;
            Ok(json!({
                "canonical": text,
                "sha256Hex": sha256_hex(&bytes),
            }))
        }
        "verify_device_credential" => {
            let bytes = if let Some(raw) = input.get("credentialJson").and_then(Value::as_str) {
                raw.as_bytes().to_vec()
            } else {
                let credential = input
                    .get("credential")
                    .ok_or_else(|| err("workspace.device-credential", "missing credential"))?;
                serde_json::to_vec(credential).map_err(KernelError::from)?
            };
            let credential = parse_device_credential(&bytes)?;
            let fingerprint = credential.fingerprint_hex()?;
            let safety_code = credential.safety_code()?;
            Ok(json!({
                "accountId": credential.account_id,
                "deviceId": credential.device_id,
                "sigPublicKey": credential.sig_public_key,
                "kexPublicKey": credential.kex_public_key,
                "label": credential.label,
                "issuedAtMs": credential.issued_at_ms,
                "expiresAtMs": credential.expires_at_ms,
                "credentialSha256": credential.credential_sha256()?,
                "fingerprint": fingerprint,
                "safetyCode": safety_code,
                "qrPayload": credential.qr_payload()?,
            }))
        }
        "verify_directory_chain" => {
            let dirs = input
                .get("directories")
                .and_then(Value::as_array)
                .ok_or_else(|| err("workspace.directory", "missing directories array"))?;
            let expected_workspace = opt_str(input, "workspaceId");
            let mut previous: Option<WorkspaceDirectory> = None;
            for dir in dirs {
                let bytes = serde_json::to_vec(dir).map_err(KernelError::from)?;
                let candidate = parse_workspace_directory(&bytes)?;
                if let Some(expected) = &expected_workspace {
                    if &candidate.workspace_id != expected {
                        return Err(err("workspace.directory", "目录 workspaceId 与期望不一致"));
                    }
                }
                verify_directory_chain(previous.as_ref(), &candidate)?;
                previous = Some(candidate);
            }
            let head = previous.ok_or_else(|| err("workspace.directory", "目录链为空"))?;
            let head_sha = head.directory_sha256()?;
            let active_device_ids = head.active_device_ids();
            Ok(json!({
                "head": serde_json::to_value(&head).map_err(KernelError::from)?,
                "directorySha256": head_sha,
                "headVersion": head.version,
                "keyEpoch": head.key_epoch,
                "rotationState": head.rotation_state,
                "activeDeviceIds": active_device_ids,
            }))
        }
        "key_commitment" => {
            let wk = decode_hex32(input, "wkHex", "workspace.key-envelope")?;
            let workspace_id = req_str(input, "workspaceId", "workspace.key-envelope")?;
            let key_epoch = req_u64(input, "keyEpoch", "workspace.key-envelope")?;
            Ok(json!({
                "keyCommitment": workspace_key_commitment(&wk, &workspace_id, key_epoch),
            }))
        }
        "seal_envelope" => {
            let workspace_id = req_str(input, "workspaceId", "workspace.key-envelope")?;
            let member_id = req_str(input, "memberId", "workspace.key-envelope")?;
            let device_id = req_str(input, "recipientDeviceId", "workspace.key-envelope")?;
            let key_epoch = req_u64(input, "keyEpoch", "workspace.key-envelope")?;
            let recipient_kex =
                req_str(input, "recipientKexPublicKeyHex", "workspace.key-envelope")?;
            let sender_device_id = req_str(input, "senderDeviceId", "workspace.key-envelope")?;
            let created_at_ms = input
                .get("createdAtMs")
                .and_then(Value::as_u64)
                .unwrap_or_else(now_ms);
            let wk = decode_hex32(input, "wkHex", "workspace.key-envelope")?;
            let sender_secret = req_str(input, "senderSigningSecretHex", "workspace.key-envelope")?;
            let seal_input = EnvelopeSealInput {
                workspace_id,
                member_id,
                device_id,
                key_epoch,
                recipient_kex_public_key_hex: recipient_kex,
                sender_device_id,
                created_at_ms,
            };
            let envelope = if let Some(material) = input.get("material") {
                let seal_material = EnvelopeSealMaterial {
                    envelope_id: req_str(material, "envelopeId", "workspace.key-envelope")?,
                    ephemeral_secret_hex: req_str(
                        material,
                        "ephemeralSecretHex",
                        "workspace.key-envelope",
                    )?,
                    nonce_hex: req_str(material, "nonceHex", "workspace.key-envelope")?,
                };
                seal_workspace_key_envelope_with_material(
                    &seal_input,
                    &wk,
                    &sender_secret,
                    &seal_material,
                )?
            } else {
                seal_workspace_key_envelope(&seal_input, &wk, &sender_secret)?
            };
            Ok(json!({ "envelope": serde_json::to_value(&envelope).map_err(KernelError::from)? }))
        }
        "open_envelope" => {
            let envelope_value = input
                .get("envelope")
                .ok_or_else(|| err("workspace.key-envelope", "missing envelope"))?;
            let envelope: WorkspaceKeyEnvelope =
                serde_json::from_value(envelope_value.clone()).map_err(KernelError::from)?;
            let workspace_id = req_str(input, "workspaceId", "workspace.key-envelope")?;
            let member_id = req_str(input, "memberId", "workspace.key-envelope")?;
            let device_id = req_str(input, "deviceId", "workspace.key-envelope")?;
            let key_epoch = req_u64(input, "keyEpoch", "workspace.key-envelope")?;
            let sender_device_id = req_str(input, "senderDeviceId", "workspace.key-envelope")?;
            let recipient_kex =
                req_str(input, "recipientKexPublicKeyHex", "workspace.key-envelope")?;
            let recipient_secret =
                req_str(input, "recipientKexSecretHex", "workspace.key-envelope")?;
            let sender_sig_public =
                req_str(input, "senderSigPublicKeyHex", "workspace.key-envelope")?;
            let expectations = EnvelopeExpectations {
                workspace_id: &workspace_id,
                member_id: &member_id,
                device_id: &device_id,
                key_epoch,
                sender_device_id: &sender_device_id,
                recipient_kex_public_key_hex: &recipient_kex,
            };
            let wk = open_workspace_key_envelope(
                &envelope,
                &recipient_secret,
                &expectations,
                &sender_sig_public,
            )?;
            Ok(json!({ "wkHex": hex::encode(wk) }))
        }
        "seal_object" => {
            let wk = decode_hex32(input, "wkHex", "workspace.object")?;
            let workspace_id = req_str(input, "workspaceId", "workspace.object")?;
            let object_key = req_str(input, "objectKey", "workspace.object")?;
            let object_type = req_str(input, "objectType", "workspace.object")?;
            let key_epoch = req_u64(input, "keyEpoch", "workspace.object")?;
            let active_key_epoch = req_u64(input, "activeKeyEpoch", "workspace.object")?;
            let plaintext = decode_base64(input, "plaintextBase64", "workspace.object")?;
            let bytes = if let Some(nonce_hex) = opt_str(input, "nonceHex") {
                seal_workspace_object_with_material(
                    &wk,
                    &workspace_id,
                    &object_key,
                    &object_type,
                    key_epoch,
                    active_key_epoch,
                    &plaintext,
                    &nonce_hex,
                )?
            } else {
                seal_workspace_object(
                    &wk,
                    &workspace_id,
                    &object_key,
                    &object_type,
                    key_epoch,
                    active_key_epoch,
                    &plaintext,
                )?
            };
            Ok(json!({
                "containerBase64": BASE64.encode(&bytes),
                "containerDigest": container_digest(&bytes)?,
                "byteSize": bytes.len(),
            }))
        }
        "open_object" => {
            let wk = decode_hex32(input, "wkHex", "workspace.object")?;
            let bytes = decode_base64(input, "bytesBase64", "workspace.object")?;
            let workspace_id = req_str(input, "workspaceId", "workspace.object")?;
            let expected_epoch = input.get("keyEpoch").and_then(Value::as_u64);
            let (header, plaintext) =
                open_workspace_object(&wk, &bytes, &workspace_id, expected_epoch)?;
            Ok(json!({
                "header": serde_json::to_value(&header).map_err(KernelError::from)?,
                "plaintextBase64": BASE64.encode(&plaintext),
                "plaintextBytes": plaintext.len(),
                "plaintextSha256": sha256_hex(&plaintext),
                "containerDigest": container_digest(&bytes)?,
            }))
        }
        "container_digest" => {
            let bytes = decode_base64(input, "bytesBase64", "workspace.object")?;
            Ok(json!({ "containerDigest": container_digest(&bytes)? }))
        }
        "seal_keystore" => {
            let passphrase = req_str(input, "passphrase", "workspace.keystore")?;
            let payload_value = input
                .get("payload")
                .ok_or_else(|| err("workspace.keystore", "missing payload"))?;
            let payload: KeystorePayload =
                serde_json::from_value(payload_value.clone()).map_err(KernelError::from)?;
            let sealed = if let Some(material) = input.get("material") {
                let seal_material = KeystoreSealMaterial {
                    kdf_salt_hex: req_str(material, "kdfSaltHex", "workspace.keystore")?,
                    nonce_hex: req_str(material, "nonceHex", "workspace.keystore")?,
                };
                seal_workspace_device_keys_with_material(&passphrase, &payload, &seal_material)?
            } else {
                seal_workspace_device_keys(&passphrase, &payload)?
            };
            Ok(json!({ "sealed": serde_json::to_value(&sealed).map_err(KernelError::from)? }))
        }
        "unseal_keystore" => {
            let passphrase = req_str(input, "passphrase", "workspace.keystore-unseal")?;
            let sealed_value = input
                .get("sealed")
                .ok_or_else(|| err("workspace.keystore", "missing sealed"))?;
            let sealed: SealedWorkspaceDeviceKeys =
                serde_json::from_value(sealed_value.clone()).map_err(KernelError::from)?;
            let payload = unseal_workspace_device_keys(&sealed, &passphrase)?;
            Ok(json!({ "payload": serde_json::to_value(&payload).map_err(KernelError::from)? }))
        }
        "request_body_sha256" => {
            let body = decode_base64(input, "bodyBase64", "workspace.request")?;
            Ok(json!({ "bodySha256": workspace_request_body_sha256(&body) }))
        }
        "sign_request" => {
            let secret = req_str(input, "sigSecretHex", "workspace.request")?;
            let request_value = input
                .get("request")
                .ok_or_else(|| err("workspace.request", "missing request"))?;
            let request: WorkspaceRequestSignature =
                serde_json::from_value(request_value.clone()).map_err(KernelError::from)?;
            let signature = sign_workspace_request(&secret, &request)?;
            Ok(json!({ "signatureHex": signature }))
        }
        "verify_request" => {
            let public_key = req_str(input, "publicKeyHex", "workspace.request")?;
            let request_value = input
                .get("request")
                .ok_or_else(|| err("workspace.request", "missing request"))?;
            let request: WorkspaceRequestSignature =
                serde_json::from_value(request_value.clone()).map_err(KernelError::from)?;
            let signature = req_str(input, "signatureHex", "workspace.request")?;
            if input.get("nowMs").is_some() {
                let now = req_u64(input, "nowMs", "workspace.request")?;
                let window = input
                    .get("windowMs")
                    .and_then(Value::as_u64)
                    .unwrap_or(REQUEST_TIMESTAMP_WINDOW_MS);
                verify_workspace_request_at(&public_key, &request, &signature, now, window)?;
            } else {
                verify_workspace_request_signature(&public_key, &request, &signature)?;
            }
            Ok(json!({ "verified": true }))
        }
        "browser_device_init" => {
            let account_id = req_str(input, "accountId", "workspace.device-credential")?;
            validate_account_id(&account_id, "accountId", "workspace.device-credential")?;
            let label = opt_str(input, "label").unwrap_or_else(|| "browser".to_string());
            let passphrase = req_str(input, "passphrase", "workspace.keystore")?;
            if passphrase.is_empty() {
                return Err(err("workspace.keystore", "keystore 口令不能为空"));
            }
            let mut state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            if state.identity.is_some() {
                return Err(err(
                    "workspace.state-exists",
                    "浏览器设备已初始化/已解锁，拒绝覆盖",
                ));
            }
            let keys = DeviceKeys::generate();
            let device_id = new_device_id();
            let payload = KeystorePayload {
                format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
                schema: SCHEMA_V1,
                account_id: account_id.clone(),
                account_root_private_key: None,
                devices: vec![KeystoreDeviceKey {
                    device_id: device_id.clone(),
                    sig_private_key: keys.sig_secret_hex(),
                    kex_private_key: keys.kex_secret_hex(),
                    label: label.clone(),
                }],
            };
            let sealed = seal_workspace_device_keys(&passphrase, &payload)?;
            let request = json!({
                "format": DEVICE_CREDENTIAL_REQUEST_FORMAT,
                "schema": SCHEMA_V1,
                "accountId": account_id,
                "deviceId": device_id,
                "sigPublicKey": keys.sig_public_key_hex(),
                "kexPublicKey": keys.kex_public_key_hex(),
                "label": label,
                "issuedAtMs": now_ms(),
            });
            let sig_public = keys.sig_public_key_hex();
            let kex_public = keys.kex_public_key_hex();
            state.identity = Some(BrowserIdentity {
                account_id: account_id.clone(),
                device_id: device_id.clone(),
                label: label.clone(),
                keys,
            });
            Ok(json!({
                "sealedKeystore": serde_json::to_value(&sealed).map_err(KernelError::from)?,
                "request": request,
                "accountId": account_id,
                "deviceId": device_id,
                "label": label,
                "sigPublicKey": sig_public,
                "kexPublicKey": kex_public,
            }))
        }
        "browser_unlock" => {
            let sealed_value = input
                .get("sealedKeystore")
                .ok_or_else(|| err("workspace.keystore", "missing sealedKeystore"))?;
            let passphrase = req_str(input, "passphrase", "workspace.keystore-unseal")?;
            let sealed: SealedWorkspaceDeviceKeys = serde_json::from_value(sealed_value.clone())
                .map_err(|_| err("workspace.keystore", "keystore 字段非法或含未知字段"))?;
            let payload = unseal_workspace_device_keys(&sealed, &passphrase)?;
            if payload.devices.len() != 1 {
                return Err(err("workspace.keystore", "浏览器 keystore 仅支持单设备"));
            }
            let stored = &payload.devices[0];
            let keys =
                DeviceKeys::from_secret_hex(&stored.sig_private_key, &stored.kex_private_key)?;
            let mut state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            state.clear();
            state.identity = Some(BrowserIdentity {
                account_id: payload.account_id.clone(),
                device_id: stored.device_id.clone(),
                label: stored.label.clone(),
                keys,
            });
            state.account_root_public_key = payload
                .account_root_private_key
                .as_deref()
                .and_then(|secret| AccountRoot::from_secret_hex(secret).ok())
                .map(|root| root.public_key_hex());
            if let Some(credential_value) = input.get("credential").filter(|value| !value.is_null())
            {
                let imported = {
                    let identity = state
                        .identity
                        .as_ref()
                        .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
                    import_credential_for_identity(identity, credential_value)?
                };
                state.credential = Some(imported.0);
                state.credential_sha256 = Some(imported.1);
            }
            Ok(state.public_status())
        }
        "browser_lock" => {
            let mut state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            state.clear();
            Ok(json!({ "locked": true }))
        }
        "browser_status" => {
            let state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            Ok(state.public_status())
        }
        "browser_import_credential" => {
            let credential_value = input
                .get("credential")
                .ok_or_else(|| err("workspace.device-credential", "missing credential"))?;
            let mut state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            let imported = {
                let identity = state
                    .identity
                    .as_ref()
                    .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
                import_credential_for_identity(identity, credential_value)?
            };
            state.credential = Some(imported.0);
            state.credential_sha256 = Some(imported.1.clone());
            Ok(json!({
                "credentialSha256": imported.1,
                "fingerprint": imported.2,
                "safetyCode": imported.3,
            }))
        }
        "browser_verify_approval" => {
            let approval = input
                .get("approval")
                .ok_or_else(|| err("workspace.device-credential", "missing approval"))?;
            let expected_code = req_str(input, "expectedSafetyCode", "workspace.approval-denied")?;
            let format = req_str(approval, "format", "workspace.device-credential")?;
            let schema = approval.get("schema").and_then(Value::as_u64).unwrap_or(0);
            if format != DEVICE_CREDENTIAL_APPROVAL_FORMAT || schema != SCHEMA_V1 as u64 {
                return Err(err(
                    "workspace.device-credential",
                    "设备凭证批准文件 format/schema 不受支持",
                ));
            }
            let approval_account = req_str(approval, "accountId", "workspace.device-credential")?;
            let root_public = req_str(
                approval,
                "accountRootPublicKey",
                "workspace.device-credential",
            )?;
            validate_ed25519_public_hex(
                &root_public,
                "accountRootPublicKey",
                "workspace.device-credential",
            )?;
            let credential_value = approval
                .get("credential")
                .ok_or_else(|| err("workspace.device-credential", "批准文件缺少 credential"))?;
            let mut state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            let imported = {
                let identity = state
                    .identity
                    .as_ref()
                    .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
                if identity.account_id != approval_account {
                    return Err(err(
                        "workspace.forbidden",
                        "批准文件 accountId 与本账号不一致",
                    ));
                }
                let (credential, sha, fingerprint, safety) =
                    import_credential_for_identity(identity, credential_value)?;
                credential.verify_signature(&root_public)?;
                (credential, sha, fingerprint, safety)
            };
            let expected_norm = normalize_code(&expected_code);
            if expected_norm.is_empty() || expected_norm != normalize_code(&imported.3) {
                return Err(err(
                    "workspace.approval-denied",
                    "新增设备安全码不匹配，操作已拒绝",
                ));
            }
            let bundle = json!({
                "format": DEVICE_BUNDLE_FORMAT,
                "schema": SCHEMA_V1,
                "accountId": imported.0.account_id,
                "deviceId": imported.0.device_id,
                "sigPublicKey": imported.0.sig_public_key,
                "kexPublicKey": imported.0.kex_public_key,
                "credentialSha256": imported.1,
                "label": imported.0.label,
                "fingerprint": imported.2,
                "safetyCode": imported.3,
            });
            state.credential = Some(imported.0.clone());
            state.credential_sha256 = Some(imported.1.clone());
            Ok(json!({
                "credential": serde_json::to_value(&imported.0).map_err(KernelError::from)?,
                "credentialSha256": imported.1,
                "fingerprint": imported.2,
                "safetyCode": imported.3,
                "bundle": bundle,
            }))
        }
        "browser_export_bundle" => {
            let state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            let identity = state
                .identity
                .as_ref()
                .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
            let credential = state.credential.as_ref().ok_or_else(|| {
                err(
                    "workspace.device-credential",
                    "尚未导入/登记设备凭证，无法生成设备目录包",
                )
            })?;
            let credential_sha256 = credential.credential_sha256()?;
            let fingerprint = credential.fingerprint_hex()?;
            let safety_code = credential.safety_code()?;
            let bundle = json!({
                "format": DEVICE_BUNDLE_FORMAT,
                "schema": SCHEMA_V1,
                "accountId": identity.account_id,
                "deviceId": identity.device_id,
                "sigPublicKey": identity.keys.sig_public_key_hex(),
                "kexPublicKey": identity.keys.kex_public_key_hex(),
                "credentialSha256": credential_sha256,
                "label": identity.label,
                "fingerprint": fingerprint,
                "safetyCode": safety_code,
            });
            Ok(json!({
                "bundle": bundle,
                "credentialSha256": state.credential_sha256,
                "fingerprint": fingerprint,
                "safetyCode": safety_code,
            }))
        }
        "browser_sign_request" => {
            let method = req_str(input, "method", "workspace.request")?;
            let path = req_str(input, "path", "workspace.request")?;
            let workspace_id = opt_str(input, "workspaceId").unwrap_or_default();
            let body_sha256 = req_str(input, "bodySha256", "workspace.request")?;
            let timestamp_ms = req_u64(input, "timestampMs", "workspace.request")?;
            let nonce = req_str(input, "nonce", "workspace.request")?;
            let state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            let identity = state
                .identity
                .as_ref()
                .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
            let request = WorkspaceRequestSignature {
                method,
                path,
                workspace_id,
                device_id: identity.device_id.clone(),
                timestamp_ms,
                nonce,
                body_sha256,
            };
            let signature = sign_workspace_request(&identity.keys.sig_secret_hex(), &request)?;
            Ok(json!({
                "signatureHex": signature,
                "deviceId": identity.device_id,
            }))
        }
        "browser_verify_directory_views" => verify_directory_views(input),
        "browser_open_envelope" => {
            let envelope_value = input
                .get("envelope")
                .ok_or_else(|| err("workspace.key-envelope", "missing envelope"))?;
            let directory_value = input
                .get("directory")
                .ok_or_else(|| err("workspace.directory", "missing directory"))?;
            let envelope: WorkspaceKeyEnvelope = serde_json::from_value(envelope_value.clone())
                .map_err(|_| err("workspace.key-envelope", "信封字段非法或含未知字段"))?;
            if let Some(expected_sha) = opt_str(input, "expectedEnvelopeSha256") {
                let computed_sha = sha256_hex(&envelope.canonical_json()?);
                if computed_sha != expected_sha {
                    return Err(err("workspace.key-envelope", "信封摘要与响应不一致"));
                }
            }
            let directory_bytes = serde_json::to_vec(directory_value).map_err(KernelError::from)?;
            let directory = parse_workspace_directory(&directory_bytes)?;
            directory.verify_signature()?;
            let mut state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            let opened = {
                let identity = state
                    .identity
                    .as_ref()
                    .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
                if envelope.workspace_id != directory.workspace_id
                    || envelope.device_id != identity.device_id
                    || envelope.member_id != identity.account_id
                    || envelope.recipient_key_agreement_public_key
                        != identity.keys.kex_public_key_hex()
                {
                    return Err(err(
                        "workspace.key-envelope",
                        "信封身份/收件公钥与本地设备不匹配",
                    ));
                }
                if envelope.key_epoch == 0 || envelope.key_epoch > directory.key_epoch {
                    return Err(err("workspace.key-envelope", "信封 epoch 超出当前目录范围"));
                }
                let Some((member, entry)) = directory.device_entry(&identity.device_id) else {
                    return Err(err("workspace.device-revoked", "当前设备不在目录中"));
                };
                if member.account_id != identity.account_id
                    || entry.sig_public_key != identity.keys.sig_public_key_hex()
                    || entry.kex_public_key != identity.keys.kex_public_key_hex()
                {
                    return Err(err("workspace.device-revoked", "当前设备公钥与目录不一致"));
                }
                if let Some(sha) = &state.credential_sha256 {
                    if sha != &entry.credential_sha256 {
                        return Err(err(
                            "workspace.device-revoked",
                            "当前设备凭证摘要与目录不一致",
                        ));
                    }
                }
                let Some((sender_member, sender_device)) =
                    directory.device_entry(&envelope.sender_device_id)
                else {
                    return Err(err("workspace.key-envelope", "信封发送者不在当前目录中"));
                };
                if sender_member.status != "active"
                    || !matches!(
                        sender_member.role.as_str(),
                        "workspace_owner" | "workspace_admin"
                    )
                {
                    return Err(err(
                        "workspace.key-envelope",
                        "信封发送者不是 Owner/Admin 设备",
                    ));
                }
                let expectations = EnvelopeExpectations {
                    workspace_id: directory.workspace_id.as_str(),
                    member_id: identity.account_id.as_str(),
                    device_id: identity.device_id.as_str(),
                    key_epoch: envelope.key_epoch,
                    sender_device_id: envelope.sender_device_id.as_str(),
                    recipient_kex_public_key_hex: envelope
                        .recipient_key_agreement_public_key
                        .as_str(),
                };
                let wk = open_workspace_key_envelope(
                    &envelope,
                    &identity.keys.kex_secret_hex(),
                    &expectations,
                    &sender_device.sig_public_key,
                )?;
                let expected_commitment =
                    workspace_key_commitment(&wk, &directory.workspace_id, envelope.key_epoch);
                if envelope.key_commitment != expected_commitment {
                    return Err(err("workspace.key-envelope", "keyCommitment 校验失败"));
                }
                (
                    directory.workspace_id.clone(),
                    envelope.key_epoch,
                    expected_commitment,
                    wk,
                )
            };
            state.wks.insert((opened.0.clone(), opened.1), opened.3);
            Ok(json!({
                "workspaceId": opened.0,
                "keyEpoch": opened.1,
                "keyCommitment": opened.2,
            }))
        }
        "browser_workspace_init" => {
            let workspace_id = req_str(input, "workspaceId", "workspace.directory")?;
            validate_workspace_id(&workspace_id, "workspace.directory")?;
            let mut state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            let (account_id, device_id, sig_secret, kex_public, credential_sha256) = {
                let identity = state
                    .identity
                    .as_ref()
                    .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
                let credential_sha256 = state.credential_sha256.clone().ok_or_else(|| {
                    err(
                        "workspace.device-credential",
                        "尚未导入/登记设备凭证，无法初始化工作区",
                    )
                })?;
                (
                    identity.account_id.clone(),
                    identity.device_id.clone(),
                    identity.keys.sig_secret_hex(),
                    identity.keys.kex_public_key_hex(),
                    credential_sha256,
                )
            };
            let material = build_workspace_init_material(&WorkspaceInitInput {
                workspace_id: &workspace_id,
                account_id: &account_id,
                device_id: &device_id,
                sig_secret_hex: &sig_secret,
                kex_public_key_hex: &kex_public,
                credential_sha256: &credential_sha256,
            })?;
            state.wks.insert((workspace_id.clone(), 1), material.wk);
            Ok(json!({
                "workspaceId": workspace_id,
                "directory": serde_json::to_value(&material.directory).map_err(KernelError::from)?,
                "envelope": serde_json::to_value(&material.envelope).map_err(KernelError::from)?,
                "recoveryPackage": serde_json::to_value(&material.recovery_package).map_err(KernelError::from)?,
                "recoveryCode": material.recovery_codes.recovery_code,
                "keeperCode": material.recovery_codes.keeper_code,
                "keyCommitment": material.key_commitment,
                "directorySha256": material.directory_sha256,
                "directoryVersion": 1,
                "keyEpoch": 1,
                "recoveryVersion": 1,
            }))
        }
        "browser_object_seal" => {
            let workspace_id = req_str(input, "workspaceId", "workspace.object")?;
            let object_key = req_str(input, "objectKey", "workspace.object")?;
            let object_type = req_str(input, "objectType", "workspace.object")?;
            let plaintext = decode_base64(input, "plaintextBase64", "workspace.object")?;
            let state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            state
                .identity
                .as_ref()
                .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
            let key_epoch = match input.get("keyEpoch").and_then(Value::as_u64) {
                Some(value) => value,
                None => state
                    .wks
                    .keys()
                    .filter(|(ws, _)| ws == &workspace_id)
                    .map(|(_, epoch)| *epoch)
                    .max()
                    .ok_or_else(|| {
                        err(
                            "workspace.key-unavailable",
                            "本设备没有该工作区的当前 epoch 密钥",
                        )
                    })?,
            };
            let wk = state
                .wks
                .get(&(workspace_id.clone(), key_epoch))
                .copied()
                .ok_or_else(|| {
                    if key_epoch == 0 {
                        err("workspace.key-epoch", "keyEpoch 必须 >= 1")
                    } else {
                        err(
                            "workspace.key-unavailable",
                            "本设备没有该 epoch 的工作区密钥",
                        )
                    }
                })?;
            let bytes = seal_workspace_object(
                &wk,
                &workspace_id,
                &object_key,
                &object_type,
                key_epoch,
                key_epoch,
                &plaintext,
            )?;
            let digest = container_digest(&bytes)?;
            Ok(json!({
                "workspaceId": workspace_id,
                "objectKey": object_key,
                "objectType": object_type,
                "keyEpoch": key_epoch,
                "containerBase64": BASE64.encode(&bytes),
                "containerDigest": digest,
                "byteSize": bytes.len(),
                "keyCommitment": workspace_key_commitment(&wk, &workspace_id, key_epoch),
            }))
        }
        "browser_open_object" => {
            let bytes = decode_base64(input, "bytesBase64", "workspace.object")?;
            let workspace_id = req_str(input, "workspaceId", "workspace.object")?;
            let object_key = req_str(input, "objectKey", "workspace.object")?;
            let head_key_epoch = input.get("headKeyEpoch").and_then(Value::as_u64);
            let parsed = parse_workspace_object(&bytes)?;
            let header_epoch = parsed.header.key_epoch;
            let wk = {
                let state = BROWSER
                    .lock()
                    .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
                state
                    .identity
                    .as_ref()
                    .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
                state
                    .wks
                    .get(&(workspace_id.clone(), header_epoch))
                    .copied()
                    .ok_or_else(|| {
                        if head_key_epoch.is_some_and(|head| header_epoch < head) {
                            err("workspace.history-denied", "本设备没有该历史 epoch 的信封")
                        } else {
                            err("workspace.key-unavailable", "本设备没有当前 epoch 的信封")
                        }
                    })?
            };
            let (header, plaintext) =
                open_workspace_object(&wk, &bytes, &workspace_id, Some(header_epoch))?;
            if header.workspace_id != workspace_id || header.object_key != object_key {
                return Err(err("workspace.object", "对象 header 与请求不一致"));
            }
            Ok(json!({
                "header": serde_json::to_value(&header).map_err(KernelError::from)?,
                "plaintextBase64": BASE64.encode(&plaintext),
                "plaintextBytes": plaintext.len(),
                "plaintextSha256": sha256_hex(&plaintext),
                "containerDigest": container_digest(&bytes)?,
            }))
        }
        "browser_account_init"
        | "browser_account_kit_export"
        | "browser_account_kit_import"
        | "browser_member_set_role"
        | "browser_member_remove"
        | "browser_device_add"
        | "browser_device_remove"
        | "browser_workspace_rotate"
        | "browser_rotate_complete"
        | "browser_rotate_finish"
        | "browser_invite_approve"
        | "browser_invite_accept"
        | "browser_workspace_recover_claim"
        | "browser_workspace_recover_resume"
        | "browser_workspace_recover_complete_prepare"
        | "browser_workspace_recover_finish"
        | "browser_workspace_recover_heal"
        | "browser_workspace_export"
        | "browser_workspace_import_prepare"
        | "browser_workspace_import_seal"
        | "browser_workspace_import_clear" => {
            let mut state = BROWSER
                .lock()
                .map_err(|_| err("workspace.state", "浏览器状态锁异常"))?;
            governance::dispatch(op, input, &mut state)
        }
        other => Err(err(
            "workspace.unsupported",
            format!("unknown wasm op {other}"),
        )),
    }
}

/// 返回 JSON `{"ok":true,"result":...}` 或 `{"ok":false,"error":{"code":..,"message":..}}`。
pub fn call_json(request_json: &[u8]) -> Vec<u8> {
    let response = match serde_json::from_slice::<Value>(request_json) {
        Ok(value) => {
            let op = value.get("op").and_then(Value::as_str).unwrap_or("");
            let input = value.get("input").cloned().unwrap_or(Value::Null);
            match dispatch(op, &input) {
                Ok(result) => json!({ "ok": true, "result": result }),
                Err(error) => json!({ "ok": false, "error": encode_public_error(&error) }),
            }
        }
        Err(error) => json!({
            "ok": false,
            "error": { "code": "workspace.unsupported", "message": format!("invalid request json: {error}") }
        }),
    };
    serde_json::to_vec(&response).unwrap_or_else(|_| {
        br#"{"ok":false,"error":{"code":"workspace.unsupported","message":"response serialize failed"}}"#
            .to_vec()
    })
}

fn alloc_bytes(len: usize) -> *mut u8 {
    let layout = Layout::from_size_align(len.max(1), 1).expect("valid layout");
    unsafe { alloc(layout) }
}

/// 为 JS 输入缓冲区分配内存（`len` 字节）；JS 写完调用 `tl_call`/`tl_free`。
#[no_mangle]
pub extern "C" fn tl_alloc(len: usize) -> *mut u8 {
    alloc_bytes(len)
}

#[no_mangle]
pub extern "C" fn tl_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let layout = Layout::from_size_align(len.max(1), 1).expect("valid layout");
    unsafe { dealloc(ptr, layout) };
}

/// 调用分发：输入缓冲区 `[ptr, ptr+len)` 为请求 JSON；返回以 4 字节小端长度前缀
/// 开头的响应 JSON 缓冲区，调用方读取后须调用 `tl_result_free`。
#[no_mangle]
pub extern "C" fn tl_call(ptr: *mut u8, len: usize) -> *mut u8 {
    if ptr.is_null() {
        return std::ptr::null_mut();
    }
    let request = unsafe { std::slice::from_raw_parts(ptr, len) };
    let response = call_json(request);
    let out = alloc_bytes(response.len() + 4);
    if out.is_null() {
        return std::ptr::null_mut();
    }
    unsafe {
        let header = std::slice::from_raw_parts_mut(out, 4);
        header.copy_from_slice(&(response.len() as u32).to_le_bytes());
        let body = std::slice::from_raw_parts_mut(out.add(4), response.len());
        body.copy_from_slice(&response);
    }
    out
}

#[no_mangle]
pub extern "C" fn tl_result_free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    let len = unsafe {
        let header = std::slice::from_raw_parts(ptr, 4);
        u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize
    };
    let layout = Layout::from_size_align(len + 4, 1).expect("valid layout");
    unsafe { dealloc(ptr, layout) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// 全局 `BROWSER` 状态由同一测试二进制共享；涉及浏览器会话的测试串行执行。
    static BROWSER_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("core")
            .join("fixtures")
            .join("workspace-v1")
    }

    fn read_fixture(rel: &str) -> Vec<u8> {
        fs::read(fixtures_dir().join(rel)).unwrap()
    }

    fn call(op: &str, input: Value) -> Result<Value, String> {
        let request = serde_json::to_vec(&json!({ "op": op, "input": input })).unwrap();
        let response: Value = serde_json::from_slice(&call_json(&request)).unwrap();
        if response["ok"].as_bool() == Some(true) {
            Ok(response["result"].clone())
        } else {
            Err(response["error"]["code"].as_str().unwrap_or("").to_string())
        }
    }

    #[test]
    fn browser_stateful_ops_unlock_golden_envelope_and_decrypt_object() {
        let _guard = BROWSER_TEST_LOCK.lock().unwrap();
        let manifest: Value = serde_json::from_slice(&read_fixture("manifest.json")).unwrap();
        let keys: Value = serde_json::from_slice(&read_fixture("keys.synthetic.json")).unwrap();
        let sealed_keystore: Value =
            serde_json::from_slice(&read_fixture("keystore/workspace-device-keys.sealed.json"))
                .unwrap();
        let credential_json: Value =
            serde_json::from_slice(&read_fixture("device-credential-owner.json")).unwrap();
        // 先锁定确保测试独立。
        call("browser_lock", json!({})).unwrap();
        let unlocked = call(
            "browser_unlock",
            json!({
                "sealedKeystore": sealed_keystore,
                "passphrase": keys["keystorePassphrase"],
                "credential": credential_json,
            }),
        )
        .unwrap();
        assert_eq!(unlocked["unlocked"], true);
        assert_eq!(unlocked["deviceId"], "dv_01010101010101010101010101010101");
        assert!(unlocked.get("sigSecretHex").is_none());
        assert!(unlocked.get("kexSecretHex").is_none());
        assert!(unlocked.get("wks").is_none());

        let views: Vec<Value> = manifest["directories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                let directory: Value =
                    serde_json::from_slice(&read_fixture(item["file"].as_str().unwrap())).unwrap();
                json!({
                    "workspaceId": manifest["workspaceId"],
                    "version": item["version"],
                    "directorySha256": item["directorySha256"],
                    "directory": directory,
                })
            })
            .collect();
        let chain = call(
            "browser_verify_directory_views",
            json!({ "workspaceId": manifest["workspaceId"], "views": views }),
        )
        .unwrap();
        let completed = manifest["directories"].as_array().unwrap().last().unwrap();
        assert_eq!(chain["directorySha256"], completed["directorySha256"]);
        assert_eq!(chain["keyEpoch"], 2);

        let envelope: Value =
            serde_json::from_slice(&read_fixture("envelopes/envelope-valid.json")).unwrap();
        let opened = call(
            "browser_open_envelope",
            json!({
                "envelope": envelope,
                "directory": chain["head"],
            }),
        )
        .unwrap();
        assert_eq!(opened["keyEpoch"], 2);
        assert!(opened.get("wkHex").is_none());

        let object = read_fixture("objects/object-short-text.hpwobj");
        let short = manifest["objects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["file"] == "objects/object-short-text.hpwobj")
            .unwrap();
        let decoded = call(
            "browser_open_object",
            json!({
                "bytesBase64": BASE64.encode(&object),
                "workspaceId": manifest["workspaceId"],
                "objectKey": "version/v1-short-text",
                "headKeyEpoch": 2,
            }),
        )
        .unwrap();
        assert_eq!(decoded["plaintextBytes"], short["plaintextBytes"]);
        assert_eq!(decoded["containerDigest"], short["containerDigest"]);
        assert!(decoded.get("wkHex").is_none());

        // 请求签名（使用内存设备私钥，不向 JS 暴露签名私钥）。
        let signed = call(
            "browser_sign_request",
            json!({
                "method": "GET",
                "path": format!("/api/workspaces/{}/envelopes/mine", manifest["workspaceId"].as_str().unwrap()),
                "workspaceId": manifest["workspaceId"],
                "bodySha256": workspace_request_body_sha256(b""),
                "timestampMs": 1760000600000u64,
                "nonce": "01010101010101010101010101010101",
            }),
        )
        .unwrap();
        assert_eq!(signed["deviceId"], "dv_01010101010101010101010101010101");
        assert_eq!(signed["signatureHex"].as_str().unwrap().len(), 128);
        let verified = call(
            "verify_request",
            json!({
                "publicKeyHex": keys["devices"]["owner"]["sigPublicKey"],
                "request": {
                    "deviceId": "dv_01010101010101010101010101010101",
                    "method": "GET",
                    "nonce": "01010101010101010101010101010101",
                    "path": format!("/api/workspaces/{}/envelopes/mine", manifest["workspaceId"].as_str().unwrap()),
                    "timestampMs": 1760000600000u64,
                    "workspaceId": manifest["workspaceId"],
                    "bodySha256": workspace_request_body_sha256(b""),
                },
                "signatureHex": signed["signatureHex"],
                "nowMs": 1760000600000u64,
            }),
        )
        .unwrap();
        assert_eq!(verified["verified"], true);

        call("browser_lock", json!({})).unwrap();
        let status = call("browser_status", json!({})).unwrap();
        assert_eq!(status["unlocked"], false);
        let locked_open = call(
            "browser_open_object",
            json!({
                "bytesBase64": BASE64.encode(&object),
                "workspaceId": manifest["workspaceId"],
                "objectKey": "version/v1-short-text",
                "headKeyEpoch": 2,
            }),
        );
        assert_eq!(locked_open.unwrap_err(), "workspace.state");
    }

    #[test]
    fn wasm_dispatch_matches_golden_fixtures() {
        let manifest: Value = serde_json::from_slice(&read_fixture("manifest.json")).unwrap();
        let keys: Value = serde_json::from_slice(&read_fixture("keys.synthetic.json")).unwrap();

        // 1) 设备凭证、指纹与安全码。
        let owner_cred: Value =
            serde_json::from_slice(&read_fixture("device-credential-owner.json")).unwrap();
        let verified = call(
            "verify_device_credential",
            json!({ "credential": owner_cred }),
        )
        .unwrap();
        assert_eq!(verified["fingerprint"], manifest["device"]["fingerprint"]);
        assert_eq!(verified["safetyCode"], manifest["device"]["safetyCode"]);

        // 2) JCS 规范化：JSON 夹具本身为规范字节。
        for rel in [
            "device-credential-owner.json",
            "directories/directory-v1.json",
        ] {
            let raw = read_fixture(rel);
            let value: Value = serde_json::from_slice(&raw).unwrap();
            let out = call("canonicalize", json!({ "value": value })).unwrap();
            let canonical = out["canonical"].as_str().unwrap().as_bytes();
            assert_eq!(
                canonical,
                raw.as_slice(),
                "canonical bytes mismatch for {rel}"
            );
        }

        // 3) 目录链 v1→v4 验签与哈希链。
        let dirs: Vec<Value> = manifest["directories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                serde_json::from_slice(&read_fixture(item["file"].as_str().unwrap())).unwrap()
            })
            .collect();
        let chain = call(
            "verify_directory_chain",
            json!({ "workspaceId": manifest["workspaceId"], "directories": dirs }),
        )
        .unwrap();
        let completed = manifest["directories"].as_array().unwrap().last().unwrap();
        assert_eq!(chain["directorySha256"], completed["directorySha256"]);
        assert_eq!(chain["headVersion"], completed["version"]);
        assert_eq!(chain["keyEpoch"], completed["keyEpoch"]);
        assert_eq!(chain["rotationState"], "steady");

        // 4) 信封解封（golden 正/负向，期望值来自已完成目录而非信封自述字段）。
        let head: WorkspaceDirectory = serde_json::from_value(chain["head"].clone()).unwrap();
        let owner_kex_secret = keys["devices"]["owner"]["kexSecret"].as_str().unwrap();
        for item in manifest["envelopes"].as_array().unwrap() {
            let envelope: Value =
                serde_json::from_slice(&read_fixture(item["file"].as_str().unwrap())).unwrap();
            let member_id = envelope["memberId"].as_str().unwrap();
            let device_id = envelope["deviceId"].as_str().unwrap();
            let sender_device_id = envelope["senderDeviceId"].as_str().unwrap();
            let expected_member = head
                .members
                .iter()
                .find(|member| member.member_id == member_id || member.account_id == member_id);
            let expected_device = expected_member.and_then(|member| {
                member
                    .devices
                    .iter()
                    .find(|device| device.device_id == device_id)
            });
            let (expected_kex_public, expected_sig_public) = match expected_device {
                Some(device) => {
                    let sender = head
                        .device_entry(sender_device_id)
                        .map(|(_, device)| device.sig_public_key.clone())
                        .unwrap_or_else(|| {
                            keys["devices"]["owner"]["sigPublicKey"]
                                .as_str()
                                .unwrap()
                                .to_string()
                        });
                    (device.kex_public_key.clone(), sender)
                }
                None => (
                    envelope["recipientKeyAgreementPublicKey"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                    keys["devices"]["owner"]["sigPublicKey"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                ),
            };
            let opened = call(
                "open_envelope",
                json!({
                    "envelope": envelope,
                    "workspaceId": head.workspace_id,
                    "memberId": member_id,
                    "deviceId": device_id,
                    "keyEpoch": head.key_epoch,
                    "senderDeviceId": sender_device_id,
                    "recipientKexPublicKeyHex": expected_kex_public,
                    "recipientKexSecretHex": owner_kex_secret,
                    "senderSigPublicKeyHex": expected_sig_public,
                }),
            );
            if item["expected"] == "ok" {
                assert_eq!(opened.unwrap()["wkHex"], item["expectedWkHex"]);
            } else {
                assert_eq!(opened.unwrap_err(), item["expectedError"].as_str().unwrap());
            }
        }

        // 5) 对象容器解密（golden 正/负向，epoch 2 WK）。
        let wk2 = keys["workspaceKeys"]["2"].as_str().unwrap();
        for item in manifest["objects"].as_array().unwrap() {
            if item.get("kind").is_some() {
                continue; // max-boundary / oversize spec 由内核测试覆盖
            }
            let raw = read_fixture(item["file"].as_str().unwrap());
            let opened = call(
                "open_object",
                json!({
                    "wkHex": wk2,
                    "bytesBase64": BASE64.encode(&raw),
                    "workspaceId": manifest["workspaceId"],
                    "keyEpoch": 2,
                }),
            );
            if item["expected"] == "ok" {
                let out = opened.unwrap();
                assert_eq!(out["plaintextBytes"], item["plaintextBytes"]);
                assert_eq!(out["containerDigest"], item["containerDigest"]);
                let plaintext = BASE64
                    .decode(out["plaintextBase64"].as_str().unwrap())
                    .unwrap();
                let digest = sha256_hex(&plaintext);
                assert_eq!(digest, item["plaintextSha256"].as_str().unwrap());
            } else {
                assert_eq!(opened.unwrap_err(), item["expectedError"].as_str().unwrap());
            }
        }

        // 6) 双向封装→解封（对象与信封，确定性 nonce 材料）。
        let sealed = call(
            "seal_object",
            json!({
                "wkHex": wk2,
                "workspaceId": manifest["workspaceId"],
                "objectKey": "version/wasm-interop",
                "objectType": "version_body",
                "keyEpoch": 2,
                "activeKeyEpoch": 2,
                "plaintextBase64": BASE64.encode(b"wasm-interop-body"),
                "nonceHex": "010101010101010101010101",
            }),
        )
        .unwrap();
        let container = sealed["containerBase64"].as_str().unwrap().to_string();
        let opened = call(
            "open_object",
            json!({
                "wkHex": wk2,
                "bytesBase64": container,
                "workspaceId": manifest["workspaceId"],
                "keyEpoch": 2,
            }),
        )
        .unwrap();
        let plaintext = BASE64
            .decode(opened["plaintextBase64"].as_str().unwrap())
            .unwrap();
        assert_eq!(plaintext, b"wasm-interop-body");
        assert_eq!(opened["containerDigest"], sealed["containerDigest"]);

        let envelope = call(
            "seal_envelope",
            json!({
                "workspaceId": manifest["workspaceId"],
                "memberId": "acct_synthetic_owner",
                "recipientDeviceId": "dv_01010101010101010101010101010101",
                "keyEpoch": 2,
                "recipientKexPublicKeyHex": keys["devices"]["owner"]["kexPublicKey"],
                "senderDeviceId": "dv_01010101010101010101010101010101",
                "senderSigningSecretHex": keys["devices"]["owner"]["sigSecret"],
                "wkHex": wk2,
                "createdAtMs": 1760000600000u64,
                "material": {
                    "envelopeId": "we_8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b",
                    "ephemeralSecretHex": "8888888888888888888888888888888888888888888888888888888888888888",
                    "nonceHex": "8b8b8b8b8b8b8b8b8b8b8b8b",
                },
            }),
        )
        .unwrap();
        let opened_env = call(
            "open_envelope",
            json!({
                "envelope": envelope["envelope"],
                "workspaceId": manifest["workspaceId"],
                "memberId": "acct_synthetic_owner",
                "deviceId": "dv_01010101010101010101010101010101",
                "keyEpoch": 2,
                "senderDeviceId": "dv_01010101010101010101010101010101",
                "recipientKexPublicKeyHex": keys["devices"]["owner"]["kexPublicKey"],
                "recipientKexSecretHex": keys["devices"]["owner"]["kexSecret"],
                "senderSigPublicKeyHex": keys["devices"]["owner"]["sigPublicKey"],
            }),
        )
        .unwrap();
        assert_eq!(opened_env["wkHex"], wk2);

        // 7) 请求签名/验签确定性互操作。
        let request = json!({
            "deviceId": "dv_01010101010101010101010101010101",
            "method": "GET",
            "nonce": "01010101010101010101010101010101",
            "path": "/api/workspaces/ws_fixture_e2ee/envelopes/mine",
            "timestampMs": 1760000600000u64,
            "workspaceId": manifest["workspaceId"],
            "bodySha256": workspace_request_body_sha256(b""),
        });
        let sig = call(
            "sign_request",
            json!({ "sigSecretHex": keys["devices"]["owner"]["sigSecret"], "request": request.clone() }),
        )
        .unwrap();
        let verified = call(
            "verify_request",
            json!({
                "publicKeyHex": keys["devices"]["owner"]["sigPublicKey"],
                "request": request,
                "signatureHex": sig["signatureHex"],
                "nowMs": 1760000600000u64,
            }),
        )
        .unwrap();
        assert_eq!(verified["verified"], true);

        // 8) keystore 解封 golden 夹具（正确口令 ok / 错误口令拒绝）。
        let sealed_keystore: Value =
            serde_json::from_slice(&read_fixture("keystore/workspace-device-keys.sealed.json"))
                .unwrap();
        let passphrase = keys["keystorePassphrase"].as_str().unwrap();
        let payload = call(
            "unseal_keystore",
            json!({ "sealed": sealed_keystore, "passphrase": passphrase }),
        )
        .unwrap();
        assert_eq!(payload["payload"]["schema"], 1);
        let wrong = call(
            "unseal_keystore",
            json!({ "sealed": sealed_keystore, "passphrase": "wrong-passphrase" }),
        );
        assert_eq!(wrong.unwrap_err(), "workspace.keystore-unseal");
    }

    #[test]
    fn browser_workspace_init_and_object_seal_roundtrip() {
        let _guard = BROWSER_TEST_LOCK.lock().unwrap();
        call("browser_lock", json!({})).unwrap();
        let account_id = "acct_s3a_wasm_test";
        let passphrase = "browser-s3a-keystore-passphrase";
        let initialized = call(
            "browser_device_init",
            json!({
                "accountId": account_id,
                "label": "browser-s3a",
                "passphrase": passphrase,
            }),
        )
        .unwrap();
        let request = &initialized["request"];
        let root = AccountRoot::generate();
        let credential = root
            .issue_credential(&DeviceCredentialParams {
                account_id: account_id.to_string(),
                device_id: request["deviceId"].as_str().unwrap().to_string(),
                sig_public_key: request["sigPublicKey"].as_str().unwrap().to_string(),
                kex_public_key: request["kexPublicKey"].as_str().unwrap().to_string(),
                label: "browser-s3a".to_string(),
                issued_at_ms: request["issuedAtMs"].as_u64().unwrap(),
                expires_at_ms: None,
            })
            .unwrap();
        let imported = call(
            "browser_import_credential",
            json!({ "credential": credential }),
        )
        .unwrap();
        assert_eq!(imported["credentialSha256"].as_str().unwrap().len(), 64);

        let workspace_id = "ws_s3a_wasm_test";
        let material = call(
            "browser_workspace_init",
            json!({ "workspaceId": workspace_id }),
        )
        .unwrap();
        assert_eq!(material["workspaceId"], workspace_id);
        assert_eq!(material["directoryVersion"], 1);
        assert_eq!(material["keyEpoch"], 1);
        assert_eq!(material["recoveryVersion"], 1);
        assert!(material.get("wkHex").is_none());
        assert!(material.get("sigSecretHex").is_none());

        let directory: WorkspaceDirectory =
            serde_json::from_value(material["directory"].clone()).unwrap();
        verify_directory_chain(None, &directory).unwrap();
        assert_eq!(
            directory.directory_sha256().unwrap(),
            material["directorySha256"].as_str().unwrap()
        );
        assert_eq!(directory.members.len(), 1);
        assert_eq!(directory.members[0].role, "workspace_owner");
        let envelope: WorkspaceKeyEnvelope =
            serde_json::from_value(material["envelope"].clone()).unwrap();
        verify_envelope_for_directory(&envelope, &directory).unwrap();
        let package: WorkspaceRecoveryPackage =
            serde_json::from_value(material["recoveryPackage"].clone()).unwrap();
        let device_sig_public = request["sigPublicKey"].as_str().unwrap().to_string();
        let keyring = open_workspace_recovery_package(
            &package,
            &device_sig_public,
            &RecoveryUnlockInputs {
                recovery_code: material["recoveryCode"].as_str(),
                keeper_code: material["keeperCode"].as_str(),
                hsm_secret_key_hex: None,
            },
        )
        .unwrap();
        assert_eq!(keyring.keys.len(), 1);
        let wk = keyring.keys[0].wk_bytes().unwrap();
        assert_eq!(
            workspace_key_commitment(&wk, workspace_id, 1),
            material["keyCommitment"].as_str().unwrap()
        );

        let plaintext = b"WASM S3-A object plaintext";
        let sealed = call(
            "browser_object_seal",
            json!({
                "workspaceId": workspace_id,
                "objectKey": "version/wasm-s3a",
                "objectType": "version_body",
                "keyEpoch": 1,
                "plaintextBase64": BASE64.encode(plaintext),
            }),
        )
        .unwrap();
        assert!(sealed.get("wkHex").is_none());
        let container = BASE64
            .decode(sealed["containerBase64"].as_str().unwrap())
            .unwrap();
        let (header, opened) =
            open_workspace_object(&wk, &container, workspace_id, Some(1)).unwrap();
        assert_eq!(header.object_key, "version/wasm-s3a");
        assert_eq!(header.object_type, "version_body");
        assert_eq!(opened, plaintext);
        assert_eq!(
            sealed["containerDigest"].as_str().unwrap(),
            container_digest(&container).unwrap()
        );
        assert_eq!(sealed["byteSize"], container.len());

        let missing_epoch = call(
            "browser_object_seal",
            json!({
                "workspaceId": workspace_id,
                "objectKey": "version/wasm-s3a",
                "objectType": "version_body",
                "keyEpoch": 2,
                "plaintextBase64": BASE64.encode(plaintext),
            }),
        );
        assert_eq!(missing_epoch.unwrap_err(), "workspace.key-unavailable");
        let bad_key = call(
            "browser_object_seal",
            json!({
                "workspaceId": workspace_id,
                "objectKey": "bad-prefix/key",
                "objectType": "version_body",
                "keyEpoch": 1,
                "plaintextBase64": BASE64.encode(plaintext),
            }),
        );
        assert_eq!(bad_key.unwrap_err(), "workspace.object");

        call("browser_lock", json!({})).unwrap();
        let locked = call(
            "browser_object_seal",
            json!({
                "workspaceId": workspace_id,
                "objectKey": "version/wasm-s3a",
                "objectType": "version_body",
                "keyEpoch": 1,
                "plaintextBase64": BASE64.encode(plaintext),
            }),
        );
        assert_eq!(locked.unwrap_err(), "workspace.state");
        let locked_init = call(
            "browser_workspace_init",
            json!({ "workspaceId": "ws_s3a_locked" }),
        );
        assert_eq!(locked_init.unwrap_err(), "workspace.state");
    }

    #[test]
    fn browser_account_root_kit_export_import_roundtrip() {
        let _guard = BROWSER_TEST_LOCK.lock().unwrap();
        call("browser_lock", json!({})).unwrap();
        let account_id = "acct_s3b_root_test";
        let passphrase = "browser-s3b-keystore-passphrase";
        let kit_password = "browser-s3b-kit-password-123";
        let init = call(
            "browser_account_init",
            json!({
                "accountId": account_id,
                "label": "browser-root",
                "passphrase": passphrase,
            }),
        )
        .unwrap();
        assert_eq!(init["accountId"], account_id);
        assert!(init.get("accountRootPrivateKey").is_none());
        assert!(init.get("wkHex").is_none());
        let root_public = init["rootPublicKey"].as_str().unwrap().to_string();
        assert_eq!(root_public.len(), 64);
        let credential: DeviceCredential =
            serde_json::from_value(init["credential"].clone()).unwrap();
        credential.verify_signature(&root_public).unwrap();
        let sealed_keystore = init["sealedKeystore"].clone();

        let again = call(
            "browser_account_init",
            json!({ "accountId": account_id, "passphrase": passphrase }),
        );
        assert_eq!(again.unwrap_err(), "workspace.state-exists");

        let exported = call(
            "browser_account_kit_export",
            json!({
                "sealedKeystore": sealed_keystore,
                "passphrase": passphrase,
                "kitPassword": kit_password,
            }),
        )
        .unwrap();
        assert_eq!(exported["accountId"], account_id);
        assert_eq!(exported["rootPublicKey"], root_public);
        assert_eq!(exported["format"], ACCOUNT_ROOT_RECOVERY_FORMAT);
        let kit = exported["kit"].clone();
        assert!(kit.get("rootPrivateKey").is_none());

        let bad_export = call(
            "browser_account_kit_export",
            json!({
                "sealedKeystore": sealed_keystore,
                "passphrase": "wrong-passphrase",
                "kitPassword": kit_password,
            }),
        );
        assert_eq!(bad_export.unwrap_err(), "workspace.keystore-unseal");

        call("browser_lock", json!({})).unwrap();
        let wrong_root = call(
            "browser_account_kit_import",
            json!({
                "kit": kit,
                "kitPassword": kit_password,
                "accountId": account_id,
                "expectedRootPublicKey": "00".repeat(32),
                "passphrase": passphrase,
                "label": "recovered-browser",
            }),
        );
        assert_eq!(wrong_root.unwrap_err(), "account.root-recovery");
        let wrong_pass = call(
            "browser_account_kit_import",
            json!({
                "kit": kit,
                "kitPassword": "wrong-kit-password",
                "accountId": account_id,
                "expectedRootPublicKey": root_public,
                "passphrase": passphrase,
                "label": "recovered-browser",
            }),
        );
        assert_eq!(wrong_pass.unwrap_err(), "account.root-recovery");
        let imported = call(
            "browser_account_kit_import",
            json!({
                "kit": kit,
                "kitPassword": kit_password,
                "accountId": account_id,
                "expectedRootPublicKey": root_public,
                "passphrase": passphrase,
                "label": "recovered-browser",
            }),
        )
        .unwrap();
        assert_eq!(imported["rootPublicKey"], root_public);
        assert_ne!(imported["deviceId"], init["deviceId"]);
        assert!(imported.get("accountRootPrivateKey").is_none());
        let imported_credential: DeviceCredential =
            serde_json::from_value(imported["credential"].clone()).unwrap();
        imported_credential.verify_signature(&root_public).unwrap();
        let status = call("browser_status", json!({})).unwrap();
        assert_eq!(status["hasAccountRoot"], true);
        assert_eq!(status["accountId"], account_id);

        call("browser_lock", json!({})).unwrap();
        let unlocked = call(
            "browser_unlock",
            json!({
                "sealedKeystore": imported["sealedKeystore"],
                "passphrase": passphrase,
                "credential": imported["credential"],
            }),
        )
        .unwrap();
        assert_eq!(unlocked["hasAccountRoot"], true);
        assert!(unlocked.get("accountRootPrivateKey").is_none());
        call("browser_lock", json!({})).unwrap();
    }

    #[test]
    fn browser_governance_rotation_and_recovery_roundtrip() {
        let _guard = BROWSER_TEST_LOCK.lock().unwrap();
        call("browser_lock", json!({})).unwrap();
        let owner_account = "acct_s3b_owner";
        let invitee_account = "acct_s3b_invitee";
        let passphrase = "browser-s3b-gov-keystore";
        let kit_password = "browser-s3b-gov-kit-pass";
        let init = call(
            "browser_account_init",
            json!({
                "accountId": owner_account,
                "label": "owner-browser",
                "passphrase": passphrase,
            }),
        )
        .unwrap();
        let owner_device = init["deviceId"].as_str().unwrap().to_string();
        let owner_sig_public = init["sigPublicKey"].as_str().unwrap().to_string();
        let root_public = init["rootPublicKey"].as_str().unwrap().to_string();
        let exported = call(
            "browser_account_kit_export",
            json!({
                "sealedKeystore": init["sealedKeystore"],
                "passphrase": passphrase,
                "kitPassword": kit_password,
            }),
        )
        .unwrap();
        let kit = exported["kit"].clone();

        let workspace_id = "ws_s3b_wasm_gov";
        let material = call(
            "browser_workspace_init",
            json!({ "workspaceId": workspace_id }),
        )
        .unwrap();
        let recovery_code = material["recoveryCode"].as_str().unwrap().to_string();
        let keeper_code = material["keeperCode"].as_str().unwrap().to_string();
        let dir1 = material["directory"].clone();
        let sha1 = material["directorySha256"].as_str().unwrap().to_string();
        let env1 = material["envelope"].clone();
        let make_view = |directory: &Value, sha: &str| -> Value {
            json!({
                "workspaceId": workspace_id,
                "version": directory["version"],
                "directorySha256": sha,
                "directory": directory,
            })
        };
        let mut views: Vec<Value> = vec![make_view(&dir1, &sha1)];

        // 1) 显式轮换：pending → complete → finish（恢复包 v2，epochs 1..2）。
        let rotated = call(
            "browser_workspace_rotate",
            json!({
                "workspaceId": workspace_id,
                "views": views,
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        )
        .unwrap();
        assert_eq!(rotated["mode"], "explicit_rotate");
        let dir2 = rotated["pendingDirectory"].clone();
        let sha2 = rotated["pendingDirectorySha256"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(dir2["rotationState"], "pending");
        assert_eq!(dir2["rotation"]["reason"], "explicit_rotate");
        assert_eq!(rotated["envelopes"].as_array().unwrap().len(), 1);
        let own_env2 = rotated["envelopes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|envelope| envelope["deviceId"] == owner_device.as_str())
            .cloned()
            .unwrap();
        let completed = call(
            "browser_rotate_complete",
            json!({ "workspaceId": workspace_id }),
        )
        .unwrap();
        let dir3 = completed["completionDirectory"].clone();
        let sha3 = completed["directorySha256"].as_str().unwrap().to_string();
        assert_eq!(dir3["rotationState"], "steady");
        assert_eq!(dir3["keyEpoch"], 2);
        let finished = call(
            "browser_rotate_finish",
            json!({
                "workspaceId": workspace_id,
                "myEnvelopes": [
                    { "envelope": env1.clone() },
                    { "envelope": own_env2.clone() },
                ],
                "latestRecoveryVersion": 1,
            }),
        )
        .unwrap();
        assert_eq!(finished["recoveryVersion"], 2);
        assert_eq!(finished["keyEpoch"], 2);
        let pkg2: WorkspaceRecoveryPackage =
            serde_json::from_value(finished["recoveryPackage"].clone()).unwrap();
        let keyring = open_workspace_recovery_package(
            &pkg2,
            &owner_sig_public,
            &RecoveryUnlockInputs {
                recovery_code: Some(&recovery_code),
                keeper_code: Some(&keeper_code),
                hsm_secret_key_hex: None,
            },
        )
        .unwrap();
        assert_eq!(keyring.keys.len(), 2);
        views.push(make_view(&dir2, &sha2));
        views.push(make_view(&dir3, &sha3));

        // 2) 邀请 from_now：pending → complete；先验证中断补建恢复包（heal needsRepair）。
        let inv_keys = call("generate_device_keys", json!({})).unwrap();
        let inv_device_id = inv_keys["deviceId"].as_str().unwrap().to_string();
        let inv_sig = inv_keys["sigPublicKeyHex"].as_str().unwrap().to_string();
        let inv_kex = inv_keys["kexPublicKeyHex"].as_str().unwrap().to_string();
        let inv_sha = "ab".repeat(32);
        let inv_fp = device_fingerprint_hex(
            invitee_account,
            &inv_device_id,
            &inv_sig,
            &inv_kex,
            &inv_sha,
        )
        .unwrap();
        let inv_safety = safety_code_from_fingerprint(&inv_fp);
        let invitee_bundle = json!({
            "format": DEVICE_BUNDLE_FORMAT,
            "schema": 1,
            "accountId": invitee_account,
            "deviceId": inv_device_id,
            "sigPublicKey": inv_sig,
            "kexPublicKey": inv_kex,
            "credentialSha256": inv_sha,
            "label": "invitee-browser",
            "fingerprint": inv_fp,
            "safetyCode": inv_safety,
        });
        let invitation = json!({
            "id": "inv_s3b_1",
            "status": "pending",
            "inviteeAccountId": invitee_account,
            "role": "workspace_editor",
            "historyScope": "from_now",
        });
        let bad_code = call(
            "browser_invite_approve",
            json!({
                "workspaceId": workspace_id,
                "views": views,
                "invitationId": "inv_s3b_1",
                "invitation": invitation,
                "bundle": invitee_bundle,
                "approveSafetyCode": "00000-00000",
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        );
        assert_eq!(bad_code.unwrap_err(), "workspace.approval-denied");
        let approved = call(
            "browser_invite_approve",
            json!({
                "workspaceId": workspace_id,
                "views": views,
                "invitationId": "inv_s3b_1",
                "invitation": invitation,
                "bundle": invitee_bundle,
                "approveSafetyCode": inv_safety,
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        )
        .unwrap();
        assert_eq!(approved["mode"], "from_now");
        let dir4 = approved["pendingDirectory"].clone();
        let sha4 = approved["pendingDirectorySha256"]
            .as_str()
            .unwrap()
            .to_string();
        let envs_epoch3 = approved["envelopes"].as_array().unwrap().clone();
        assert_eq!(envs_epoch3.len(), 2);
        let own_env3 = envs_epoch3
            .iter()
            .find(|envelope| envelope["deviceId"] == owner_device.as_str())
            .cloned()
            .unwrap();
        let completed2 = call(
            "browser_rotate_complete",
            json!({ "workspaceId": workspace_id }),
        )
        .unwrap();
        let dir5 = completed2["completionDirectory"].clone();
        let sha5 = completed2["directorySha256"].as_str().unwrap().to_string();
        assert_eq!(dir5["keyEpoch"], 3);
        assert_eq!(dir5["members"].as_array().unwrap().len(), 2);
        let mut views5 = views.clone();
        views5.push(make_view(&dir4, &sha4));
        views5.push(make_view(&dir5, &sha5));
        let repair = call(
            "browser_workspace_recover_heal",
            json!({
                "workspaceId": workspace_id,
                "views": views5,
                "package": finished["recoveryPackage"],
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
                "myEnvelopes": [
                    { "envelope": env1.clone() },
                    { "envelope": own_env2.clone() },
                    { "envelope": own_env3.clone() },
                ],
            }),
        )
        .unwrap();
        assert_eq!(repair["needsRepair"], true);
        assert_eq!(repair["newRecoveryVersion"], 3);
        let repaired_pkg: WorkspaceRecoveryPackage =
            serde_json::from_value(repair["newRecoveryPackage"].clone()).unwrap();
        assert_eq!(repaired_pkg.key_epochs, vec![1, 2, 3]);
        let heal_clean = call(
            "browser_workspace_recover_heal",
            json!({
                "workspaceId": workspace_id,
                "views": views5,
                "package": repair["newRecoveryPackage"],
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        )
        .unwrap();
        assert_eq!(heal_clean["needsRepair"], false);
        assert_eq!(heal_clean["readyEpochs"], json!([1, 2, 3]));
        let finished2 = call(
            "browser_rotate_finish",
            json!({
                "workspaceId": workspace_id,
                "myEnvelopes": [
                    { "envelope": env1.clone() },
                    { "envelope": own_env2.clone() },
                    { "envelope": own_env3.clone() },
                ],
                "latestRecoveryVersion": 2,
            }),
        )
        .unwrap();
        assert_eq!(finished2["recoveryVersion"], 3);
        assert_eq!(finished2["keyEpoch"], 3);
        views = views5;

        // 3) 角色变更（steady，不轮换）。
        let role_change = call(
            "browser_member_set_role",
            json!({
                "workspaceId": workspace_id,
                "views": views,
                "memberAccountId": invitee_account,
                "role": "workspace_viewer",
            }),
        )
        .unwrap();
        assert_eq!(role_change["changed"], true);
        let dir6 = role_change["directory"].clone();
        let sha6 = role_change["directorySha256"].as_str().unwrap().to_string();
        assert_eq!(dir6["version"], 6);
        let invitee_role = dir6["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|member| member["accountId"] == invitee_account)
            .unwrap()["role"]
            .clone();
        assert_eq!(invitee_role, "workspace_viewer");
        views.push(make_view(&dir6, &sha6));

        // 4) 移除成员：pending → complete → finish（epoch 4，恢复包 v4）。
        let removed = call(
            "browser_member_remove",
            json!({
                "workspaceId": workspace_id,
                "views": views,
                "memberAccountId": invitee_account,
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        )
        .unwrap();
        assert_eq!(removed["mode"], "member_remove");
        let dir7 = removed["pendingDirectory"].clone();
        let sha7 = removed["pendingDirectorySha256"]
            .as_str()
            .unwrap()
            .to_string();
        let envs_epoch4 = removed["envelopes"].as_array().unwrap().clone();
        assert_eq!(envs_epoch4.len(), 1);
        let own_env4 = envs_epoch4[0].clone();
        let completed3 = call(
            "browser_rotate_complete",
            json!({ "workspaceId": workspace_id }),
        )
        .unwrap();
        let dir8 = completed3["completionDirectory"].clone();
        let sha8 = completed3["directorySha256"].as_str().unwrap().to_string();
        assert_eq!(dir8["keyEpoch"], 4);
        assert_eq!(dir8["members"].as_array().unwrap().len(), 1);
        let finished3 = call(
            "browser_rotate_finish",
            json!({
                "workspaceId": workspace_id,
                "myEnvelopes": [
                    { "envelope": env1.clone() },
                    { "envelope": own_env2.clone() },
                    { "envelope": own_env3.clone() },
                    { "envelope": own_env4.clone() },
                ],
                "latestRecoveryVersion": 3,
            }),
        )
        .unwrap();
        assert_eq!(finished3["recoveryVersion"], 4);
        assert_eq!(finished3["keyEpoch"], 4);
        views.push(make_view(&dir7, &sha7));
        views.push(make_view(&dir8, &sha8));

        // 5) 恢复设备（套件导入）走恢复向导：claim → resume → complete → finish。
        call("browser_lock", json!({})).unwrap();
        let recovered_device = call(
            "browser_account_kit_import",
            json!({
                "kit": kit,
                "kitPassword": kit_password,
                "accountId": owner_account,
                "expectedRootPublicKey": root_public,
                "passphrase": passphrase,
                "label": "recovery-browser",
            }),
        )
        .unwrap();
        let recovery_device_id = recovered_device["deviceId"].as_str().unwrap().to_string();
        let recovery_sig_public = recovered_device["sigPublicKey"]
            .as_str()
            .unwrap()
            .to_string();
        let pkg4: WorkspaceRecoveryPackage =
            serde_json::from_value(finished3["recoveryPackage"].clone()).unwrap();
        let pkg4_sha = sha256_hex(&pkg4.canonical_json().unwrap());
        let claimed = call(
            "browser_workspace_recover_claim",
            json!({
                "workspaceId": workspace_id,
                "views": views,
                "package": finished3["recoveryPackage"],
                "packageSha256": pkg4_sha,
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        )
        .unwrap();
        assert_eq!(claimed["rotationState"], "pending");
        let dir9 = claimed["directory"].clone();
        assert_eq!(dir9["version"], 9);
        assert_eq!(dir9["rotation"]["reason"], "recovery");
        assert_eq!(dir9["rotation"]["targetEpoch"], 5);
        let claim_obj: WorkspaceRecoveryClaim =
            serde_json::from_value(claimed["claim"].clone()).unwrap();
        claim_obj.verify_signature(&recovery_sig_public).unwrap();
        assert_eq!(claimed["claimId"], claim_obj.claim_id);
        assert_eq!(claimed["recoveryVersion"], 5);
        let claim_envs = claimed["envelopes"].as_array().unwrap().clone();
        assert_eq!(claim_envs.len(), 4);
        let mut views9 = views.clone();
        views9.push(make_view(
            &dir9,
            claimed["directorySha256"].as_str().unwrap(),
        ));
        let resumed = call(
            "browser_workspace_recover_resume",
            json!({
                "workspaceId": workspace_id,
                "views": views9,
                "package": claimed["recoveryPackage"],
                "packageSha256": claimed["recoveryPackageSha256"],
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        )
        .unwrap();
        assert_eq!(resumed["resumed"], true);
        assert_eq!(resumed["baseRecoveryVersion"], 5);
        let prepared = call(
            "browser_workspace_recover_complete_prepare",
            json!({ "workspaceId": workspace_id }),
        )
        .unwrap();
        let dir10 = prepared["completionDirectory"].clone();
        assert_eq!(dir10["version"], 10);
        assert_eq!(dir10["keyEpoch"], 5);
        assert_eq!(dir10["rotationState"], "steady");
        let envs_epoch5 = prepared["envelopes"].as_array().unwrap().clone();
        assert_eq!(envs_epoch5.len(), 1);
        let env_b_epoch5 = envs_epoch5[0].clone();
        assert_eq!(env_b_epoch5["deviceId"], recovery_device_id.as_str());
        let recovered = call(
            "browser_workspace_recover_finish",
            json!({ "workspaceId": workspace_id }),
        )
        .unwrap();
        assert_eq!(recovered["recoveryVersion"], 6);
        assert_eq!(recovered["keyEpoch"], 5);
        let pkg6: WorkspaceRecoveryPackage =
            serde_json::from_value(recovered["recoveryPackage"].clone()).unwrap();
        assert_eq!(pkg6.key_epochs, vec![1, 2, 3, 4, 5]);
        let mut views10 = views9.clone();
        views10.push(make_view(
            &dir10,
            prepared["directorySha256"].as_str().unwrap(),
        ));
        let heal_after = call(
            "browser_workspace_recover_heal",
            json!({
                "workspaceId": workspace_id,
                "views": views10,
                "package": recovered["recoveryPackage"],
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        )
        .unwrap();
        assert_eq!(heal_after["needsRepair"], false);
        assert_eq!(heal_after["readyEpochs"], json!([1, 2, 3, 4, 5]));

        // 6) 设备入目录（steady）→ 设备移除并轮换（epoch 6）。
        let kit_struct: AccountRootRecoveryKit =
            serde_json::from_value(exported["kit"].clone()).unwrap();
        let kit_payload = unseal_account_root_recovery_kit(&kit_struct, kit_password).unwrap();
        let root = AccountRoot::from_secret_hex(&kit_payload.root_private_key).unwrap();
        let extra_keys = DeviceKeys::generate();
        let extra_device_id = new_device_id();
        let extra_credential = root
            .issue_credential(&DeviceCredentialParams {
                account_id: owner_account.to_string(),
                device_id: extra_device_id.clone(),
                sig_public_key: extra_keys.sig_public_key_hex(),
                kex_public_key: extra_keys.kex_public_key_hex(),
                label: "extra-device".to_string(),
                issued_at_ms: now_ms().max(1),
                expires_at_ms: None,
            })
            .unwrap();
        let extra_sha = extra_credential.credential_sha256().unwrap();
        let extra_fp = device_fingerprint_hex(
            owner_account,
            &extra_device_id,
            &extra_keys.sig_public_key_hex(),
            &extra_keys.kex_public_key_hex(),
            &extra_sha,
        )
        .unwrap();
        let extra_safety = safety_code_from_fingerprint(&extra_fp);
        let extra_bundle = json!({
            "format": DEVICE_BUNDLE_FORMAT,
            "schema": 1,
            "accountId": owner_account,
            "deviceId": extra_device_id,
            "sigPublicKey": extra_keys.sig_public_key_hex(),
            "kexPublicKey": extra_keys.kex_public_key_hex(),
            "credentialSha256": extra_sha,
            "label": "extra-device",
            "fingerprint": extra_fp,
            "safetyCode": extra_safety,
        });
        let added = call(
            "browser_device_add",
            json!({
                "workspaceId": workspace_id,
                "views": views10,
                "bundle": extra_bundle,
                "approveSafetyCode": extra_safety,
                "rotateFromNow": false,
            }),
        )
        .unwrap();
        assert_eq!(added["mode"], "steady_current_epoch");
        let dir11 = added["directory"].clone();
        let sha11 = added["directorySha256"].as_str().unwrap().to_string();
        assert_eq!(dir11["keyEpoch"], 5);
        assert_eq!(dir11["members"][0]["devices"].as_array().unwrap().len(), 2);
        let mut views11 = views10.clone();
        views11.push(make_view(&dir11, &sha11));
        let device_removed = call(
            "browser_device_remove",
            json!({
                "workspaceId": workspace_id,
                "views": views11,
                "deviceId": extra_device_id,
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        )
        .unwrap();
        assert_eq!(device_removed["mode"], "device_remove");
        let dir12 = device_removed["pendingDirectory"].clone();
        assert_eq!(dir12["rotation"]["reason"], "device_revoked");
        let envs_epoch6 = device_removed["envelopes"].as_array().unwrap().clone();
        assert_eq!(envs_epoch6.len(), 1);
        let env_b_epoch6 = envs_epoch6[0].clone();
        assert_eq!(env_b_epoch6["deviceId"], recovery_device_id.as_str());
        let completed4 = call(
            "browser_rotate_complete",
            json!({ "workspaceId": workspace_id }),
        )
        .unwrap();
        let dir13 = completed4["completionDirectory"].clone();
        assert_eq!(dir13["version"], 13);
        assert_eq!(dir13["keyEpoch"], 6);
        let mut my_envs_b: Vec<Value> = claim_envs
            .iter()
            .map(|envelope| json!({ "envelope": envelope.clone() }))
            .collect();
        my_envs_b.push(json!({ "envelope": env_b_epoch5 }));
        my_envs_b.push(json!({ "envelope": env_b_epoch6 }));
        let finished4 = call(
            "browser_rotate_finish",
            json!({
                "workspaceId": workspace_id,
                "myEnvelopes": my_envs_b,
                "latestRecoveryVersion": 6,
            }),
        )
        .unwrap();
        assert_eq!(finished4["recoveryVersion"], 7);
        assert_eq!(finished4["keyEpoch"], 6);
        let pkg7: WorkspaceRecoveryPackage =
            serde_json::from_value(finished4["recoveryPackage"].clone()).unwrap();
        assert_eq!(pkg7.key_epochs, vec![1, 2, 3, 4, 5, 6]);
        call("browser_lock", json!({})).unwrap();
        let locked = call(
            "browser_workspace_rotate",
            json!({
                "workspaceId": workspace_id,
                "views": views11,
                "recoveryCode": recovery_code,
                "keeperCode": keeper_code,
            }),
        );
        assert_eq!(locked.unwrap_err(), "workspace.state");
    }
}
